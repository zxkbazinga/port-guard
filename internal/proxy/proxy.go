// Package proxy 实现串联式 TCP 反向代理：爱快把外网端口映射到本应用的监听端口，
// 代理在 accept 阶段做白名单/封禁判定，再把连接转发到内网真实服务。
// 由于流量必经代理，封禁在 accept 阶段本地即时生效，不依赖任何外部 API。
package proxy

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zxkbazinga/port-guard/internal/config"
	"github.com/zxkbazinga/port-guard/internal/detector"
	"github.com/zxkbazinga/port-guard/internal/geoip"
	"github.com/zxkbazinga/port-guard/internal/store"
)

// maxConnRecords 是内存中保留的转发日志上限。
const maxConnRecords = 1000

// 短连接判定阈值：持续时间与双向传输字节数均低于阈值即视为一次"空连接"。
// SSH/MySQL/RDP 爆破的典型特征是连上后只交换认证包（数 KB）便断开，
// 而正常用户在建立连接后会有持续的数据传输或长连接保持。
const (
	shortConnMaxDuration = 3 * time.Second
	shortConnMaxBytes    = 8192
)

// ConnRecord 是一条最近连接记录。
type ConnRecord struct {
	ID       uint64 `json:"id"`
	Time     string `json:"time"`
	IP       string `json:"ip"`
	Country  string `json:"country"` // 来源 IP 归属地（离线 APNIC 数据判定）
	Listen   int    `json:"listen"`
	Backend  string `json:"backend"`
	Action   string `json:"action"`
	Duration string `json:"duration"`
}

// Server 管理所有转发监听器。
type Server struct {
	cfg   *config.Config
	log   *slog.Logger
	eng   *detector.Engine
	geo   *geoip.Checker
	store *store.Store
	// onGeoDeny 在地区拒绝时回调，由上层写封禁记录（封禁管理页可见）并加本地封禁。
	// 须在 Reload/Start 前通过 SetGeoDenyHook 设置。
	onGeoDeny func(ip string, port int)
	// onSuspectPassthrough 在转发端口收到疑似网桥/私网源地址时回调，
	// 提示公网源 IP 透传可能失效（白名单 fail-open 风险）。须在 Reload 前设置。
	onSuspectPassthrough func(ip string, port int)
	passthroughMu        sync.Mutex
	lastPassthroughAlert map[string]time.Time

	mu        sync.Mutex
	listeners map[int]net.Listener // listenPort -> listener
	// 转发日志用固定容量环形缓冲，避免每条连接都整体复制切片产生 O(n) 拷贝与 GC 压力。
	recBuf   [maxConnRecords]ConnRecord
	recHead  int              // 下一条写入的槽位
	recLen   int              // 当前有效条数
	recIdx   map[uint64]int   // 记录 ID -> 槽位，供耗时回填 O(1) 定位
	localBan map[string]int64 // IP -> 到期 Unix 秒；本地封禁，不依赖爱快 API
	running  atomic.Bool

	// 每 IP 并发连接计数（仅对非白名单公网 IP 生效），防止瞬间并发打满后端 MaxStartups。
	connMu  sync.Mutex
	ipConns map[string]int

	total   atomic.Uint64
	blocked atomic.Uint64
	active  atomic.Int64
	bytes   atomic.Uint64
	recSeq  atomic.Uint64
}

func New(cfg *config.Config, log *slog.Logger, eng *detector.Engine, s *store.Store) *Server {
	geo, err := geoip.New()
	if err != nil {
		log.Error("地区限制数据加载失败，转发端口将不按来源地区拦截", "err", err)
		geo = nil
	}
	return &Server{cfg: cfg, log: log, eng: eng, geo: geo, store: s,
		listeners: make(map[int]net.Listener),
		recIdx:    make(map[uint64]int), localBan: make(map[string]int64),
		ipConns: make(map[string]int), lastPassthroughAlert: make(map[string]time.Time)}
}

// SetGeoDenyHook 设置地区拒绝时的封禁回调（须在 Reload 前调用）。
func (p *Server) SetGeoDenyHook(fn func(ip string, port int)) {
	p.onGeoDeny = fn
}

// SetPassthroughAlertHook 设置源 IP 透传失效自检的告警回调（须在 Reload 前调用）。
func (p *Server) SetPassthroughAlertHook(fn func(ip string, port int)) {
	p.onSuspectPassthrough = fn
}

// checkPassthrough 检测转发端口是否收到"不该出现"的私网源地址。
// 正常透传下转发端口的客户端应是公网 IP；若出现 Docker 网桥/私网地址，
// 说明上游 DNAT 未透传源 IP，此时白名单会 fail-open 放过所有攻击，必须醒目告警。
// 同一 IP 有节流（10 分钟），避免刷屏；不阻断连接（避免误伤合法内网访问）。
func (p *Server) checkPassthrough(srcIP string, port int) {
	if srcIP == "" || !p.cfg.PassthroughCheckEnabled() {
		return
	}
	ip := net.ParseIP(srcIP)
	if ip == nil || !ip.IsPrivate() {
		return
	}
	now := time.Now()
	p.passthroughMu.Lock()
	last, seen := p.lastPassthroughAlert[srcIP]
	if seen && now.Sub(last) < 10*time.Minute {
		p.passthroughMu.Unlock()
		return
	}
	p.lastPassthroughAlert[srcIP] = now
	// 顺带清理过期条目，防止该表无限增长。
	for key, ts := range p.lastPassthroughAlert {
		if now.Sub(ts) > 30*time.Minute {
			delete(p.lastPassthroughAlert, key)
		}
	}
	p.passthroughMu.Unlock()

	p.log.Warn("检测到转发端口收到私网来源，公网源 IP 透传可能失效（攻击检测可能被白名单绕过）",
		"ip", srcIP, "listen", port, "hint", "请检查爱快端口映射的目标是否指向容器 IP（而非宿主机 LAN IP）")
	if p.onSuspectPassthrough != nil {
		p.onSuspectPassthrough(srcIP, port)
	}
}

// Country 复用代理的地区索引查询 IP 归属地，供通知等模块使用。
func (p *Server) Country(ip string) string {
	if p.geo == nil {
		return "未知"
	}
	return p.geo.Country(ip)
}

// Block 本地封禁 IP 指定分钟。由检测告警回调直接调用，不依赖爱快 API。
// minutes <= 0 时使用全局封禁时长，与 ban.Manager 保持一致。
func (p *Server) Block(ip string, minutes int) {
	if ip == "" {
		return
	}
	if minutes <= 0 {
		minutes = p.cfg.BanMinutes()
	}
	if minutes <= 0 {
		minutes = 30 // 兜底
	}
	until := time.Now().Add(time.Duration(minutes) * time.Minute).Unix()
	p.mu.Lock()
	p.localBan[ip] = until
	p.mu.Unlock()
	p.log.Info("代理本地封禁已生效", "ip", ip, "minutes", minutes)
}

// Unblock 解除本地封禁。
func (p *Server) Unblock(ip string) {
	p.mu.Lock()
	delete(p.localBan, ip)
	p.mu.Unlock()
}

// RestoreBans 启动时把数据库中未过期的活跃封禁恢复到即时拦截表。
// 不恢复的话容器重启后 DB 里仍有封禁记录，但代理内存为空，被封 IP 可以重新连入。
// 合并语义：只延长到期时间，不缩短内存中已有的封禁，避免与刚发生、
// 尚未落库的告警产生竞态。手工解封会同时写库并调用 Unblock，不会在下次恢复时回来。
func (p *Server) RestoreBans() {
	bans, err := p.store.ListBans(true)
	if err != nil {
		p.log.Warn("恢复本地封禁失败", "err", err)
		return
	}
	now := time.Now().Unix()
	p.mu.Lock()
	defer p.mu.Unlock()
	restored := 0
	for _, b := range bans {
		if b.ExpiresAt <= now {
			continue
		}
		if cur, ok := p.localBan[b.IP]; !ok || b.ExpiresAt > cur {
			p.localBan[b.IP] = b.ExpiresAt
			restored++
		}
	}
	if restored > 0 {
		p.log.Info("已从数据库恢复本地封禁", "count", restored)
	}
}

func (p *Server) isLocallyBanned(ip string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	until, ok := p.localBan[ip]
	if !ok {
		return false
	}
	if until <= time.Now().Unix() {
		delete(p.localBan, ip)
		return false
	}
	return true
}

// acquireConn 尝试为 srcIP 占用一个并发连接名额。limit<=0 表示不限制，恒返回 true。
// 返回 false 表示已达上限，调用方应拒绝连接。
func (p *Server) acquireConn(srcIP string, limit int) bool {
	if limit <= 0 || srcIP == "" {
		return true
	}
	p.connMu.Lock()
	defer p.connMu.Unlock()
	if p.ipConns[srcIP] >= limit {
		return false
	}
	p.ipConns[srcIP]++
	return true
}

// releaseConn 释放 srcIP 的一个并发连接名额。
func (p *Server) releaseConn(srcIP string) {
	if srcIP == "" {
		return
	}
	p.connMu.Lock()
	defer p.connMu.Unlock()
	if p.ipConns[srcIP] <= 1 {
		delete(p.ipConns, srcIP)
		return
	}
	p.ipConns[srcIP]--
}

// connCountFor 返回某 IP 当前并发连接数（测试与诊断用）。
func (p *Server) connCountFor(srcIP string) int {
	p.connMu.Lock()
	defer p.connMu.Unlock()
	return p.ipConns[srcIP]
}

// Reload 按当前配置重建所有监听器。配置变更后调用。
func (p *Server) Reload() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	// 关闭所有旧监听器。serve 循环在 Accept 出错时会比较 p.listeners[port]
	// 与自身持有的 listener，发现已被替换便安静退出，无需 closed 标记。
	for _, ln := range p.listeners {
		_ = ln.Close()
	}
	p.listeners = make(map[int]net.Listener)

	// 清理已过期的本地封禁，防止内存无限增长
	now := time.Now().Unix()
	for ip, until := range p.localBan {
		if until <= now {
			delete(p.localBan, ip)
		}
	}

	if !p.cfg.ProxyEnabled() {
		p.running.Store(false)
		return nil
	}
	forwards, err := p.store.ListForwards(true)
	if err != nil {
		return err
	}
	for _, f := range forwards {
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(f.ListenPort))
		if err != nil {
			p.log.Warn("转发监听失败", "port", f.ListenPort, "err", err)
			continue
		}
		p.listeners[f.ListenPort] = ln
		p.log.Info("转发监听已启动", "listen", f.ListenPort,
			"backend", net.JoinHostPort(f.BackendIP, strconv.Itoa(f.BackendPort)),
			"label", f.Label)
		go p.serve(ln, f)
	}
	p.running.Store(len(p.listeners) > 0)
	return nil
}

// dialBackend 建立到后端的纯 TCP 连接。port-guard 只做透明转发，
// 不参与任何应用层加密，TLS 由客户端与后端服务自己负责。
func (p *Server) dialBackend(backend string) (net.Conn, error) {
	return net.DialTimeout("tcp", backend, 5*time.Second)
}

// serve 是单个端口的 Accept 循环。
// 关键：Accept 出错不再直接退出——临时错误退避重试，意外中断则尝试重建监听器，
// 避免一次异常就让转发端口永久失效（表现为 telnet 不通、页面不再产生日志）。
func (p *Server) serve(ln net.Listener, f store.Forward) {
	backoff := 10 * time.Millisecond
	for {
		conn, err := ln.Accept()
		if err != nil {
			// Reload/Stop 已用新 listener 替换本端口时，本次退出是预期行为。
			p.mu.Lock()
			current := p.listeners[f.ListenPort]
			p.mu.Unlock()
			if current != ln {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Temporary() {
				p.log.Warn("转发监听暂时性错误，稍后重试", "port", f.ListenPort, "err", err)
				time.Sleep(backoff)
				if backoff < time.Second {
					backoff *= 2
				}
				continue
			}
			p.log.Warn("转发监听异常中断，尝试重建", "port", f.ListenPort, "err", err)
			p.rebuild(ln, f)
			return
		}
		backoff = 10 * time.Millisecond
		go p.handle(conn, f)
	}
}

// rebuild 在某个监听器意外中断后重建同一端口的监听，并让新的 serve 循环接管。
func (p *Server) rebuild(old net.Listener, f store.Forward) {
	_ = old.Close()
	p.mu.Lock()
	if p.listeners[f.ListenPort] != old {
		p.mu.Unlock()
		return // Reload/Stop 期间已被替换，交给新循环处理
	}
	ln, err := net.Listen("tcp", ":"+strconv.Itoa(f.ListenPort))
	if err != nil {
		delete(p.listeners, f.ListenPort)
		p.running.Store(len(p.listeners) > 0)
		p.mu.Unlock()
		p.log.Error("重建转发监听失败", "port", f.ListenPort, "err", err)
		return
	}
	p.listeners[f.ListenPort] = ln
	p.mu.Unlock()
	p.log.Info("转发监听已重建", "listen", f.ListenPort)
	go p.serve(ln, f)
}

func (p *Server) handle(conn net.Conn, f store.Forward) {
	defer conn.Close()
	start := time.Now()
	p.total.Add(1)

	srcIP := ""
	if addr, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		srcIP = addr.IP.String()
	}
	backend := net.JoinHostPort(f.BackendIP, strconv.Itoa(f.BackendPort))

	// 1) 白名单/私网：保护名单直接放行，不做攻击判定。
	//    但私网来源命中白名单正是"源 IP 透传失效"的 fail-open 特征，需醒目告警。
	if srcIP != "" && p.cfg.IsProtected(srcIP) {
		p.checkPassthrough(srcIP, f.ListenPort)
		p.forward(conn, backend, srcIP, f, start, "白名单放行")
		return
	}

	// 2) 来源地区限制：仅对公网 IP 生效；白名单/私网已在上面放行。
	if srcIP != "" && p.geo != nil && !p.geo.Allows(srcIP, p.cfg.GeoMode()) {
		p.blocked.Add(1)
		p.record(start, srcIP, f, backend, "地区限制拒绝", time.Since(start))
		p.log.Info("代理拦截非允许地区 IP", "ip", srcIP, "listen", f.ListenPort, "mode", p.cfg.GeoMode())
		// 地区拒绝也拉黑：首次命中时写封禁记录（封禁管理页可见）+ 本地即时封禁。
		// 已在本表则跳过，避免每个连接都查库/起协程；动作仍显示「地区限制拒绝」以保留原因。
		if p.onGeoDeny != nil && !p.isLocallyBanned(srcIP) {
			p.onGeoDeny(srcIP, f.ListenPort)
		}
		return
	}

	// 3) 已封禁 IP：本地封禁表优先（告警回调直接写入），
	//    其次查数据库里的封禁记录（手工封禁 / 引擎告警封禁）。
	if srcIP != "" && p.isLocallyBanned(srcIP) {
		p.blocked.Add(1)
		p.record(start, srcIP, f, backend, "本地封禁拒绝", time.Since(start))
		p.log.Info("代理本地拦截封禁 IP", "ip", srcIP, "listen", f.ListenPort)
		return
	}
	if srcIP != "" {
		if b, err := p.store.GetBan(srcIP); err == nil && b != nil && b.Active && b.ExpiresAt > time.Now().Unix() {
			p.blocked.Add(1)
			p.record(start, srcIP, f, backend, "封禁拒绝", time.Since(start))
			p.log.Info("代理拦截已封禁 IP", "ip", srcIP, "listen", f.ListenPort)
			return
		}
	}

	// 4) 送检测引擎：连接频率 / 多端口扫描等规则在此判定
	if srcIP != "" {
		if p.eng.Feed(detector.Observation{
			Kind: detector.KindConn, IP: srcIP, Port: f.ListenPort, Proto: "tcp",
			Detail: "代理转发 " + f.Label,
		}) {
			// 引擎已判定攻击：本次连接也不放行（告警回调会同步写入封禁记录）
			p.blocked.Add(1)
			p.record(start, srcIP, f, backend, "检测拦截", time.Since(start))
			p.log.Warn("代理拦截攻击连接", "ip", srcIP, "listen", f.ListenPort)
			return
		}
	}

	// 5) 每 IP 并发连接上限：防瞬间并发打满后端 MaxStartups（如 SSH 的 10 路限制）。
	//    仅对走到转发阶段的公网 IP 生效；白名单/地区/封禁/检测拦截已在前面 return。
	if limit := p.cfg.MaxConnsPerIP(); limit > 0 && srcIP != "" && !p.acquireConn(srcIP, limit) {
		p.blocked.Add(1)
		p.record(start, srcIP, f, backend, "并发超限拒绝", time.Since(start))
		p.log.Warn("代理拒绝：单 IP 并发连接超限", "ip", srcIP, "listen", f.ListenPort, "limit", limit)
		return
	}
	defer p.releaseConn(srcIP)

	p.forward(conn, backend, srcIP, f, start, "转发")
}

func (p *Server) forward(conn net.Conn, backend string, srcIP string, f store.Forward, start time.Time, action string) {
	upstream, err := p.dialBackend(backend)
	if err != nil {
		p.record(start, srcIP, f, backend, "后端不可达", time.Since(start))
		p.log.Warn("转发后端不可达", "listen", f.ListenPort, "backend", backend, "err", err)
		return
	}
	defer upstream.Close()
	p.active.Add(1)
	defer p.active.Add(-1)

	// 连接一建立就写日志，长连接（SSH/RDP）也能立刻在页面看到
	recID := p.record(start, srcIP, f, backend, action, 0)

	// NoDelay 减少小包延迟（SSH/RDP 交互场景）
	setNoDelay(conn)
	setNoDelay(upstream)

	var wg sync.WaitGroup
	wg.Add(2)
	var connBytes atomic.Uint64 // 本连接的双向传输字节数，用于短连接判定
	pump := func(dst, src net.Conn) {
		defer wg.Done()
		n, err := io.Copy(dst, src)
		p.bytes.Add(uint64(n))
		connBytes.Add(uint64(n))
		if err != nil {
			// 任一方向异常时立即关闭两端，避免另一方向的 io.Copy 永久阻塞
			_ = conn.Close()
			_ = upstream.Close()
			return
		}
		// 半关闭：让对端读完剩余数据
		closeWrite(dst)
	}
	go pump(upstream, conn)
	go pump(conn, upstream)
	wg.Wait()
	elapsed := time.Since(start)
	p.finishRecord(recID, elapsed)

	// 短连接判定：只对公网 IP 生效（白名单/私网在 handle 阶段已放行），
	// 且检测总开关开启、有源 IP 时才统计。命中后由引擎累计，超阈值再封禁。
	if srcIP != "" && !p.cfg.IsProtected(srcIP) && p.cfg.DetectionEnabled() &&
		elapsed < shortConnMaxDuration && connBytes.Load() < shortConnMaxBytes {
		p.eng.Feed(detector.Observation{
			Kind: detector.KindShortConn, IP: srcIP, Port: f.ListenPort, Proto: "tcp",
			Detail: "低流量短连接 " + elapsed.Round(time.Millisecond).String() + " / " +
				strconv.FormatUint(connBytes.Load(), 10) + "B",
		})
	}
}

// setNoDelay 对 TCP 连接关闭 Nagle 算法。
func setNoDelay(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
}

// closeWrite 对 TCP 连接做半关闭，让对端读完剩余数据。
func closeWrite(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
}

// record 立即写入一条日志并返回其 ID，便于连接关闭后回填耗时。
// 环形缓冲写入为 O(1)：覆盖最旧一条时同步清理其 ID 索引。
func (p *Server) record(start time.Time, ip string, f store.Forward, backend, action string, d time.Duration) uint64 {
	id := p.recSeq.Add(1)
	duration := "连接中"
	if d > 0 {
		duration = d.Round(time.Millisecond).String()
	}
	rec := ConnRecord{
		ID:       id,
		Time:     start.Format("2006-01-02 15:04:05"),
		IP:       ip,
		Country:  p.geo.Country(ip),
		Listen:   f.ListenPort,
		Backend:  backend,
		Action:   action,
		Duration: duration,
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.recLen == maxConnRecords {
		// 即将覆盖的最旧一条，先从索引移除
		delete(p.recIdx, p.recBuf[p.recHead].ID)
	} else {
		p.recLen++
	}
	p.recBuf[p.recHead] = rec
	p.recIdx[id] = p.recHead
	p.recHead = (p.recHead + 1) % maxConnRecords
	return id
}

// finishRecord 在连接结束后把「连接中」替换为真实耗时（通过 ID 索引 O(1) 定位）。
func (p *Server) finishRecord(id uint64, d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if slot, ok := p.recIdx[id]; ok {
		p.recBuf[slot].Duration = d.Round(time.Millisecond).String()
	}
}

// Records 返回最近的转发日志（最新在前）。limit<=0 表示最多返回全部 1000 条。
func (p *Server) Records(limit int) []ConnRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.recLen
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]ConnRecord, n)
	for i := 0; i < n; i++ {
		slot := (p.recHead - 1 - i + maxConnRecords) % maxConnRecords
		out[i] = p.recBuf[slot]
	}
	return out
}

// ClearRecords 手动清空内存中的转发日志。
func (p *Server) ClearRecords() {
	p.mu.Lock()
	p.recBuf = [maxConnRecords]ConnRecord{}
	p.recHead = 0
	p.recLen = 0
	p.recIdx = make(map[uint64]int)
	p.mu.Unlock()
}

func (p *Server) Stop() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ln := range p.listeners {
		_ = ln.Close()
	}
	p.listeners = make(map[int]net.Listener)
	p.running.Store(false)
}

// Stats 返回代理运行状态与最近连接。
func (p *Server) Stats() map[string]any {
	// 概览页只需要少量记录，完整日志走 /api/forwards/logs
	records := p.Records(30)
	p.mu.Lock()
	ports := make([]int, 0, len(p.listeners))
	for port := range p.listeners {
		ports = append(ports, port)
	}
	p.mu.Unlock()
	return map[string]any{
		"running": p.running.Load(),
		"enabled": p.cfg.ProxyEnabled(),
		"ports":   ports,
		"total":   p.total.Load(),
		"blocked": p.blocked.Load(),
		"active":  p.active.Load(),
		"bytes":   p.bytes.Load(),
		"records": records,
	}
}
