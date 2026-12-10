package proxy

import (
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/zxkbazinga/port-guard/internal/config"
	"github.com/zxkbazinga/port-guard/internal/detector"
	"github.com/zxkbazinga/port-guard/internal/store"
)

func testSetup(t *testing.T) (*config.Config, *store.Store, *detector.Engine, *slog.Logger) {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cfg, err := config.New(s)
	if err != nil {
		t.Fatal(err)
	}
	_ = cfg.Update(map[string]any{"proxy_enabled": true, "detection_enabled": false})
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := detector.New(cfg, log, nil)
	return cfg, s, eng, log
}

// remoteAddrConn 用于测试：让 handle 认为连接来自指定公网 IP。
type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c *remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

// TestRecordRingBuffer 验证环形缓冲的顺序、上限、耗时回填与清空语义。
func TestRecordRingBuffer(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	p := New(cfg, log, eng, s)
	f := store.Forward{ListenPort: 22300}

	// 写满并超出容量，验证上限与顺序（最新在前）
	total := maxConnRecords + 5
	ids := make([]uint64, total)
	for i := 0; i < total; i++ {
		ids[i] = p.record(time.Now(), "1.2.3.4", f, "1.1.1.1:80", "转发", 0)
	}
	recs := p.Records(0)
	if len(recs) != maxConnRecords {
		t.Fatalf("记录数应为上限 %d，实际 %d", maxConnRecords, len(recs))
	}
	if recs[0].ID != ids[total-1] {
		t.Errorf("第一条应为最新记录 %d，实际 %d", ids[total-1], recs[0].ID)
	}
	if recs[len(recs)-1].ID != ids[5] {
		t.Errorf("最后一条应为第 6 条记录 %d，实际 %d", ids[5], recs[len(recs)-1].ID)
	}

	// 回填仍有效的记录耗时
	p.finishRecord(ids[total-1], 1500*time.Millisecond)
	if got := p.Records(1)[0].Duration; got != "1.5s" {
		t.Errorf("耗时回填失败，got %q", got)
	}
	// 已被覆盖的旧 ID 回填不应影响任何记录
	p.finishRecord(ids[0], time.Second)

	// limit 限制
	if got := len(p.Records(10)); got != 10 {
		t.Errorf("limit=10 应返回 10 条，实际 %d", got)
	}

	p.ClearRecords()
	if got := len(p.Records(0)); got != 0 {
		t.Errorf("清空后应为空，实际 %d", got)
	}
}

func TestGeoRestrictionRejectsForeignIP(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	if err := cfg.Update(map[string]any{"geo_mode": "cn"}); err != nil {
		t.Fatal(err)
	}
	p := New(cfg, log, eng, s)

	var hookIPs []string
	p.SetGeoDenyHook(func(ip string, _ int) { hookIPs = append(hookIPs, ip) })

	client, server := net.Pipe()
	defer client.Close()
	conn := &remoteAddrConn{Conn: server, remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 55555}}
	p.handle(conn, store.Forward{ListenPort: 22300, BackendIP: "127.0.0.1", BackendPort: 1})

	records := p.Records(5)
	if len(records) == 0 || records[0].Action != "地区限制拒绝" {
		t.Fatalf("期望境外 IP 被地区规则拦截，实际记录：%+v", records)
	}
	if records[0].Country != "美国" {
		t.Fatalf("期望日志带归属地「美国」，实际 %q", records[0].Country)
	}
	// 地区拒绝应触发一次封禁回调；未注入回调的 IP 不应被误拉黑
	if len(hookIPs) != 1 || hookIPs[0] != "8.8.8.8" {
		t.Fatalf("期望触发一次地区封禁回调(8.8.8.8)，实际：%v", hookIPs)
	}
}

// TestGeoDenyBlockHook 验证地区拒绝回调确实写入本地封禁表，
// 且同一 IP 的后续连接不会重复触发回调（避免连接洪水下的重复查库/写库）。
func TestGeoDenyBlockHook(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	if err := cfg.Update(map[string]any{"geo_mode": "cn"}); err != nil {
		t.Fatal(err)
	}
	p := New(cfg, log, eng, s)
	calls := 0
	p.SetGeoDenyHook(func(ip string, _ int) {
		calls++
		p.Block(ip, 0)
	})

	f := store.Forward{ListenPort: 22300, BackendIP: "127.0.0.1", BackendPort: 1}
	for i := 0; i < 5; i++ {
		client, server := net.Pipe()
		conn := &remoteAddrConn{Conn: server, remote: &net.TCPAddr{IP: net.ParseIP("8.8.8.8"), Port: 55555}}
		p.handle(conn, f)
		client.Close()
	}
	if calls != 1 {
		t.Fatalf("期望同一 IP 只触发一次封禁回调，实际 %d 次", calls)
	}
	if !p.isLocallyBanned("8.8.8.8") {
		t.Fatal("地区拒绝回调后 IP 应进入本地封禁表")
	}
}

// TestShortConnDetectionEndToEnd 模拟公网 IP 反复建立"连上即断、零传输"的连接
// （爆破/批量探测特征），验证累计达到阈值后由引擎产生 short_conn 告警。
func TestShortConnDetectionEndToEnd(t *testing.T) {
	cfg, s, _, log := testSetup(t)
	if err := cfg.Update(map[string]any{
		"detection_enabled": true, "geo_mode": "off",
		"short_conn_threshold": 8, "alert_cooldown_seconds": 300,
	}); err != nil {
		t.Fatal(err)
	}
	var alerts []detector.Alert
	eng := detector.New(cfg, log, func(a detector.Alert) { alerts = append(alerts, a) })

	// 后端：接受后立即关闭，制造零传输短连接
	bl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bl.Close()
	backendPort := bl.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, e := bl.Accept()
			if e != nil {
				return
			}
			_ = c.Close()
		}
	}()

	p := New(cfg, log, eng, s)
	f := store.Forward{ListenPort: 22300, BackendIP: "127.0.0.1", BackendPort: backendPort}
	src := &net.TCPAddr{IP: net.ParseIP("223.5.5.5"), Port: 40000} // 中国大陆公网 IP，非白名单
	for i := 0; i < 8; i++ {
		client, server := net.Pipe()
		src.Port = 40000 + i
		conn := &remoteAddrConn{Conn: server, remote: src}
		_ = client.Close() // 客户端立刻断开 => 零传输短连接
		p.handle(conn, f)
	}

	if len(alerts) != 1 {
		t.Fatalf("期望 1 条短连接告警，实际 %d 条", len(alerts))
	}
	if alerts[0].Rule != "short_conn" {
		t.Fatalf("期望 short_conn，实际 %s", alerts[0].Rule)
	}
	if alerts[0].IP != "223.5.5.5" {
		t.Fatalf("IP 错误: %s", alerts[0].IP)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestForwardEcho(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	backendPort := freePort(t)
	listenPort := freePort(t)

	// 后端回声服务
	bl, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", backendPort))
	if err != nil {
		t.Fatal(err)
	}
	defer bl.Close()
	go func() {
		for {
			c, err := bl.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				buf := make([]byte, 128)
				n, _ := c.Read(buf)
				c.Write(buf[:n])
			}()
		}
	}()

	_ = s.UpsertForward(store.Forward{
		ListenPort: listenPort, BackendIP: "127.0.0.1", BackendPort: backendPort,
		Protocol: "tcp", Enabled: true,
	})
	p := New(cfg, log, eng, s)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", listenPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "hello-proxy")
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 128)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	if string(buf[:n]) != "hello-proxy" {
		t.Fatalf("回声不符: %q", string(buf[:n]))
	}
	st := p.Stats()
	if st["total"].(uint64) != 1 {
		t.Fatalf("期望 total=1，实际 %v", st["total"])
	}
}

func TestLocalBanLifecycle(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	p := New(cfg, log, eng, s)

	if p.isLocallyBanned("8.8.8.8") {
		t.Fatal("初始不应封禁")
	}
	p.Block("8.8.8.8", 5)
	if !p.isLocallyBanned("8.8.8.8") {
		t.Fatal("Block 后应封禁")
	}
	if p.isLocallyBanned("1.1.1.1") {
		t.Fatal("其他 IP 不应被封禁")
	}
	p.Unblock("8.8.8.8")
	if p.isLocallyBanned("8.8.8.8") {
		t.Fatal("Unblock 后应解封")
	}

	// 过期封禁自动失效
	p.mu.Lock()
	p.localBan["9.9.9.9"] = time.Now().Add(-time.Minute).Unix()
	p.mu.Unlock()
	if p.isLocallyBanned("9.9.9.9") {
		t.Fatal("过期封禁不应生效")
	}

	// 0 分钟使用全局封禁时长（默认 30 分钟），不应永久封禁
	p.Block("5.5.5.5", 0)
	if !p.isLocallyBanned("5.5.5.5") {
		t.Fatal("0 分钟应使用全局封禁时长，应生效")
	}
	p.mu.Lock()
	until := p.localBan["5.5.5.5"]
	p.mu.Unlock()
	if until > time.Now().Add(31*time.Minute).Unix() {
		t.Fatalf("0 分钟不应超过全局时长，实际到期 %d", until)
	}
}

func TestRecordCapAndClear(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	p := New(cfg, log, eng, s)
	backend := "127.0.0.1:22"
	f := store.Forward{ListenPort: 22300}
	start := time.Now()
	for i := 0; i < maxConnRecords+50; i++ {
		p.record(start, "8.8.8.8", f, backend, "转发", time.Millisecond)
	}
	if got := len(p.Records(0)); got != maxConnRecords {
		t.Fatalf("日志应保留 %d 条，实际 %d", maxConnRecords, got)
	}
	if got := len(p.Records(10)); got != 10 {
		t.Fatalf("limit=10 应返回 10 条，实际 %d", got)
	}
	p.ClearRecords()
	if got := len(p.Records(0)); got != 0 {
		t.Fatalf("清空后应为 0 条，实际 %d", got)
	}

	id := p.record(start, "1.1.1.1", f, backend, "转发", 0)
	rows := p.Records(1)
	if len(rows) != 1 || rows[0].Duration != "连接中" {
		t.Fatalf("连接建立时应立即显示「连接中」，实际 %+v", rows)
	}
	p.finishRecord(id, 1500*time.Millisecond)
	rows = p.Records(1)
	if len(rows) != 1 || rows[0].Duration != "1.5s" {
		t.Fatalf("连接结束后应回填耗时，实际 %+v", rows)
	}
}

func TestDisabledForwardNotListened(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	port := freePort(t)
	_ = s.UpsertForward(store.Forward{
		ListenPort: port, BackendIP: "127.0.0.1", BackendPort: 12345,
		Protocol: "tcp", Enabled: false,
	})
	p := New(cfg, log, eng, s)
	if err := p.Reload(); err != nil {
		t.Fatal(err)
	}
	defer p.Stop()
	st := p.Stats()
	if len(st["ports"].([]int)) != 0 {
		t.Fatalf("停用的规则不应监听，实际 %v", st["ports"])
	}
}

// fatalAcceptError 模拟一次非临时 Accept 故障。
type fatalAcceptError struct{}

func (fatalAcceptError) Error() string { return "simulated accept failure" }

// failOnceListener 在第一次 Accept 时返回致命错误，之后恢复正常。
type failOnceListener struct {
	net.Listener
	failed bool
}

func (l *failOnceListener) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, fatalAcceptError{}
	}
	return l.Listener.Accept()
}

// TestServeRebuildsAfterAcceptError 验证 Accept 遇到非临时错误后端口会自动重建，
// 而不是像旧实现那样直接退出、让端口永久失效。
func TestServeRebuildsAfterAcceptError(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	port := freePort(t)

	realLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer realLn.Close()

	flaky := &failOnceListener{Listener: realLn}
	p := New(cfg, log, eng, s)
	f := store.Forward{ListenPort: port, BackendIP: "127.0.0.1", BackendPort: 1}
	p.mu.Lock()
	p.listeners[port] = flaky
	p.mu.Unlock()

	go p.serve(flaky, f)
	defer func() {
		p.mu.Lock()
		for lnPort, ln := range p.listeners {
			_ = ln.Close()
			delete(p.listeners, lnPort)
		}
		p.mu.Unlock()
	}()

	// 等 serve 检测到错误并重建监听器。
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		p.mu.Lock()
		cur := p.listeners[port]
		p.mu.Unlock()
		if cur != flaky {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	p.mu.Lock()
	cur := p.listeners[port]
	p.mu.Unlock()
	if cur == flaky {
		t.Fatal("Accept 出错后监听器未被重建")
	}

	// 重建后的端口应能接受连接（后端 1 端口不可达，但 total 会计数）。
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("重建后端口应可连接: %v", err)
	}
	_ = conn.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.Stats()["total"].(uint64) >= 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("重建后的连接未被转发处理")
}

// temporaryAcceptError 模拟临时性 Accept 错误（如文件描述符瞬时不足）。
type temporaryAcceptError struct{}

func (temporaryAcceptError) Error() string   { return "temporary accept error" }
func (temporaryAcceptError) Temporary() bool { return true }
func (temporaryAcceptError) Timeout() bool   { return false }

// flakyListener 在前 remaining 次 Accept 时返回临时错误，之后恢复正常。
type flakyListener struct {
	net.Listener
	remaining int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.remaining > 0 {
		l.remaining--
		return nil, temporaryAcceptError{}
	}
	return l.Listener.Accept()
}

// TestServeRetriesTemporaryAcceptError 验证临时性 Accept 错误会退避重试，
// 而不是让端口永久失效。
func TestServeRetriesTemporaryAcceptError(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	port := freePort(t)

	realLn, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer realLn.Close()

	flaky := &flakyListener{Listener: realLn, remaining: 2}
	p := New(cfg, log, eng, s)
	f := store.Forward{ListenPort: port, BackendIP: "127.0.0.1", BackendPort: 1}
	p.mu.Lock()
	p.listeners[port] = flaky
	p.mu.Unlock()

	go p.serve(flaky, f)
	defer func() {
		p.mu.Lock()
		for lnPort, ln := range p.listeners {
			_ = ln.Close()
			delete(p.listeners, lnPort)
		}
		p.mu.Unlock()
	}()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("临时错误后端口应仍可连接: %v", err)
	}
	_ = conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if p.Stats()["total"].(uint64) >= 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("临时错误重试后连接未被转发处理")
}

// TestPerIPConcurrencyLimit 验证每 IP 并发上限：达到上限后拒绝新连接，
// 释放名额后又能接受；limit<=0 时不限制。
func TestPerIPConcurrencyLimit(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	p := New(cfg, log, eng, s)
	const ip = "223.5.5.5"

	if !p.acquireConn(ip, 2) {
		t.Fatal("第 1 个名额应获取成功")
	}
	if !p.acquireConn(ip, 2) {
		t.Fatal("第 2 个名额应获取成功")
	}
	if p.acquireConn(ip, 2) {
		t.Fatal("第 3 个名额应被拒绝（已达上限 2）")
	}
	if got := p.connCountFor(ip); got != 2 {
		t.Fatalf("并发计数 = %d, want 2", got)
	}
	p.releaseConn(ip)
	if got := p.connCountFor(ip); got != 1 {
		t.Fatalf("释放后计数 = %d, want 1", got)
	}
	if !p.acquireConn(ip, 2) {
		t.Fatal("释放一个名额后应能再次获取")
	}
	p.releaseConn(ip)
	p.releaseConn(ip)
	if got := p.connCountFor(ip); got != 0 {
		t.Fatalf("全部释放后计数 = %d, want 0", got)
	}
	// limit<=0 不限制
	for i := 0; i < 20; i++ {
		if !p.acquireConn(ip, 0) {
			t.Fatal("limit=0 不应限制")
		}
	}
}

// TestPassthroughAlertHook 验证转发端口收到私网来源时触发透传自检告警，
// 且同一 IP 有节流（10 分钟内只告警一次），关闭开关后不触发。
func TestPassthroughAlertHook(t *testing.T) {
	cfg, s, eng, log := testSetup(t)
	p := New(cfg, log, eng, s)
	var hits int
	p.SetPassthroughAlertHook(func(ip string, port int) { hits++ })

	// 私网网桥网关地址 → 触发告警
	p.checkPassthrough("172.18.20.1", 22300)
	if hits != 1 {
		t.Fatalf("私网来源应触发 1 次告警，实际 %d", hits)
	}
	// 同一 IP 立刻重连 → 节流，不再告警
	p.checkPassthrough("172.18.20.1", 22300)
	if hits != 1 {
		t.Fatalf("节流期内不应重复告警，实际 %d", hits)
	}
	// 公网 IP → 不触发
	p.checkPassthrough("223.5.5.5", 22300)
	if hits != 1 {
		t.Fatalf("公网来源不应触发告警，实际 %d", hits)
	}
	// 关闭自检后，新的私网 IP 也不触发
	if err := cfg.Update(map[string]any{"passthrough_check_enabled": false}); err != nil {
		t.Fatal(err)
	}
	p.checkPassthrough("10.9.8.7", 22300)
	if hits != 1 {
		t.Fatalf("关闭自检后不应告警，实际 %d", hits)
	}
}
