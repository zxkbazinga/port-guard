// Package ban 管理封禁生命周期：收到告警 → 记录本地封禁 → 到期自动解封。
// 串联代理模式下封禁在代理的 accept 阶段生效，不再依赖爱快封禁 API。
package ban

import (
	"context"
	"log/slog"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zxkbazinga/port-guard/internal/config"
	"github.com/zxkbazinga/port-guard/internal/detector"
	"github.com/zxkbazinga/port-guard/internal/notify"
	"github.com/zxkbazinga/port-guard/internal/store"
)

// Manager 负责执行与解除本地封禁。
type Manager struct {
	cfg    *config.Config
	log    *slog.Logger
	store  *store.Store
	notify *notify.Notifier
	// onEscalated 在累进封禁确定时长后回调，用于覆盖代理本地封禁的时长。
	onEscalated func(ip string, minutes int)
	mu          sync.Mutex
	cancel      context.CancelFunc
	banned      atomic.Uint64
}

func New(cfg *config.Config, log *slog.Logger, s *store.Store) *Manager {
	return &Manager{cfg: cfg, log: log, store: s}
}

// SetNotifier 注入钉钉通知器；须在处理告警前调用。
func (m *Manager) SetNotifier(n *notify.Notifier) { m.notify = n }

func (m *Manager) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()
	go m.expiryLoop(ctx)
}

// HandleAlert 处理检测引擎的告警：校验白名单 → 计算累进时长 → 写本地封禁 → 记录事件。
func (m *Manager) HandleAlert(a detector.Alert) {
	if m.cfg.IsProtected(a.IP) {
		m.log.Debug("告警 IP 在保护名单中，跳过封禁", "ip", a.IP)
		return
	}
	if existing, _ := m.store.GetBan(a.IP); existing != nil && existing.Active && existing.ExpiresAt > time.Now().Unix() {
		m.log.Debug("IP 已在封禁中，跳过重复封禁", "ip", a.IP)
		return
	}

	minutes, violation := m.decideMinutes(a.IP)
	now := time.Now()
	_ = m.store.UpsertBan(store.Ban{
		IP: a.IP, Reason: a.Reason + " (" + a.Rule + ")",
		CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Duration(minutes) * time.Minute).Unix(),
		Duration: minutes, Source: a.Rule, RuleID: "", Active: true,
	})
	suffix := ""
	if violation > 1 {
		suffix = "（第 " + strconv.Itoa(violation) + " 次违规，累进加重）"
	}
	_ = m.store.AddEvent(store.Event{
		Type: "attack", IP: a.IP, Port: a.Port, Protocol: a.Proto,
		Reason: a.Reason, Detail: a.Evidence,
		Action: "封禁 " + time.Duration(minutes).String() + " (本地代理)" + suffix,
	})
	m.banned.Add(1)
	m.sendNotice(a.IP, a.Reason, a.Rule, a.Port, a.Proto, minutes, "attack", violation)

	// 累进后的时长同步到代理的即时封禁表，否则本地封禁仍是基础时长
	// （告警回调里 proxy.Block 用的是默认时长，这里用累进后的时长覆盖延长）。
	if m.onEscalated != nil && violation > 1 {
		m.onEscalated(a.IP, minutes)
	}
}

// decideMinutes 根据累进配置算出本次应封禁的分钟数与累计违规次数。
// 关闭累进或基础时长为 0（永久）时不做阶梯递增。
func (m *Manager) decideMinutes(ip string) (minutes, violation int) {
	esc := m.cfg.EscalationSettings()
	if !esc.Enabled || esc.BaseMinutes <= 0 {
		return esc.BaseMinutes, 1
	}
	count, err := m.store.BumpOffender(ip, esc.ResetHours)
	if err != nil {
		m.log.Warn("累计违规次数写入失败，按基础时长封禁", "ip", ip, "err", err)
		return esc.BaseMinutes, 1
	}
	if count < 1 {
		count = 1
	}
	idx := count - 1
	if idx >= len(esc.Steps) {
		idx = len(esc.Steps) - 1
	}
	return esc.Steps[idx], count
}

// SetEscalationHook 设置累进时长确定后同步代理本地封禁的回调（须在处理告警前调用）。
func (m *Manager) SetEscalationHook(fn func(ip string, minutes int)) { m.onEscalated = fn }

// sendNotice 只在封禁已落库后触发，通知失败不影响封禁本身。
func (m *Manager) sendNotice(ip, reason, rule string, port int, proto string, minutes int, source string, violation int) {
	if m.notify == nil {
		return
	}
	m.notify.Ban(notify.BanInfo{
		IP: ip, Reason: reason, Rule: rule, Port: port, Proto: proto,
		Minutes: minutes, Source: source, ViolationCount: violation,
	})
}

// ManualBan 手工封禁 IP。
func (m *Manager) ManualBan(ip string, minutes int, reason string) error {
	if m.cfg.IsProtected(ip) {
		return &ProtectedError{IP: ip}
	}
	if minutes <= 0 {
		minutes = m.cfg.BanMinutes()
	}
	now := time.Now()
	if err := m.store.UpsertBan(store.Ban{
		IP: ip, Reason: reason, CreatedAt: now.Unix(),
		ExpiresAt: now.Add(time.Duration(minutes) * time.Minute).Unix(),
		Duration:  minutes, Source: "manual", RuleID: "", Active: true,
	}); err != nil {
		return err
	}
	if err := m.store.AddEvent(store.Event{Type: "manual_ban", IP: ip, Reason: reason,
		Action: "手工封禁 " + time.Duration(minutes).String()}); err != nil {
		return err
	}
	m.sendNotice(ip, reason, "", 0, "", minutes, "manual", 1)
	return nil
}

// Unban 手工解封 IP。
func (m *Manager) Unban(ip string) error {
	b, err := m.store.GetBan(ip)
	if err != nil {
		return err
	}
	// 无论封禁记录是否存在都清零累进计数：封禁可能已到期被清理，
	// 但计数仍在，手工解封应给一次"改过"机会。
	_ = m.store.ResetOffender(ip)
	if b == nil {
		return nil
	}
	if err := m.store.DeactivateBan(ip); err != nil {
		return err
	}
	return m.store.AddEvent(store.Event{Type: "unban", IP: ip, Reason: "手工解除封禁", Action: "解封"})
}

// expiryLoop 每 5 秒检查一次到期封禁并自动解除本地状态。
func (m *Manager) expiryLoop(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			bans, err := m.store.ListBans(true)
			if err != nil {
				continue
			}
			now := time.Now().Unix()
			for _, b := range bans {
				if b.ExpiresAt > now {
					continue
				}
				_ = m.store.DeactivateBan(b.IP)
				_ = m.store.AddEvent(store.Event{Type: "expire", IP: b.IP, Reason: "封禁到期自动解除", Action: "解封"})
				m.log.Info("封禁到期自动解除", "ip", b.IP)
			}
		}
	}
}

func (m *Manager) Stop() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cancel != nil {
		m.cancel()
	}
}

func (m *Manager) Stats() map[string]any {
	return map[string]any{"banned_total": m.banned.Load()}
}

type ProtectedError struct{ IP string }

func (e *ProtectedError) Error() string { return "IP " + e.IP + " 在保护名单内，拒绝封禁" }
