package ban

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zxkbazinga/port-guard/internal/config"
	"github.com/zxkbazinga/port-guard/internal/detector"
	"github.com/zxkbazinga/port-guard/internal/notify"
	"github.com/zxkbazinga/port-guard/internal/store"
)

// TestNewBanNotifies 验证只有真正新增的封禁才推送钉钉，重复告警与保护名单不推送。
func TestNewBanNotifies(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "ban-notify.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg, err := config.New(s)
	if err != nil {
		t.Fatal(err)
	}

	received := make(chan string, 8)
	var calls atomic.Int32
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		calls.Add(1)
		select {
		case received <- string(raw):
		default:
		}
		_, _ = w.Write([]byte(`{"errcode":0,"errmsg":"ok"}`))
	}))
	defer hook.Close()
	if err := cfg.Update(map[string]any{"dingtalk_enabled": true, "dingtalk_webhook": hook.URL}); err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	n := notify.New(cfg, log)
	n.Start()
	defer n.Stop()

	m := New(cfg, log, s)
	m.SetNotifier(n)
	alert := detector.Alert{IP: "66.228.62.150", Port: 22300, Proto: "tcp",
		Rule: "conn_rate", Reason: "连接频率异常", Detail: "60 秒内 80 次连接"}
	m.HandleAlert(alert)
	m.HandleAlert(alert)                                                             // 重复告警已在封禁中，不应重复通知
	m.HandleAlert(detector.Alert{IP: "10.0.0.9", Rule: "port_scan", Reason: "端口扫描"}) // 私网保护名单

	select {
	case body := <-received:
		if !strings.Contains(body, "66.228.62.150") || !strings.Contains(body, "conn_rate") {
			t.Fatalf("通知内容不符: %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到新封禁通知")
	}

	if err := m.ManualBan("8.8.8.8", 15, "手工测试"); err != nil {
		t.Fatal(err)
	}
	select {
	case body := <-received:
		if !strings.Contains(body, "8.8.8.8") || !strings.Contains(body, "手工测试") {
			t.Fatalf("手工封禁通知内容不符: %s", body)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("未收到手工封禁通知")
	}

	if got := calls.Load(); got != 2 {
		t.Fatalf("应恰好发送 2 条通知（新封禁 + 手工封禁），实际 %d", got)
	}
}

// TestEscalationDurations 验证累进封禁：同一 IP 连续违规时长按阶梯递增，
// 计数跨 Manager 重建（模拟容器重启）保持，手工解封后清零。
func TestEscalationDurations(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "escalate.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg, err := config.New(s)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	const ip = "203.0.113.77"

	m := New(cfg, log, s)
	want := []int{30, 60, 240, 1440, 1440} // 第 5 次起固定在最长一级
	for i, expected := range want {
		minutes, violation := m.decideMinutes(ip)
		if minutes != expected {
			t.Errorf("第 %d 次违规时长 = %d, want %d", i+1, minutes, expected)
		}
		if violation != i+1 {
			t.Errorf("第 %d 次违规次数 = %d, want %d", i+1, violation, i+1)
		}
	}

	// 模拟容器重启：用同一个库重建 Manager，计数应延续
	m2 := New(cfg, log, s)
	minutes, violation := m2.decideMinutes(ip)
	if minutes != 1440 || violation != 6 {
		t.Errorf("重启后第 6 次 = %d 分钟/第 %d 次, want 1440/6", minutes, violation)
	}

	// 手工解封清零后，下次违规回到第一级
	if err := m2.Unban(ip); err != nil {
		t.Fatal(err)
	}
	minutes, violation = m2.decideMinutes(ip)
	if minutes != 30 || violation != 1 {
		t.Errorf("解封后 = %d 分钟/第 %d 次, want 30/1", minutes, violation)
	}
}

// TestEscalationDisabledUsesBase 验证关闭累进、或基础时长为 0（永久）时不做阶梯。
func TestEscalationDisabledUsesBase(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "escalate-off.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cfg, err := config.New(s)
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m := New(cfg, log, s)

	if err := cfg.Update(map[string]any{"ban_escalation_enabled": false}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		mins, v := m.decideMinutes("198.51.100.9")
		if mins != 30 || v != 1 {
			t.Errorf("关闭累进后 = %d/%d, want 30/1", mins, v)
		}
	}

	if err := cfg.Update(map[string]any{"ban_escalation_enabled": true, "ban_duration_minutes": 0}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		mins, v := m.decideMinutes("198.51.100.10")
		if mins != 0 || v != 1 {
			t.Errorf("永久封禁时 = %d/%d, want 0/1", mins, v)
		}
	}
}
