package config

import (
	"path/filepath"
	"testing"

	"github.com/zxkbazinga/port-guard/internal/store"
)

func newTestConfig(t *testing.T) *Config {
	t.Helper()
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cfg, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestEnvOverrides(t *testing.T) {
	// 注意：不能在 t.Setenv 之前调用 newTestConfig，因为 New() 会立即 applyEnv
	t.Setenv("PG_BAN_MINUTES", "45")
	t.Setenv("PG_CONN_RATE_THRESHOLD", "99")
	t.Setenv("PG_LOGIN_FAIL_ENABLED", "0")

	cfg := newTestConfig(t)

	if got := cfg.BanMinutes(); got != 45 {
		t.Errorf("PG_BAN_MINUTES: got %d, want 45", got)
	}
	if got := cfg.Thresholds().ConnRate; got != 99 {
		t.Errorf("PG_CONN_RATE_THRESHOLD: got %d, want 99", got)
	}
	if cfg.Thresholds().LoginFailEnabled {
		t.Error("PG_LOGIN_FAIL_ENABLED=0 应关闭登录爆破检测")
	}
}

// TestSavedConfigWinsOverEnv 验证 Web 保存的配置在容器重启后不会被
// ipkg environment 里的默认值覆盖。
func TestSavedConfigWinsOverEnv(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	first, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Update(map[string]any{"ban_duration_minutes": 60, "web_username": "guard"}); err != nil {
		t.Fatal(err)
	}

	// 模拟容器重启：environment 仍带旧默认值
	t.Setenv("PG_BAN_MINUTES", "30")
	t.Setenv("PG_WEB_USERNAME", "admin")
	second, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	if got := second.BanMinutes(); got != 60 {
		t.Errorf("已保存的封禁时长应优先于环境变量，got %d", got)
	}
	if got := second.WebUsername(); got != "guard" {
		t.Errorf("已保存的用户名应优先于环境变量，got %s", got)
	}
}

// TestSavedBoolWinsOverEnv 验证三个布尔开关在 Web 关闭后，容器重启不会被
// ipkg environment 的固定值强制改回（PG_*_ENABLED 漏登记进 envKey 曾导致此问题）。
func TestSavedBoolWinsOverEnv(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "bool.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	first, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Update(map[string]any{
		"detection_enabled": false, "ignore_private_ips": false, "login_fail_enabled": false,
	}); err != nil {
		t.Fatal(err)
	}

	// 模拟容器重启：environment 里三个值仍固定为 1
	t.Setenv("PG_DETECTION_ENABLED", "1")
	t.Setenv("PG_IGNORE_PRIVATE_IPS", "1")
	t.Setenv("PG_LOGIN_FAIL_ENABLED", "1")
	second, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	if second.DetectionEnabled() {
		t.Error("已保存的 detection_enabled=false 应优先于环境变量")
	}
	if second.IgnorePrivate() {
		t.Error("已保存的 ignore_private_ips=false 应优先于环境变量")
	}
	if second.Thresholds().LoginFailEnabled {
		t.Error("已保存的 login_fail_enabled=false 应优先于环境变量")
	}
}

func TestIsProtected(t *testing.T) {
	cfg := newTestConfig(t)
	cases := []struct {
		ip   string
		want bool
	}{
		{"192.168.1.100", true}, // 私网默认忽略
		{"10.0.0.1", true},
		{"127.0.0.1", true},
		{"8.8.8.8", false}, // 公网 IP 可被封禁
		{"1.1.1.1", false},
		{"not-an-ip", true}, // 非法 IP 视为保护
	}
	for _, c := range cases {
		if got := cfg.IsProtected(c.ip); got != c.want {
			t.Errorf("IsProtected(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestGeoMode(t *testing.T) {
	cfg := newTestConfig(t)
	if got := cfg.GeoMode(); got != "cn" {
		t.Fatalf("默认应仅允许中国大陆，got %q", got)
	}
	if err := cfg.Update(map[string]any{"geo_mode": "off"}); err != nil {
		t.Fatal(err)
	}
	if got := cfg.GeoMode(); got != "off" {
		t.Errorf("关闭限制失败，got %q", got)
	}
	if err := cfg.Update(map[string]any{"geo_mode": "bogus"}); err != nil {
		t.Fatal(err)
	}
	if got := cfg.GeoMode(); got != "off" {
		t.Errorf("未知模式应收敛为 off，got %q", got)
	}
}

func TestGeoModeEnv(t *testing.T) {
	t.Setenv("PG_GEO_MODE", "cn_all")
	cfg := newTestConfig(t)
	if got := cfg.GeoMode(); got != "cn_all" {
		t.Errorf("PG_GEO_MODE 未生效，got %q", got)
	}
}

func TestProxyPortRangeClamp(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "range.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	// 超物理上限的结束端口应被夹回上限。
	c, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Update(map[string]any{"proxy_port_start": 22300, "proxy_port_end": 40000}); err != nil {
		t.Fatal(err)
	}
	start, end := c.ProxyPortRange()
	if start != ProxyPortPhysicalMin || end != ProxyPortPhysicalMax {
		t.Fatalf("期望端口池 [%d,%d]，实际 [%d,%d]", ProxyPortPhysicalMin, ProxyPortPhysicalMax, start, end)
	}

	// 在物理范围内的自定义区间应被保留。
	c2, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	if err := c2.Update(map[string]any{"proxy_port_start": 22310, "proxy_port_end": 22320}); err != nil {
		t.Fatal(err)
	}
	start, end = c2.ProxyPortRange()
	if start != 22310 || end != 22320 {
		t.Fatalf("期望自定义端口池 [22310,22320]，实际 [%d,%d]", start, end)
	}
}

// TestEscalationSettings 验证累进阶梯解析：乱序自动升序、去重、非法值剔除，
// 且始终以基础封禁时长作为第一级。
func TestEscalationSettings(t *testing.T) {
	cfg := newTestConfig(t)
	// 默认：启用、阶梯含基础时长、重置 24 小时
	e := cfg.EscalationSettings()
	if !e.Enabled {
		t.Fatal("累进封禁默认应启用")
	}
	want := []int{30, 60, 240, 1440}
	if len(e.Steps) != len(want) {
		t.Fatalf("默认阶梯长度 = %d, want %d (%v)", len(e.Steps), len(want), e.Steps)
	}
	for i := range want {
		if e.Steps[i] != want[i] {
			t.Errorf("默认阶梯[%d] = %d, want %d", i, e.Steps[i], want[i])
		}
	}
	if e.ResetHours != 24 {
		t.Errorf("默认重置小时 = %d, want 24", e.ResetHours)
	}

	// 乱序 + 重复 + 非法值，应升序去重并把基础时长放在首位
	if err := cfg.Update(map[string]any{
		"ban_duration_minutes":       20,
		"ban_escalation_steps":       "120, 20, 60, abc, 60, 0, -5",
		"ban_escalation_reset_hours": 0,
	}); err != nil {
		t.Fatal(err)
	}
	e = cfg.EscalationSettings()
	want2 := []int{20, 60, 120}
	if len(e.Steps) != len(want2) {
		t.Fatalf("阶梯 = %v, want %v", e.Steps, want2)
	}
	for i := range want2 {
		if e.Steps[i] != want2[i] {
			t.Errorf("阶梯[%d] = %d, want %d", i, e.Steps[i], want2[i])
		}
	}
	if e.BaseMinutes != 20 {
		t.Errorf("基础时长 = %d, want 20", e.BaseMinutes)
	}
	if e.ResetHours != 30*24 { // 0 表示永不重置，兜底为 30 天
		t.Errorf("重置小时兜底 = %d, want %d", e.ResetHours, 30*24)
	}
}

// TestSlowWindowNormalize 验证慢速窗口与阈值 0 关闭语义，以及新字段的 Web 保存生效。
func TestSlowWindowNormalize(t *testing.T) {
	cfg := newTestConfig(t)
	// 默认：窗口 600、阈值 0（关闭）
	th := cfg.Thresholds()
	if th.SlowWindow != 600 || th.SlowConn != 0 {
		t.Fatalf("默认慢速窗口 = %d/%d, want 600/0", th.SlowWindow, th.SlowConn)
	}
	// 开启阈值但窗口过小，应被夹回默认 600
	if err := cfg.Update(map[string]any{"slow_window_seconds": 5, "slow_conn_threshold": 30,
		"max_conns_per_ip": 8, "passthrough_check_enabled": false}); err != nil {
		t.Fatal(err)
	}
	th = cfg.Thresholds()
	if th.SlowWindow != 600 {
		t.Errorf("过小窗口应夹回 600, got %d", th.SlowWindow)
	}
	if th.SlowConn != 30 {
		t.Errorf("慢速阈值 = %d, want 30", th.SlowConn)
	}
	if cfg.MaxConnsPerIP() != 8 {
		t.Errorf("并发上限 = %d, want 8", cfg.MaxConnsPerIP())
	}
	if cfg.PassthroughCheckEnabled() {
		t.Error("passthrough_check_enabled 关闭应生效")
	}
}
