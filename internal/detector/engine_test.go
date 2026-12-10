package detector

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/zxkbazinga/port-guard/internal/config"
	"github.com/zxkbazinga/port-guard/internal/store"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	cfg, err := config.New(s)
	if err != nil {
		t.Fatal(err)
	}
	_ = cfg.Update(map[string]any{
		"window_seconds":      60,
		"port_scan_threshold": 4, "conn_rate_threshold": 10,
		"alert_cooldown_seconds": 300,
	})
	return cfg
}

func testEngine(t *testing.T, alerts *[]Alert) (*Engine, *config.Config) {
	t.Helper()
	cfg := testConfig(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng := New(cfg, log, func(a Alert) { *alerts = append(*alerts, a) })
	return eng, cfg
}

func TestPortScan(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	for _, port := range []int{22, 80, 443, 8080} {
		eng.Feed(Observation{Kind: KindConn, IP: "1.1.1.1", Port: port, TS: now})
	}
	if len(alerts) != 1 {
		t.Fatalf("期望 1 条告警，实际 %d", len(alerts))
	}
	if alerts[0].Rule != "port_scan" {
		t.Fatalf("期望 port_scan，实际 %s", alerts[0].Rule)
	}
}

func TestConnRate(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	// conn_rate 阈值 10：第 10 次连接触发
	for i := 0; i < 10; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: "8.8.8.8", Port: 22, TS: now.Add(time.Duration(i) * time.Second)})
	}
	if len(alerts) != 1 {
		t.Fatalf("期望 1 条告警，实际 %d", len(alerts))
	}
	if alerts[0].Rule != "conn_rate" {
		t.Fatalf("期望 conn_rate，实际 %s", alerts[0].Rule)
	}
	if alerts[0].IP != "8.8.8.8" {
		t.Fatalf("IP 错误: %s", alerts[0].IP)
	}
}

func TestShortConnBruteForce(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	// 默认短连接阈值 8；同一 IP 反复建立低流量短连接，第 8 次触发。
	for i := 0; i < 8; i++ {
		eng.Feed(Observation{Kind: KindShortConn, IP: "122.185.44.206", Port: 2222,
			Proto: "tcp", Detail: "低流量短连接", TS: now.Add(time.Duration(i) * time.Second)})
	}
	if len(alerts) != 1 {
		t.Fatalf("期望 1 条短连接告警，实际 %d", len(alerts))
	}
	if alerts[0].Rule != "short_conn" {
		t.Fatalf("期望 short_conn，实际 %s", alerts[0].Rule)
	}
	if alerts[0].IP != "122.185.44.206" {
		t.Fatalf("IP 错误: %s", alerts[0].IP)
	}
}

func TestShortConnIgnoresNormalTraffic(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	// 普通新建连接（KindConn）不应被计为短连接，即使同端口高频也只走 conn_rate。
	for i := 0; i < 7; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: "102.220.160.148", Port: 2222, TS: now})
	}
	if len(alerts) != 0 {
		t.Fatalf("普通连接不应触发短连接规则，实际 %d 条", len(alerts))
	}
}

func TestPrivateIPIgnored(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	for i := 0; i < 20; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: "192.168.50.10", Port: 22, TS: now})
	}
	if len(alerts) != 0 {
		t.Fatalf("私网 IP 不应触发封禁，实际 %d 条", len(alerts))
	}
}

func TestWhitelistIPIgnored(t *testing.T) {
	var alerts []Alert
	eng, cfg := testEngine(t, &alerts)
	_ = cfg.Update(map[string]any{"whitelist": "203.0.113.0/24"})
	eng.Reset()
	now := time.Now()
	for i := 0; i < 20; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: "203.0.113.9", Port: 22, TS: now})
	}
	if len(alerts) != 0 {
		t.Fatalf("白名单 IP 不应触发封禁，实际 %d 条", len(alerts))
	}
}

func TestCooldown(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	for i := 0; i < 5; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: "4.4.4.4", Port: 22, TS: now})
	}
	for i := 0; i < 5; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: "4.4.4.4", Port: 22, TS: now.Add(time.Second)})
	}
	if len(alerts) != 1 {
		t.Fatalf("冷却期内应只有 1 条告警，实际 %d", len(alerts))
	}
}

func TestLoginBruteForce(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	// 默认阈值 3 次：前 2 次不应触发，第 3 次触发
	for i := 0; i < 2; i++ {
		eng.Feed(Observation{Kind: KindLoginFail, IP: "45.33.22.11", Port: 22, TS: now.Add(time.Duration(i) * time.Second)})
	}
	if len(alerts) != 0 {
		t.Fatalf("2 次失败不应封禁，实际 %d 条", len(alerts))
	}
	eng.Feed(Observation{Kind: KindLoginFail, IP: "45.33.22.11", Port: 22, TS: now.Add(2 * time.Second)})
	if len(alerts) != 1 {
		t.Fatalf("第 3 次失败应触发封禁，实际 %d 条", len(alerts))
	}
	if alerts[0].Rule != "login_brute" {
		t.Fatalf("期望 login_brute，实际 %s", alerts[0].Rule)
	}
}

func TestLoginFailDisabled(t *testing.T) {
	var alerts []Alert
	eng, cfg := testEngine(t, &alerts)
	_ = cfg.Update(map[string]any{"login_fail_enabled": false})
	eng.Reset()
	now := time.Now()
	for i := 0; i < 10; i++ {
		eng.Feed(Observation{Kind: KindLoginFail, IP: "45.33.22.12", Port: 22, TS: now})
	}
	if len(alerts) != 0 {
		t.Fatalf("关闭登录爆破检测后不应封禁，实际 %d 条", len(alerts))
	}
}

func TestLoginFailIgnoresPrivateIP(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	for i := 0; i < 10; i++ {
		eng.Feed(Observation{Kind: KindLoginFail, IP: "192.168.1.50", Port: 22, TS: now})
	}
	if len(alerts) != 0 {
		t.Fatalf("私网 IP 的登录失败不应触发封禁，实际 %d 条", len(alerts))
	}
}

func TestSyslogAlert(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	eng.Feed(Observation{Kind: KindSyslog, IP: "5.6.7.8", Port: 22,
		Detail: "检测到端口扫描", TS: time.Now()})
	if len(alerts) != 1 {
		t.Fatalf("期望 1 条 syslog 告警，实际 %d", len(alerts))
	}
	if alerts[0].Rule != "syslog" {
		t.Fatalf("期望 syslog，实际 %s", alerts[0].Rule)
	}
}

// TestSlowBruteForce 验证慢速爆破长窗口：连接间隔超过短窗口（60 秒），
// 短窗口规则（conn_rate/port_scan）不会触发，但长窗口累计达到阈值时命中 slow_brute。
func TestSlowBruteForce(t *testing.T) {
	var alerts []Alert
	eng, cfg := testEngine(t, &alerts)
	if err := cfg.Update(map[string]any{"slow_window_seconds": 600, "slow_conn_threshold": 5}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	// 每次间隔 70 秒 > 短窗口 60 秒，短窗口内最多 1 个连接，不会触发 conn_rate。
	const ip = "45.33.32.156"
	for i := 0; i < 5; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: ip, Port: 22, Proto: "tcp",
			TS: now.Add(time.Duration(i) * 70 * time.Second)})
	}
	if len(alerts) != 1 {
		t.Fatalf("期望 1 条慢速爆破告警，实际 %d", len(alerts))
	}
	if alerts[0].Rule != "slow_brute" {
		t.Fatalf("期望 slow_brute，实际 %s", alerts[0].Rule)
	}
	if alerts[0].IP != ip {
		t.Fatalf("IP 错误: %s", alerts[0].IP)
	}
}

// TestSlowBruteDisabled 验证慢速阈值 0（默认关闭）时不会误报慢速连接。
func TestSlowBruteDisabled(t *testing.T) {
	var alerts []Alert
	eng, _ := testEngine(t, &alerts)
	now := time.Now()
	for i := 0; i < 6; i++ {
		eng.Feed(Observation{Kind: KindConn, IP: "45.33.32.157", Port: 22,
			TS: now.Add(time.Duration(i) * 70 * time.Second)})
	}
	for _, a := range alerts {
		if a.Rule == "slow_brute" {
			t.Fatal("默认关闭慢速规则时不应产生 slow_brute 告警")
		}
	}
}
