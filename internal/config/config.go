// Package config 管理运行时配置。配置保存在 SQLite 中，Web 界面修改后即时生效。
package config

import (
	"encoding/json"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/zxkbazinga/port-guard/internal/geoip"
	"github.com/zxkbazinga/port-guard/internal/store"
)

// Config 是运行时配置的强类型视图。
type Config struct {
	mu sync.RWMutex
	s  *store.Store
	c  values
}

type values struct {
	// Web
	WebUsername     string `json:"web_username"`
	WebPasswordHash string `json:"web_password_hash"`
	WebSessionHours int    `json:"web_session_hours"`
	APIToken        string `json:"api_token"` // 供脚本调用的 Bearer Token，留空则禁用 Token 认证
	// 封禁
	BanDurationMinutes int    `json:"ban_duration_minutes"`
	Whitelist          string `json:"whitelist"`
	IgnorePrivateIPs   bool   `json:"ignore_private_ips"`
	// 累进封禁：同一 IP 第 N 次违规时，封禁时长按阶梯递增
	BanEscalationEnabled bool   `json:"ban_escalation_enabled"`
	BanEscalationSteps   string `json:"ban_escalation_steps"`       // 逗号分隔的分钟数，如 30,60,240,1440
	BanEscalationResetH  int    `json:"ban_escalation_reset_hours"` // 超过该小时数无新违规则计数归零
	// 每 IP 并发连接上限（0=不限制）
	MaxConnsPerIP int `json:"max_conns_per_ip"`
	// 检测
	DetectionEnabled bool `json:"detection_enabled"`
	SyslogPort       int  `json:"syslog_port"` // 接收 NAS / Windows / Ubuntu 安全日志的 UDP 端口
	// 阈值
	WindowSeconds      int `json:"window_seconds"`
	PortScanThreshold  int `json:"port_scan_threshold"`
	ConnRateThreshold  int `json:"conn_rate_threshold"`
	ShortConnThreshold int `json:"short_conn_threshold"` // 窗口内"短连接"次数阈值（爆破特征：短时、低流量）
	// 慢速爆破长窗口：低频但持续的连接（每次间隔较长，绕过 60 秒窗口）在此窗口累计
	SlowWindowSeconds  int `json:"slow_window_seconds"` // 长窗口秒数，0=关闭
	SlowConnThreshold  int `json:"slow_conn_threshold"` // 长窗口内累计连接数阈值
	AlertCooldown      int `json:"alert_cooldown_seconds"`
	EventRetentionDays int `json:"event_retention_days"`
	// 源 IP 透传失效自检：转发端口收到疑似网桥/私网源地址时告警（fail-open 风险提示）
	PassthroughCheckEnabled bool `json:"passthrough_check_enabled"`
	// 登录爆破检测（来自 NAS / Windows / Ubuntu 转发的安全日志）
	LoginFailEnabled   bool `json:"login_fail_enabled"`
	LoginFailThreshold int  `json:"login_fail_threshold"`
	LoginFailWindow    int  `json:"login_fail_window_seconds"`
	// 串联代理：爱快把外网端口映射到本应用，由代理转发到内网服务
	ProxyEnabled   bool `json:"proxy_enabled"`
	ProxyPortStart int  `json:"proxy_port_start"`
	ProxyPortEnd   int  `json:"proxy_port_end"`
	// GeoMode 限制转发连接的来源地区：off / cn / cn_all（仅转发端口生效，不影响管理界面）
	GeoMode string `json:"geo_mode"`
	// 钉钉群机器人通知：新封禁 IP 时推送消息
	DingTalkEnabled bool   `json:"dingtalk_enabled"`
	DingTalkWebhook string `json:"dingtalk_webhook"` // 含 access_token 的完整地址
	DingTalkSecret  string `json:"dingtalk_secret"`  // 加签机器人的 SEC 密钥，留空表示未开启加签
	DingTalkKeyword string `json:"dingtalk_keyword"` // 关键词校验机器人的关键词，会附在消息里
}

func defaults() values {
	return values{
		WebUsername: "admin", WebPasswordHash: "$2y$default$portguard", WebSessionHours: 12,
		BanDurationMinutes:   30,
		Whitelist:            "127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16",
		IgnorePrivateIPs:     true,
		BanEscalationEnabled: true, BanEscalationSteps: "30,60,240,1440", BanEscalationResetH: 24,
		MaxConnsPerIP:    0,
		DetectionEnabled: true, SyslogPort: 5140,
		WindowSeconds: 60, PortScanThreshold: 8,
		ConnRateThreshold: 60, ShortConnThreshold: 8, AlertCooldown: 300,
		SlowWindowSeconds: 600, SlowConnThreshold: 0, // 慢速窗口默认关闭（阈值 0），按需开启
		EventRetentionDays:      3,
		PassthroughCheckEnabled: true,
		LoginFailEnabled:        true, LoginFailThreshold: 3, LoginFailWindow: 300,
		ProxyEnabled: false, ProxyPortStart: ProxyPortPhysicalMin, ProxyPortEnd: ProxyPortPhysicalMax,
		GeoMode: geoip.ModeCN,
	}
}

// 代理监听端口池的物理边界：必须与 ikuai-support/port-guard/app/docker-compose.yaml
// 中 ${HOST_IP}:22300-22349:22300-22349/tcp 暴露的范围一致。bridge 网络下容器
// 只能监听已暴露端口，配置页可在此范围内调整实际使用的起止端口。
const (
	ProxyPortPhysicalMin = 22300
	ProxyPortPhysicalMax = 22349
)

// New 加载配置。数据库中缺失的项使用默认值，并应用环境变量覆盖。
func New(s *store.Store) (*Config, error) {
	c := &Config{s: s, c: defaults()}
	stored, err := s.AllConfig()
	if err != nil {
		return nil, err
	}
	for key, raw := range stored {
		apply(&c.c, key, raw)
	}
	c.applyEnv(stored)
	c.normalize()
	return c, nil
}

func apply(v *values, key string, raw json.RawMessage) {
	switch key {
	case "web_username":
		get(raw, &v.WebUsername)
	case "web_password_hash":
		get(raw, &v.WebPasswordHash)
	case "web_session_hours":
		get(raw, &v.WebSessionHours)
	case "api_token":
		get(raw, &v.APIToken)
	case "ban_duration_minutes":
		get(raw, &v.BanDurationMinutes)
	case "whitelist":
		get(raw, &v.Whitelist)
	case "ignore_private_ips":
		get(raw, &v.IgnorePrivateIPs)
	case "ban_escalation_enabled":
		get(raw, &v.BanEscalationEnabled)
	case "ban_escalation_steps":
		get(raw, &v.BanEscalationSteps)
	case "ban_escalation_reset_hours":
		get(raw, &v.BanEscalationResetH)
	case "max_conns_per_ip":
		get(raw, &v.MaxConnsPerIP)
	case "detection_enabled":
		get(raw, &v.DetectionEnabled)
	case "syslog_port":
		get(raw, &v.SyslogPort)
	case "window_seconds":
		get(raw, &v.WindowSeconds)
	case "port_scan_threshold":
		get(raw, &v.PortScanThreshold)
	case "conn_rate_threshold":
		get(raw, &v.ConnRateThreshold)
	case "short_conn_threshold":
		get(raw, &v.ShortConnThreshold)
	case "slow_window_seconds":
		get(raw, &v.SlowWindowSeconds)
	case "slow_conn_threshold":
		get(raw, &v.SlowConnThreshold)
	case "alert_cooldown_seconds":
		get(raw, &v.AlertCooldown)
	case "event_retention_days":
		get(raw, &v.EventRetentionDays)
	case "passthrough_check_enabled":
		get(raw, &v.PassthroughCheckEnabled)
	case "login_fail_enabled":
		get(raw, &v.LoginFailEnabled)
	case "login_fail_threshold":
		get(raw, &v.LoginFailThreshold)
	case "login_fail_window_seconds":
		get(raw, &v.LoginFailWindow)
	case "proxy_enabled":
		get(raw, &v.ProxyEnabled)
	case "proxy_port_start":
		get(raw, &v.ProxyPortStart)
	case "proxy_port_end":
		get(raw, &v.ProxyPortEnd)
	case "geo_mode":
		get(raw, &v.GeoMode)
	case "dingtalk_enabled":
		get(raw, &v.DingTalkEnabled)
	case "dingtalk_webhook":
		get(raw, &v.DingTalkWebhook)
	case "dingtalk_secret":
		get(raw, &v.DingTalkSecret)
	case "dingtalk_keyword":
		get(raw, &v.DingTalkKeyword)
	}
}

func get(raw json.RawMessage, out any) {
	_ = json.Unmarshal(raw, out)
}

// applyEnv 用环境变量补充配置（爱快 ipkg 的 option.json → environment → PG_* 通道）。
// 数据库中已显式保存过的键优先，环境变量只作为首次启动的初始值。
func (c *Config) applyEnv(stored map[string]json.RawMessage) {
	envKey := map[string]string{
		"PG_WEB_USERNAME":              "web_username",
		"PG_API_TOKEN":                 "api_token",
		"PG_WHITELIST":                 "whitelist",
		"PG_IGNORE_PRIVATE_IPS":        "ignore_private_ips",
		"PG_BAN_ESCALATION_ENABLED":    "ban_escalation_enabled",
		"PG_BAN_ESCALATION_STEPS":      "ban_escalation_steps",
		"PG_BAN_ESCALATION_RESET_H":    "ban_escalation_reset_hours",
		"PG_MAX_CONNS_PER_IP":          "max_conns_per_ip",
		"PG_SLOW_WINDOW_SECONDS":       "slow_window_seconds",
		"PG_SLOW_CONN_THRESHOLD":       "slow_conn_threshold",
		"PG_PASSTHROUGH_CHECK_ENABLED": "passthrough_check_enabled",
		"PG_DETECTION_ENABLED":         "detection_enabled",
		"PG_LOGIN_FAIL_ENABLED":        "login_fail_enabled",
		"PG_BAN_MINUTES":               "ban_duration_minutes",
		"PG_SYSLOG_PORT":               "syslog_port",
		"PG_CONN_FUNC_NAME":            "conn_func_name", // 兼容旧 ipkg 残留变量，忽略
		"PG_WINDOW_SECONDS":            "window_seconds",
		"PG_PORT_SCAN_THRESHOLD":       "port_scan_threshold", "PG_CONN_RATE_THRESHOLD": "conn_rate_threshold",
		"PG_SHORT_CONN_THRESHOLD": "short_conn_threshold",
		"PG_ALERT_COOLDOWN":       "alert_cooldown_seconds",
		"PG_EVENT_RETENTION_DAYS": "event_retention_days", "PG_WEB_SESSION_HOURS": "web_session_hours",
		"PG_LOGIN_FAIL_THRESHOLD": "login_fail_threshold", "PG_LOGIN_FAIL_WINDOW": "login_fail_window_seconds",
		"PG_PROXY_ENABLED":    "proxy_enabled",
		"PG_PROXY_PORT_START": "proxy_port_start",
		"PG_PROXY_PORT_END":   "proxy_port_end",
		"PG_GEO_MODE":         "geo_mode",
		"PG_DINGTALK_ENABLED": "dingtalk_enabled",
		"PG_DINGTALK_WEBHOOK": "dingtalk_webhook",
		"PG_DINGTALK_SECRET":  "dingtalk_secret",
		"PG_DINGTALK_KEYWORD": "dingtalk_keyword",
	}
	use := func(envName string) bool {
		if v := os.Getenv(envName); v == "" {
			return false
		}
		key, ok := envKey[envName]
		if !ok {
			return true
		}
		_, saved := stored[key]
		return !saved
	}
	envStr := map[string]*string{
		"PG_WEB_USERNAME":         &c.c.WebUsername,
		"PG_API_TOKEN":            &c.c.APIToken,
		"PG_WHITELIST":            &c.c.Whitelist,
		"PG_BAN_ESCALATION_STEPS": &c.c.BanEscalationSteps,
		"PG_GEO_MODE":             &c.c.GeoMode,
		"PG_DINGTALK_WEBHOOK":     &c.c.DingTalkWebhook,
		"PG_DINGTALK_SECRET":      &c.c.DingTalkSecret,
		"PG_DINGTALK_KEYWORD":     &c.c.DingTalkKeyword,
	}
	for k, p := range envStr {
		if use(k) {
			*p = os.Getenv(k)
		}
	}
	envInt := map[string]*int{
		"PG_BAN_MINUTES":            &c.c.BanDurationMinutes,
		"PG_BAN_ESCALATION_RESET_H": &c.c.BanEscalationResetH,
		"PG_MAX_CONNS_PER_IP":       &c.c.MaxConnsPerIP,
		"PG_SYSLOG_PORT":            &c.c.SyslogPort,
		"PG_WINDOW_SECONDS":         &c.c.WindowSeconds,
		"PG_PORT_SCAN_THRESHOLD":    &c.c.PortScanThreshold,
		"PG_CONN_RATE_THRESHOLD":    &c.c.ConnRateThreshold,
		"PG_SHORT_CONN_THRESHOLD":   &c.c.ShortConnThreshold,
		"PG_SLOW_WINDOW_SECONDS":    &c.c.SlowWindowSeconds,
		"PG_SLOW_CONN_THRESHOLD":    &c.c.SlowConnThreshold,
		"PG_ALERT_COOLDOWN":         &c.c.AlertCooldown,
		"PG_EVENT_RETENTION_DAYS":   &c.c.EventRetentionDays,
		"PG_WEB_SESSION_HOURS":      &c.c.WebSessionHours,
		"PG_LOGIN_FAIL_THRESHOLD":   &c.c.LoginFailThreshold,
		"PG_LOGIN_FAIL_WINDOW":      &c.c.LoginFailWindow,
		"PG_PROXY_PORT_START":       &c.c.ProxyPortStart,
		"PG_PROXY_PORT_END":         &c.c.ProxyPortEnd,
	}
	for k, p := range envInt {
		if use(k) {
			if n, err := strconv.Atoi(os.Getenv(k)); err == nil {
				*p = n
			}
		}
	}
	envBool := map[string]*bool{
		"PG_IGNORE_PRIVATE_IPS":        &c.c.IgnorePrivateIPs,
		"PG_BAN_ESCALATION_ENABLED":    &c.c.BanEscalationEnabled,
		"PG_PASSTHROUGH_CHECK_ENABLED": &c.c.PassthroughCheckEnabled,
		"PG_DETECTION_ENABLED":         &c.c.DetectionEnabled,
		"PG_LOGIN_FAIL_ENABLED":        &c.c.LoginFailEnabled,
		"PG_PROXY_ENABLED":             &c.c.ProxyEnabled,
		"PG_DINGTALK_ENABLED":          &c.c.DingTalkEnabled,
	}
	for k, p := range envBool {
		if use(k) {
			v := os.Getenv(k)
			*p = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
		}
	}
}

func (c *Config) normalize() {
	d := defaults()
	if c.c.WindowSeconds < 1 {
		c.c.WindowSeconds = d.WindowSeconds
	}
	if c.c.PortScanThreshold < 1 {
		c.c.PortScanThreshold = d.PortScanThreshold
	}
	if c.c.ConnRateThreshold < 1 {
		c.c.ConnRateThreshold = d.ConnRateThreshold
	}
	if c.c.ShortConnThreshold < 1 {
		c.c.ShortConnThreshold = d.ShortConnThreshold
	}
	// 慢速爆破长窗口：阈值 0 表示关闭；开启时窗口不得小于 60 秒
	if c.c.SlowConnThreshold < 0 {
		c.c.SlowConnThreshold = 0
	}
	if c.c.SlowWindowSeconds < 0 {
		c.c.SlowWindowSeconds = 0
	}
	if c.c.SlowConnThreshold > 0 && c.c.SlowWindowSeconds < 60 {
		c.c.SlowWindowSeconds = d.SlowWindowSeconds
	}
	if c.c.BanDurationMinutes < 0 {
		c.c.BanDurationMinutes = d.BanDurationMinutes
	}
	if strings.TrimSpace(c.c.BanEscalationSteps) == "" {
		c.c.BanEscalationSteps = d.BanEscalationSteps
	}
	if c.c.BanEscalationResetH < 0 {
		c.c.BanEscalationResetH = d.BanEscalationResetH
	}
	if c.c.MaxConnsPerIP < 0 {
		c.c.MaxConnsPerIP = 0
	}
	if c.c.SyslogPort < 1 || c.c.SyslogPort > 65535 {
		c.c.SyslogPort = d.SyslogPort
	}
	if c.c.AlertCooldown < 10 {
		c.c.AlertCooldown = d.AlertCooldown
	}
	if c.c.LoginFailThreshold < 1 {
		c.c.LoginFailThreshold = d.LoginFailThreshold
	}
	if c.c.LoginFailWindow < 30 {
		c.c.LoginFailWindow = d.LoginFailWindow
	}
	if c.c.EventRetentionDays < 1 {
		c.c.EventRetentionDays = d.EventRetentionDays
	}
	// 代理端口池限制在 compose 已暴露的物理范围内
	if c.c.ProxyPortStart < ProxyPortPhysicalMin || c.c.ProxyPortStart > ProxyPortPhysicalMax {
		c.c.ProxyPortStart = d.ProxyPortStart
	}
	if c.c.ProxyPortEnd < c.c.ProxyPortStart || c.c.ProxyPortEnd > ProxyPortPhysicalMax {
		c.c.ProxyPortEnd = d.ProxyPortEnd
	}
	if c.c.ProxyPortEnd < c.c.ProxyPortStart {
		c.c.ProxyPortEnd = c.c.ProxyPortStart
	}
	c.c.GeoMode = geoip.NormalizeMode(c.c.GeoMode)
}

// Snapshot 返回配置快照（用于页面渲染与 API）。
func (c *Config) Snapshot(maskSecrets bool) map[string]any {
	c.mu.RLock()
	defer c.mu.RUnlock()
	raw, _ := json.Marshal(c.c)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	if maskSecrets {
		for _, key := range []string{"api_token", "dingtalk_webhook", "dingtalk_secret"} {
			if out[key] != "" {
				out[key] = "********"
			}
		}
	}
	return out
}

// Getters —— 全部加锁读取。

func (c *Config) BanMinutes() int { c.mu.RLock(); defer c.mu.RUnlock(); return c.c.BanDurationMinutes }

// Escalation 返回累进封禁设置：是否启用、分钟阶梯、重置小时数。
type Escalation struct {
	Enabled     bool
	Steps       []int
	ResetHours  int
	BaseMinutes int
}

// EscalationSettings 返回累进封禁配置快照，并解析阶梯字符串。
// 阶梯始终包含基础时长作为第一级，且单调不减、剔除非法值。
func (c *Config) EscalationSettings() Escalation {
	c.mu.RLock()
	defer c.mu.RUnlock()
	steps := parseSteps(c.c.BanEscalationSteps)
	base := c.c.BanDurationMinutes
	if len(steps) == 0 || steps[0] != base {
		steps = append([]int{base}, steps...)
	}
	resetH := c.c.BanEscalationResetH
	if resetH <= 0 {
		resetH = 24 * 30 // 兜底：30 天，几乎不重置
	}
	return Escalation{Enabled: c.c.BanEscalationEnabled, Steps: steps, ResetHours: resetH, BaseMinutes: base}
}

// parseSteps 把 "30,60,240,1440" 解析成递增的正整数列表。
func parseSteps(raw string) []int {
	var out []int
	seen := map[int]bool{}
	for _, part := range strings.Split(raw, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		// 阶梯必须为正数：0 表示立即过期，不是有效的封禁时长。
		// 永久封禁通过 ban_duration_minutes=0 表达，且此时不参与累进。
		if err != nil || n <= 0 || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	// 保持稳定升序，避免用户乱序填写导致时长倒退
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

func (c *Config) MaxConnsPerIP() int { c.mu.RLock(); defer c.mu.RUnlock(); return c.c.MaxConnsPerIP }
func (c *Config) PassthroughCheckEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.PassthroughCheckEnabled
}
func (c *Config) DetectionEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.DetectionEnabled
}
func (c *Config) SyslogPort() int { c.mu.RLock(); defer c.mu.RUnlock(); return c.c.SyslogPort }
func (c *Config) EventRetentionDays() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.EventRetentionDays
}
func (c *Config) ProxyEnabled() bool { c.mu.RLock(); defer c.mu.RUnlock(); return c.c.ProxyEnabled }
func (c *Config) GeoMode() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.GeoMode
}

// DingTalkSettings 返回钉钉通知配置快照，发送时每次读取，保存后立即生效。
type DingTalkSettings struct {
	Enabled bool
	Webhook string
	Secret  string
	Keyword string
}

func (c *Config) DingTalk() DingTalkSettings {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return DingTalkSettings{
		Enabled: c.c.DingTalkEnabled, Webhook: c.c.DingTalkWebhook,
		Secret: c.c.DingTalkSecret, Keyword: c.c.DingTalkKeyword,
	}
}

// ProxyPortRange 返回当前配置的代理监听端口池范围 [start, end]。
func (c *Config) ProxyPortRange() (int, int) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.ProxyPortStart, c.c.ProxyPortEnd
}

func (c *Config) WebUsername() string { c.mu.RLock(); defer c.mu.RUnlock(); return c.c.WebUsername }
func (c *Config) APIToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.APIToken
}
func (c *Config) WebPasswordHash() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.WebPasswordHash
}
func (c *Config) WebSessionHours() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.WebSessionHours
}

// Threshold 返回一次检测所需的全部阈值。
type Thresholds struct {
	Window, PortScan, ConnRate, ShortConn, Cooldown int
	SlowWindow, SlowConn                            int // 慢速爆破长窗口（SlowConn=0 表示关闭）
	LoginFail, LoginFailWindow                      int
	LoginFailEnabled                                bool
}

func (c *Config) Thresholds() Thresholds {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return Thresholds{
		Window:   c.c.WindowSeconds,
		PortScan: c.c.PortScanThreshold, ConnRate: c.c.ConnRateThreshold,
		ShortConn: c.c.ShortConnThreshold, Cooldown: c.c.AlertCooldown,
		SlowWindow: c.c.SlowWindowSeconds, SlowConn: c.c.SlowConnThreshold,
		LoginFail: c.c.LoginFailThreshold, LoginFailWindow: c.c.LoginFailWindow,
		LoginFailEnabled: c.c.LoginFailEnabled,
	}
}

// ProtectedIPs 返回需要保护的 IP/CIDR 列表。
func (c *Config) ProtectedIPs() []net.IPNet {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out []net.IPNet
	for _, item := range strings.Split(c.c.Whitelist, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if _, network, err := net.ParseCIDR(item); err == nil {
			out = append(out, *network)
		} else if ip := net.ParseIP(item); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
			}
			out = append(out, net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	return out
}

func (c *Config) IgnorePrivate() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.c.IgnorePrivateIPs
}

// IsProtected 判断 IP 是否在保护名单内（白名单/私网/环回），防止误封。
func (c *Config) IsProtected(ipStr string) bool {
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if c.IgnorePrivate() && ip.IsPrivate() {
		return true
	}
	for _, network := range c.ProtectedIPs() {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

// Update 从 map 更新配置并持久化。未知键被忽略。
func (c *Config) Update(values map[string]any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	raw, _ := json.Marshal(c.c)
	var asMap map[string]any
	_ = json.Unmarshal(raw, &asMap)
	updates := make(map[string]any, len(values))
	for key, value := range values {
		if _, ok := asMap[key]; !ok {
			continue
		}
		// Web 页面显示的是掩码，原样提交时不能把真实密钥覆盖成星号。
		switch key {
		case "api_token", "dingtalk_webhook", "dingtalk_secret":
			if s, ok := value.(string); ok && s == "********" {
				continue
			}
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return err
		}
		apply(&c.c, key, encoded)
		updates[key] = value
	}
	c.normalize()
	return c.s.SetConfigs(updates)
}

// SetPassword 更新 Web 管理密码（调用方负责生成哈希）。
func (c *Config) SetPassword(hash string) error {
	c.mu.Lock()
	c.c.WebPasswordHash = hash
	c.mu.Unlock()
	return c.s.SetConfigs(map[string]any{"web_password_hash": hash})
}
