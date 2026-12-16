package haproxy

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Rule 是一条端口转发规则（前端 bind → 后端 server）。
// 支持单后端或多后端（负载均衡/健康检查）。
type Rule struct {
	Name       string   `json:"name"`                 // 规则名（用于注释与 frontend/backend 命名）
	Note       string   `json:"note,omitempty"`       // 备注
	ListenAddr string   `json:"listenAddr"`           // 监听地址（空=*）
	ListenPort int      `json:"listenPort"`           // 监听端口
	Mode       string   `json:"mode"`                 // tcp | http
	Backends   []string `json:"backends"`             // 后端地址 host:port（多个=负载均衡）
	Balance    string   `json:"balance"`              // 负载均衡算法（空=roundrobin）
	Check      bool     `json:"check"`                // 是否开启后端健康检查
	CheckPath  string   `json:"checkPath,omitempty"`  // http 健康检查路径（默认 /）
	Enabled    bool     `json:"enabled"`              // 是否启用
	HealthPort int      `json:"healthPort,omitempty"` // 可选：额外监听健康检查端口（简单返回 200）
}

// Config 是端口转发配置的唯一真源。
type Config struct {
	// Enabled 总开关：关闭时 apply 不修改系统 HAProxy
	Enabled bool `json:"enabled"`
	// Rules 转发规则
	Rules []Rule `json:"rules"`
	// StatsPort 可选的 HAProxy 统计页监听端口（0=不启用）
	StatsPort int `json:"statsPort,omitempty"`
	// StatsURI 统计页路径（默认 /stats）
	StatsURI string `json:"statsUri,omitempty"`
	// StatsUser / StatsPass 统计页基础认证
	StatsUser string `json:"statsUser,omitempty"`
	StatsPass string `json:"statsPass,omitempty"`
}

// DefaultConfig 返回初始示例配置。
func DefaultConfig() Config {
	return Config{
		Enabled:   false,
		StatsPort: 0,
		StatsURI:  "/stats",
		Rules:     []Rule{},
	}
}

// maxBackends 单个规则后端上限。
const maxBackends = 32

var nameRe = regexp.MustCompile(`^[A-Za-z0-9_-]{1,48}$`)

// Normalize 去空白、补齐默认值、生成缺省规则名。
func (c *Config) Normalize() {
	c.StatsURI = strings.TrimSpace(c.StatsURI)
	c.StatsUser = strings.TrimSpace(c.StatsUser)
	c.StatsPass = strings.TrimSpace(c.StatsPass)
	if c.StatsURI == "" {
		c.StatsURI = "/stats"
	}
	for i := range c.Rules {
		r := &c.Rules[i]
		r.Name = strings.TrimSpace(r.Name)
		r.Note = strings.TrimSpace(r.Note)
		r.ListenAddr = strings.TrimSpace(r.ListenAddr)
		r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
		if r.Mode != "http" {
			r.Mode = "tcp"
		}
		r.Balance = strings.ToLower(strings.TrimSpace(r.Balance))
		if r.Name == "" {
			r.Name = fmt.Sprintf("rule-%d", i+1)
		}
		// 后端去空白
		out := make([]string, 0, len(r.Backends))
		for _, b := range r.Backends {
			if b = strings.TrimSpace(b); b != "" {
				out = append(out, b)
			}
		}
		r.Backends = out
	}
}

// Validate 返回所有校验错误。
func (c Config) Validate() []string {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	seenPorts := map[int]bool{}
	seenNames := map[string]bool{}
	for i, r := range c.Rules {
		label := r.Name
		if label == "" {
			label = fmt.Sprintf("规则%d", i+1)
		}
		if !nameRe.MatchString(r.Name) {
			add("规则[%d] 名称=%q 只能包含字母/数字/-/_ 且不超过48字符", i, r.Name)
		}
		if seenNames[r.Name] {
			add("规则[%d] 名称=%q 重复", i, r.Name)
		}
		seenNames[r.Name] = true
		if r.ListenPort < 1 || r.ListenPort > 65535 {
			add("规则[%d](%s) 监听端口非法: %d", i, label, r.ListenPort)
		}
		if r.ListenPort > 0 {
			if seenPorts[r.ListenPort] {
				add("规则[%d](%s) 监听端口 %d 与其他规则冲突（同一端口只能监听一次）", i, label, r.ListenPort)
			}
			seenPorts[r.ListenPort] = true
		}
		if r.ListenAddr != "" && net.ParseIP(r.ListenAddr) == nil {
			add("规则[%d](%s) 监听地址非法: %q（应留空或 IPv4）", i, label, r.ListenAddr)
		}
		if len(r.Backends) == 0 {
			add("规则[%d](%s) 至少需要一个后端地址", i, label)
		}
		if len(r.Backends) > maxBackends {
			add("规则[%d](%s) 后端数量过多（最多 %d）", i, label, maxBackends)
		}
		for j, b := range r.Backends {
			if err := validateBackend(b); err != "" {
				add("规则[%d](%s) 后端[%d]=%q %s", i, label, j, b, err)
			}
		}
		if r.Balance != "" && !validBalance(r.Balance) {
			add("规则[%d](%s) 负载均衡算法不支持: %q", i, label, r.Balance)
		}
		if r.CheckPath != "" && !strings.HasPrefix(r.CheckPath, "/") {
			add("规则[%d](%s) 健康检查路径必须以 / 开头", i, label)
		}
	}
	if c.StatsPort != 0 && (c.StatsPort < 1 || c.StatsPort > 65535) {
		add("统计页端口非法: %d", c.StatsPort)
	}
	if c.StatsPort > 0 && seenPorts[c.StatsPort] {
		add("统计页端口 %d 与规则监听端口冲突", c.StatsPort)
	}
	if c.StatsPort > 0 && c.StatsURI != "" && !strings.HasPrefix(c.StatsURI, "/") {
		add("统计页路径必须以 / 开头")
	}
	if c.StatsURI != "" && (strings.ContainsAny(c.StatsURI, "\n\r\t ") || len(c.StatsURI) > 128) {
		add("统计页路径含非法字符或过长")
	}
	if c.StatsUser != "" && (strings.ContainsAny(c.StatsUser, "\n\r\t :") || len(c.StatsUser) > 64) {
		add("统计页用户含非法字符或过长")
	}
	if c.StatsPass != "" && (strings.ContainsAny(c.StatsPass, "\n\r\t ") || len(c.StatsPass) > 128) {
		add("统计页密码含非法字符或过长")
	}
	if (c.StatsUser == "") != (c.StatsPass == "") {
		add("统计页用户与密码必须同时填写或同时留空")
	}
	// 规则名用于 HAProxy 的 frontend/backend 名，需保证合法
	if c.Enabled {
		// 至少一条启用规则才有意义（不强制，允许空）
	}
	return errs
}

func validBalance(b string) bool {
	switch b {
	case "roundrobin", "leastconn", "source", "random":
		return true
	}
	return false
}

// validateBackend 校验 host:port 形式（host 可为 IPv4/域名）。
func validateBackend(b string) string {
	host, portStr, err := net.SplitHostPort(b)
	if err != nil {
		return "应为 host:port 形式（如 10.0.0.2:80）"
	}
	if host == "" {
		return "主机不能为空"
	}
	if ip := net.ParseIP(host); ip == nil {
		// 允许域名：仅基本字符校验
		for _, r := range host {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
				return "主机名含非法字符"
			}
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "端口非法"
	}
	return ""
}

// normalizeBalance 返回默认负载均衡算法。
func normalizeBalance(b string) string {
	if b == "" {
		return "roundrobin"
	}
	return b
}

// ruleName 生成合法的 frontend/backend 名（字母数字下划线）。
func (r Rule) slug() string {
	s := r.Name
	s = strings.ReplaceAll(s, "-", "_")
	return s
}

// Render 生成 haproxy.cfg 文本。
func (c Config) Render() string {
	var b strings.Builder
	b.WriteString("# =====================================================================\n")
	b.WriteString("# HAProxy 配置（由 firewall-ui 生成，请勿手工编辑）\n")
	b.WriteString("# 生成时间: " + nowStamp() + "\n")
	b.WriteString("# =====================================================================\n\n")
	b.WriteString("global\n")
	b.WriteString("    log /dev/log local0\n")
	b.WriteString("    log /dev/log local1 notice\n")
	b.WriteString("    maxconn 20000\n")
	b.WriteString("    daemon\n")
	b.WriteString("    pidfile /var/run/haproxy.pid\n\n")
	b.WriteString("defaults\n")
	b.WriteString("    log     global\n")
	b.WriteString("    mode    tcp\n")
	b.WriteString("    option  tcplog\n")
	b.WriteString("    timeout connect 10s\n")
	b.WriteString("    timeout client  60s\n")
	b.WriteString("    timeout server  60s\n")
	b.WriteString("    retries 3\n\n")

	ruleIdx := 0
	for _, r := range c.Rules {
		if !r.Enabled {
			continue
		}
		ruleIdx++
		fe := "fe_" + r.slug()
		be := "be_" + r.slug()
		mode := r.Mode
		if mode == "" {
			mode = "tcp"
		}
		// frontend
		fmt.Fprintf(&b, "# ---- 规则: %s", r.Name)
		if r.Note != "" {
			b.WriteString(" — " + strings.ReplaceAll(r.Note, "\n", " "))
		}
		b.WriteString("\n")
		fmt.Fprintf(&b, "frontend %s\n", fe)
		bind := fmt.Sprintf(":%d", r.ListenPort)
		if r.ListenAddr != "" {
			bind = fmt.Sprintf("%s:%d", r.ListenAddr, r.ListenPort)
		}
		fmt.Fprintf(&b, "    bind %s\n", bind)
		fmt.Fprintf(&b, "    mode %s\n", mode)
		if mode == "http" {
			b.WriteString("    option httplog\n")
		}
		fmt.Fprintf(&b, "    default_backend %s\n\n", be)

		// backend
		fmt.Fprintf(&b, "backend %s\n", be)
		fmt.Fprintf(&b, "    mode %s\n", mode)
		fmt.Fprintf(&b, "    balance %s\n", normalizeBalance(r.Balance))
		for i, addr := range r.Backends {
			checkPart := ""
			if r.Check {
				if mode == "http" {
					path := r.CheckPath
					if path == "" {
						path = "/"
					}
					checkPart = fmt.Sprintf(" check inter 5s rise 2 fall 3 httpchk GET %s", path)
				} else {
					checkPart = " check inter 5s rise 2 fall 3"
				}
			}
			fmt.Fprintf(&b, "    server s%d %s%s\n", i+1, addr, checkPart)
		}
		b.WriteString("\n")
	}

	// stats
	if c.StatsPort > 0 {
		uri := c.StatsURI
		if uri == "" {
			uri = "/stats"
		}
		b.WriteString("# ---- 统计页\n")
		b.WriteString("frontend stats\n")
		fmt.Fprintf(&b, "    bind :%d\n", c.StatsPort)
		b.WriteString("    mode http\n")
		fmt.Fprintf(&b, "    stats enable\n")
		fmt.Fprintf(&b, "    stats uri %s\n", uri)
		fmt.Fprintf(&b, "    stats refresh 10s\n")
		if c.StatsUser != "" {
			fmt.Fprintf(&b, "    stats auth %s:%s\n", c.StatsUser, c.StatsPass)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// ConfigPath 是 haproxy.cfg 的默认路径（可被 flag 覆盖）。
// 本模块只负责生成与读写；应用与重载在 service 层。
func SaveConfigFile(path string, c Config) error {
	c.Normalize()
	if errs := c.Validate(); len(errs) > 0 {
		return &ValidationError{Errs: errs}
	}
	return writeFileAtomic(path, []byte(c.Render()))
}

// Store 负责 haproxy 规则的 JSON 持久化（与 firewall.json 分开存储）。
type Store struct {
	Path string
}

func NewStore(path string) *Store { return &Store{Path: path} }

func (s *Store) Load() (Config, error) {
	data, err := os.ReadFile(s.Path)
	if os.IsNotExist(err) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("解析 HAProxy 配置失败: %w", err)
	}
	c.Normalize()
	return c, nil
}

func (s *Store) Save(c Config) error {
	c.Normalize()
	if errs := c.Validate(); len(errs) > 0 {
		return &ValidationError{Errs: errs}
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.Path, append(data, '\n'))
}

// ValidationError 携带字段错误。
type ValidationError struct {
	Errs []string
}

func (e *ValidationError) Error() string {
	out := "HAProxy 配置校验失败:"
	for _, m := range e.Errs {
		out += "\n  - " + m
	}
	return out
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

// nowStamp 可注入便于测试。
var nowStamp = func() string { return timeNow() }
