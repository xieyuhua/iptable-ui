package config

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// jsonUnmarshal 是 json.Unmarshal 的别名，便于在各兼容类型中复用。
func jsonUnmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }

// RateLimitGroup 对应一组高频拉黑规则：
// 统计这些端口的新连接频率，超过阈值即加入黑名单。
type RateLimitGroup struct {
	Name     string `json:"name"`
	Note     string `json:"note,omitempty"`
	Ports    []int  `json:"ports"`
	Seconds  int    `json:"seconds"`
	Hitcount int    `json:"hitcount"`
}

// RateLimitGroups 兼容旧格式：旧的 rateLimit 是单个对象，这里自动转为单元素数组。
type RateLimitGroups []RateLimitGroup

func (g *RateLimitGroups) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "{") {
		var one RateLimitGroup
		if err := jsonUnmarshal(data, &one); err != nil {
			return err
		}
		*g = RateLimitGroups{one}
		return nil
	}
	var list []RateLimitGroup
	if err := jsonUnmarshal(data, &list); err != nil {
		return err
	}
	*g = list
	return nil
}

// PortLimit 对应 limit 模块的单组端口限速规则。
type PortLimit struct {
	Ports []int  `json:"ports"`
	Limit string `json:"limit"` // 例如 "40/minute"
	Burst int    `json:"burst"`
}

// ConnLimit 对应 connlimit 的新建连接 / SYN+ACK 限制。
type ConnLimit struct {
	SynAbove    int `json:"synAbove"`
	SynAckAbove int `json:"synAckAbove"`
}

// ICMPLimit 对应 ICMP echo-request 限速。
type ICMPLimit struct {
	EchoRate string `json:"echoRate"` // 例如 "1/sec"
}

// ScannerRule 是一条端口扫描侦测规则：
// 连接这些端口（且不视为开放的端口）超过 PortScanMax 次，封禁 DenySeconds 秒。
// Ports 为空表示适用于所有未开放端口。
type ScannerRule struct {
	Name        string `json:"name"`
	Note        string `json:"note,omitempty"`
	Ports       []int  `json:"ports"`
	DenySeconds int    `json:"denySeconds"`
	PortScanMax int    `json:"portScanMax"`
}

// Scanner 对应端口扫描侦测。
type Scanner struct {
	PubPorts []int         `json:"pubPorts"`
	Rules    []ScannerRule `json:"rules"`
}

// UnmarshalJSON 兼容旧格式：旧 scanner 为 {denySeconds, portScanMax, pubPorts}，没有 rules。
func (s *Scanner) UnmarshalJSON(data []byte) error {
	type plain Scanner
	var p plain
	if err := jsonUnmarshal(data, &p); err != nil {
		return err
	}
	if len(p.Rules) == 0 {
		var legacy struct {
			DenySeconds int `json:"denySeconds"`
			PortScanMax int `json:"portScanMax"`
		}
		_ = jsonUnmarshal(data, &legacy)
		if legacy.DenySeconds > 0 || legacy.PortScanMax > 0 {
			p.Rules = []ScannerRule{{
				Name:        "默认",
				DenySeconds: legacy.DenySeconds,
				PortScanMax: legacy.PortScanMax,
			}}
		}
	}
	*s = Scanner(p)
	return nil
}

// OpenPorts 对应最终放行的端口。
type OpenPorts struct {
	TCP []int `json:"tcp"`
	UDP []int `json:"udp"`
}

// Config 是防火墙配置的唯一真源，new.sh 由它渲染。
type Config struct {
	Whitelist  WhitelistGroups `json:"whitelist"`
	RateLimits RateLimitGroups `json:"rateLimit"`
	PortLimits []PortLimit     `json:"portLimits"`
	ConnLimit  ConnLimit       `json:"connLimit"`
	ICMP       ICMPLimit       `json:"icmp"`
	Scanner    Scanner         `json:"scanner"`
	OpenPorts  OpenPorts       `json:"openPorts"`
	// RuleLogDisabled 为 true 时不渲染各策略的 LOG 规则（默认 false=开启）
	RuleLogDisabled bool `json:"ruleLogDisabled"`
	// RuleLogTopN 是总览页规则日志统计中「来源 IP Top / 目的端口 Top」的条数（1-200，默认 20）
	RuleLogTopN int `json:"ruleLogTopN"`
}

// Default 返回与原始 new.sh 一致的默认配置。
func Default() Config {
	wl := func(ip, note string) WhitelistEntry { return WhitelistEntry{IP: ip, Note: note} }
	return Config{
		Whitelist: WhitelistGroups{
			{
				Name: "内网",
				Note: "局域网办公与服务器互访",
				Entries: []WhitelistEntry{
					wl("192.167.1.2", ""),
					wl("192.167.1.21", ""),
					wl("192.167.1.6", ""),
					wl("192.167.1.3", ""),
					wl("192.167.1.4", ""),
					wl("192.167.1.124", ""),
					wl("192.167.1.254", ""),
					wl("10.0.16.5", ""),
				},
			},
			{
				Name: "办公/云",
				Note: "外部办公出口与云主机",
				Entries: []WhitelistEntry{
					wl("222.180.210.250", "办公出口"),
					wl("61.128.209.118", ""),
					wl("14.105.63.99", ""),
					wl("14.105.62.108", ""),
					wl("115.159.202.198", "云主机"),
				},
			},
			{
				Name: "基础",
				Note: "本机、通配与公共 DNS",
				Entries: []WhitelistEntry{
					wl("0.0.0.0", ""),
					wl("127.0.0.1", "本机"),
					wl("8.8.8.8", "DNS"),
					wl("8.8.4.4", "DNS"),
				},
			},
		},
		RateLimits: RateLimitGroups{
			{
				Name:     "Web",
				Note:     "HTTP/HTTPS 放宽",
				Ports:    []int{80, 443},
				Seconds:  60,
				Hitcount: 100,
			},
			{
				Name:     "业务端口",
				Note:     "其他业务端口收紧",
				Ports:    []int{1215, 8004, 5678, 54126, 7777, 21115, 21116, 8009, 21118, 21119},
				Seconds:  60,
				Hitcount: 30,
			},
		},
		PortLimits: []PortLimit{
			{Ports: []int{80}, Limit: "40/minute", Burst: 60},
			{Ports: []int{443}, Limit: "40/minute", Burst: 60},
			{Ports: []int{54126}, Limit: "10/minute", Burst: 20},
			{Ports: []int{7777}, Limit: "10/minute", Burst: 20},
			{Ports: []int{8004}, Limit: "10/minute", Burst: 20},
			{Ports: []int{5678}, Limit: "10/minute", Burst: 20},
			{Ports: []int{1215}, Limit: "10/minute", Burst: 20},
			{Ports: []int{8009}, Limit: "10/minute", Burst: 20},
			{Ports: []int{21115, 21116, 21118, 21119}, Limit: "100/minute", Burst: 200},
		},
		ConnLimit: ConnLimit{SynAbove: 10, SynAckAbove: 10},
		ICMP:      ICMPLimit{EchoRate: "1/sec"},
		Scanner: Scanner{
			PubPorts: []int{80, 443},
			Rules: []ScannerRule{
				{Name: "常规端口", Note: "所有未开放端口", DenySeconds: 7200, PortScanMax: 10},
				{Name: "敏感端口", Note: "SSH/数据库等，扫描立即封禁", Ports: []int{22, 3306, 5432, 6379, 27017}, DenySeconds: 86400, PortScanMax: 1},
			},
		},
		OpenPorts: OpenPorts{
			TCP: []int{1215, 8004, 8006, 80, 443, 54126, 7777, 5678, 21115, 21116, 8009, 21118, 21119},
			UDP: []int{8004},
		},
		RuleLogTopN: 20,
	}
}

var limitRe = regexp.MustCompile(`^\d+/(second|sec|minute|min|hour|day)$`)

// Normalize 去重、排序并修剪空白，使同一配置的渲染结果稳定。
func (c *Config) Normalize() {
	// 保证切片字段在 JSON 中始终是 [] 而非 null，避免前端/脚本读取 .length 报错。
	if c.RateLimits == nil {
		c.RateLimits = RateLimitGroups{}
	}
	if c.PortLimits == nil {
		c.PortLimits = []PortLimit{}
	}
	if c.Scanner.PubPorts == nil {
		c.Scanner.PubPorts = []int{}
	}
	if c.Scanner.Rules == nil {
		c.Scanner.Rules = []ScannerRule{}
	}
	if c.OpenPorts.TCP == nil {
		c.OpenPorts.TCP = []int{}
	}
	if c.OpenPorts.UDP == nil {
		c.OpenPorts.UDP = []int{}
	}
	c.Whitelist = normalizeWhitelist(c.Whitelist)
	for i := range c.RateLimits {
		c.RateLimits[i].Name = strings.TrimSpace(c.RateLimits[i].Name)
		if c.RateLimits[i].Name == "" {
			c.RateLimits[i].Name = fmt.Sprintf("规则 %d", i+1)
		}
		c.RateLimits[i].Note = strings.TrimSpace(c.RateLimits[i].Note)
		c.RateLimits[i].Ports = dedupeInts(c.RateLimits[i].Ports)
	}
	for i := range c.Scanner.Rules {
		c.Scanner.Rules[i].Name = strings.TrimSpace(c.Scanner.Rules[i].Name)
		if c.Scanner.Rules[i].Name == "" {
			c.Scanner.Rules[i].Name = fmt.Sprintf("规则 %d", i+1)
		}
		c.Scanner.Rules[i].Note = strings.TrimSpace(c.Scanner.Rules[i].Note)
		c.Scanner.Rules[i].Ports = dedupeInts(c.Scanner.Rules[i].Ports)
	}
	c.Scanner.PubPorts = dedupeInts(c.Scanner.PubPorts)
	c.OpenPorts.TCP = dedupeInts(c.OpenPorts.TCP)
	c.OpenPorts.UDP = dedupeInts(c.OpenPorts.UDP)
	for i := range c.PortLimits {
		c.PortLimits[i].Ports = dedupeInts(c.PortLimits[i].Ports)
	}
	if c.RuleLogTopN == 0 {
		c.RuleLogTopN = 20
	}
}

// Validate 返回所有校验错误，调用方据此拒绝保存。
func (c Config) Validate() []string {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }

	for i, g := range c.RateLimits {
		if len(g.Ports) == 0 {
			add("rateLimit[%d] (%s) 端口不能为空", i, g.Name)
		}
		checkPorts(add, fmt.Sprintf("rateLimit[%d].ports", i), g.Ports)
		if g.Seconds <= 0 {
			add("rateLimit[%d] (%s) seconds 必须大于 0", i, g.Name)
		}
		if g.Hitcount <= 0 {
			add("rateLimit[%d] (%s) hitcount 必须大于 0", i, g.Name)
		}
	}

	for i, pl := range c.PortLimits {
		if len(pl.Ports) == 0 {
			add("portLimits[%d].ports 不能为空", i)
		}
		checkPorts(add, fmt.Sprintf("portLimits[%d].ports", i), pl.Ports)
		if !limitRe.MatchString(pl.Limit) {
			add("portLimits[%d].limit 格式应为 数字/second|minute|hour|day，实际=%q", i, pl.Limit)
		}
		if pl.Burst < 0 {
			add("portLimits[%d].burst 不能为负", i)
		}
	}

	if c.ConnLimit.SynAbove < 0 || c.ConnLimit.SynAckAbove < 0 {
		add("connLimit 数值不能为负")
	}
	if c.ICMP.EchoRate != "" && !limitRe.MatchString(c.ICMP.EchoRate) {
		add("icmp.echoRate 格式应为 数字/second|minute|hour|day，实际=%q", c.ICMP.EchoRate)
	}

	checkPorts(add, "scanner.pubPorts", c.Scanner.PubPorts)
	for i, r := range c.Scanner.Rules {
		checkPorts(add, fmt.Sprintf("scanner.rules[%d].ports", i), r.Ports)
		if r.DenySeconds <= 0 {
			add("scanner.rules[%d] (%s) denySeconds 必须大于 0", i, r.Name)
		}
		if r.PortScanMax <= 0 {
			add("scanner.rules[%d] (%s) portScanMax 必须大于 0", i, r.Name)
		}
	}

	checkPorts(add, "openPorts.tcp", c.OpenPorts.TCP)
	checkPorts(add, "openPorts.udp", c.OpenPorts.UDP)

	seenGroups := map[string]bool{}
	for gi, g := range c.Whitelist {
		if g.Name == "" {
			add("whitelist[%d].name 不能为空", gi)
		} else if seenGroups[g.Name] {
			add("whitelist[%d].name=%q 分组名称重复", gi, g.Name)
		}
		seenGroups[g.Name] = true
		for ei, e := range g.Entries {
			if !validIPOrCIDR(e.IP) {
				add("whitelist[%d](%s).entries[%d]=%q 不是合法的 IPv4/CIDR", gi, g.Name, ei, e.IP)
			}
		}
	}
	if c.RuleLogTopN < 1 || c.RuleLogTopN > 200 {
		add("ruleLogTopN 必须在 1-200 之间，实际=%d", c.RuleLogTopN)
	}
	return errs
}

func checkPorts(add func(string, ...any), field string, ports []int) {
	for _, p := range ports {
		if p < 1 || p > 65535 {
			add("%s 含非法端口 %d (应为 1-65535)", field, p)
		}
	}
}

func validIPOrCIDR(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.Contains(s, "/") {
		_, _, err := net.ParseCIDR(s)
		return err == nil
	}
	return net.ParseIP(s) != nil
}

func dedupeInts(in []int) []int {
	seen := make(map[int]bool, len(in))
	out := make([]int, 0, len(in))
	for _, v := range in {
		if v <= 0 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

// normalizeWhitelist 组内按 IP 去重（保留首条备注），丢弃空条目与空分组。
func normalizeWhitelist(in WhitelistGroups) WhitelistGroups {
	if in == nil {
		return WhitelistGroups{}
	}
	out := make(WhitelistGroups, 0, len(in))
	for gi, g := range in {
		name := strings.TrimSpace(g.Name)
		if name == "" {
			name = fmt.Sprintf("分组 %d", gi+1)
		}
		seen := make(map[string]bool, len(g.Entries))
		entries := make([]WhitelistEntry, 0, len(g.Entries))
		for _, e := range g.Entries {
			ip := strings.TrimSpace(e.IP)
			if ip == "" || seen[ip] {
				continue
			}
			seen[ip] = true
			entries = append(entries, WhitelistEntry{IP: ip, Note: strings.TrimSpace(e.Note)})
		}
		out = append(out, WhitelistGroup{Name: name, Note: strings.TrimSpace(g.Note), Entries: entries})
	}
	return out
}

// JoinPorts 把端口切片格式化为 "80,443" 形式。
func JoinPorts(ports []int) string {
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ",")
}

// AllRatePorts 返回所有高频拉黑规则端口的并集（用于共享黑名单的 DROP 规则）。
func AllRatePorts(groups RateLimitGroups) []int {
	var all []int
	for _, g := range groups {
		all = append(all, g.Ports...)
	}
	return dedupeInts(all)
}
