package config

import (
	"fmt"
	"sort"
	"strings"
)

// sanitizeComment 去掉备注里的换行，避免破坏生成的脚本结构。
func sanitizeComment(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

// 集合/链名沿用原始 new.sh 的命名，保证现有运维命令（ipset list blockip 等）继续可用。
const (
	rateLimitChain = "RATE_LIMIT"
	blockSet       = "blockip"
	blacklistSet   = "blacklist"
	pubPortSet     = "pubportset"
	scannerSet     = "scanneripset"
	trapScanChain  = "trap-scan"
)

// multiportMax iptables multiport 单条规则最多 15 个端口。
const multiportMax = 15

// LOG 前缀，供「规则日志」页按类别解析内核日志。
// 形如：FWUI:RATE: 表示高频拉黑；FWUI:PORTLIMIT: 端口限速；等。
const (
	logPrefixRate      = "FWUI:RATE:"
	logPrefixPortLimit = "FWUI:PORTLIMIT:"
	logPrefixConn      = "FWUI:CONN:"
	logPrefixICMP      = "FWUI:ICMP:"
	logPrefixScan      = "FWUI:SCAN:"
)

// logRule 生成一条限速 LOG 规则：每 60 秒最多记录 120 条，避免日志风暴。
// chain 为链名，match 为匹配条件（可为空），prefix 为分类前缀。
// 若配置 RuleLogDisabled=true（关闭规则日志），返回空字符串（不生成 LOG 规则）。
func (c Config) logRule(chain, match, prefix string) string {
	if c.RuleLogDisabled {
		return ""
	}
	m := ""
	if match != "" {
		m = " " + match
	}
	return fmt.Sprintf("iptables -A %s%s -m limit --limit 60/minute --limit-burst 120 -j LOG --log-prefix \"%s \" --log-level 4\n",
		chain, m, prefix)
}

// chunkPorts 把端口切成不超过 15 个的块，返回 "80,443" 形式的字符串。
func chunkPorts(ports []int) []string {
	if len(ports) == 0 {
		return nil
	}
	var out []string
	for i := 0; i < len(ports); i += multiportMax {
		end := i + multiportMax
		if end > len(ports) {
			end = len(ports)
		}
		out = append(out, JoinPorts(ports[i:end]))
	}
	return out
}

func chainName(base string, i int) string {
	if i == 0 {
		return base
	}
	return fmt.Sprintf("%s%d", base, i+1)
}

// Render 依据配置生成完整的 new.sh 脚本。
func (c Config) Render() string {
	var b strings.Builder
	openTCP := c.OpenPorts.TCP
	openUDP := c.OpenPorts.UDP

	b.WriteString(header)

	b.WriteString("# 清空已有的 iptables 规则\n")
	b.WriteString("iptables -F\n")
	b.WriteString("iptables -X\n")
	b.WriteString("iptables -Z\n\n")

	b.WriteString("# 设置默认策略\n")
	b.WriteString("iptables -P INPUT DROP\n")
	b.WriteString("iptables -P OUTPUT DROP\n")
	b.WriteString("iptables -P FORWARD DROP\n\n")

	b.WriteString("# 本地回环\n")
	b.WriteString("iptables -A INPUT  -i lo -j ACCEPT\n")
	b.WriteString("iptables -A OUTPUT -o lo -j ACCEPT\n\n")

	b.WriteString("# 已建立/相关连接\n")
	b.WriteString("iptables -A INPUT  -m state --state ESTABLISHED,RELATED -j ACCEPT\n")
	b.WriteString("iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT\n\n")

	b.WriteString("# 允许 ICMP 协议\n")
	b.WriteString("iptables -A INPUT -p icmp -j ACCEPT\n\n")

	// ---- 白名单（按分组输出） ----
	b.WriteString(section("白名单，不受端口限制（按分组）"))
	b.WriteString("# 删除所有集合\n")
	b.WriteString("ipset list -n | xargs -I {} ipset destroy {}\n\n")
	b.WriteString("ipset create -exist " + blockSet + " hash:net\n")
	for _, g := range c.Whitelist {
		b.WriteString("# ===== 分组: " + sanitizeComment(g.Name))
		if g.Note != "" {
			b.WriteString(" — " + sanitizeComment(g.Note))
		}
		b.WriteString(" =====\n")
		for _, e := range g.Entries {
			if e.Note != "" {
				b.WriteString("# " + sanitizeComment(e.Note) + "\n")
			}
			b.WriteString("ipset add -exist " + blockSet + " " + e.IP + "\n")
		}
	}
	b.WriteString("iptables -A INPUT -m set --match-set " + blockSet + " src -j ACCEPT\n\n\n")

	// ---- 高频拉黑（多组） ----
	b.WriteString(section("高频访问拉黑 (RATE_LIMIT)，按组独立阈值"))
	b.WriteString("ipset create " + blacklistSet + " hash:ip\n\n")

	allRatePorts := AllRatePorts(c.RateLimits)
	for i, g := range c.RateLimits {
		chain := chainName(rateLimitChain, i)
		fmt.Fprintf(&b, "# ===== 分组: %s", sanitizeComment(g.Name))
		if g.Note != "" {
			b.WriteString(" — " + sanitizeComment(g.Note))
		}
		b.WriteString(" =====\n")
		fmt.Fprintf(&b, "iptables -N %s\n", chain)
		for _, chunk := range chunkPorts(g.Ports) {
			fmt.Fprintf(&b, "iptables -A INPUT -p tcp --match multiport --dports %s -m state --state NEW -j %s\n", chunk, chain)
		}
		fmt.Fprintf(&b, "# %d 秒内某 IP 超过 %d 个新连接则加入黑名单\n", g.Seconds, g.Hitcount)
		fmt.Fprintf(&b, "iptables -A %s -m recent --name %s --set\n", chain, chain)
		fmt.Fprintf(&b, "iptables -A %s -m recent --name %s --rcheck --seconds %d --hitcount %d -j SET --add-set %s src\n",
			chain, chain, g.Seconds, g.Hitcount, blacklistSet)
		// 高频拉黑日志：超阈值丢弃前记一条（限速避免风暴）
		b.WriteString(c.logRule(chain, fmt.Sprintf("-m recent --name %s --rcheck --seconds %d --hitcount %d", chain, g.Seconds, g.Hitcount), logPrefixRate))
		fmt.Fprintf(&b, "iptables -A %s -m recent --name %s --rcheck --seconds %d --hitcount %d -j DROP\n\n",
			chain, chain, g.Seconds, g.Hitcount)
	}

	b.WriteString("# 被拉黑的源 IP 在所有受控端口上直接丢弃\n")
	for _, chunk := range chunkPorts(allRatePorts) {
		b.WriteString(c.logRule("INPUT", fmt.Sprintf("-p tcp --match multiport --dports %s -m set --match-set %s src", chunk, blacklistSet), logPrefixRate))
		fmt.Fprintf(&b, "iptables -A INPUT -p tcp --match multiport --dports %s -m set --match-set %s src -j DROP\n", chunk, blacklistSet)
	}
	b.WriteString("\n\n")

	// ---- 端口限速 ----
	b.WriteString(section("防止 HTTP/HTTPS 等请求洪水攻击 (limit 限速)"))
	for _, pl := range c.PortLimits {
		for _, chunk := range chunkPorts(pl.Ports) {
			b.WriteString(c.logRule("INPUT", fmt.Sprintf("-p tcp --match multiport --dports %s", chunk), logPrefixPortLimit))
			fmt.Fprintf(&b, "iptables -A INPUT -p tcp --match multiport --dports %s -m limit --limit %s --limit-burst %d -j ACCEPT\n",
				chunk, pl.Limit, pl.Burst)
		}
	}
	b.WriteString("\n")

	b.WriteString("# 限制单一源 IP 的新建连接数量\n")
	if c.ConnLimit.SynAbove > 0 {
		b.WriteString(c.logRule("INPUT", fmt.Sprintf("-p tcp --syn -m connlimit --connlimit-above %d", c.ConnLimit.SynAbove), logPrefixConn))
		fmt.Fprintf(&b, "iptables -A INPUT -p tcp --syn -m connlimit --connlimit-above %d -j DROP\n", c.ConnLimit.SynAbove)
	}
	if c.ConnLimit.SynAckAbove > 0 {
		b.WriteString(c.logRule("INPUT", fmt.Sprintf("-p tcp --tcp-flags SYN,ACK SYN,ACK -m connlimit --connlimit-above %d", c.ConnLimit.SynAckAbove), logPrefixConn))
		fmt.Fprintf(&b, "iptables -A INPUT -p tcp --tcp-flags SYN,ACK SYN,ACK -m connlimit --connlimit-above %d -j DROP\n", c.ConnLimit.SynAckAbove)
	}
	b.WriteString("\n")

	if c.ICMP.EchoRate != "" {
		b.WriteString("# 限制 ICMP echo-request 速率\n")
		fmt.Fprintf(&b, "iptables -A INPUT -p icmp --icmp-type echo-request -m limit --limit %s -j ACCEPT\n", c.ICMP.EchoRate)
		b.WriteString(c.logRule("INPUT", "-p icmp --icmp-type echo-request", logPrefixICMP))
		b.WriteString("iptables -A INPUT -p icmp --icmp-type echo-request -j DROP\n\n\n")
	}

	// ---- 端口扫描（多规则） ----
	b.WriteString(section("阻止端口扫描 (ipset 扫描者名单)"))
	b.WriteString("# 连接未开放端口的 IP 进入扫描者名单；继续扫描则禁止访问任何服务。\n")
	b.WriteString("# 端口限定规则排在前面，确保敏感端口优先匹配。\n\n")
	b.WriteString("INPUT=\"-A INPUT\"\n\n")

	b.WriteString("# 视为开放的端口（不触发扫描判定）\n")
	b.WriteString("ipset create -exist " + pubPortSet + " bitmap:port range 0-65535\n")
	for _, p := range c.Scanner.PubPorts {
		fmt.Fprintf(&b, "ipset add -exist %s %d\n", pubPortSet, p)
	}
	b.WriteString("\n")

	rules := sortedScannerRules(c.Scanner.Rules)
	for i, r := range rules {
		set := chainName(scannerSet, i)
		chain := chainName(trapScanChain, i)
		fmt.Fprintf(&b, "# ===== 规则: %s", sanitizeComment(r.Name))
		if r.Note != "" {
			b.WriteString(" — " + sanitizeComment(r.Note))
		}
		b.WriteString(" =====\n")
		fmt.Fprintf(&b, "IP_DENY_SECOND_%d=%d\n", i, r.DenySeconds)
		fmt.Fprintf(&b, "PORT_SCAN_MAX_%d=%d\n", i, r.PortScanMax)
		fmt.Fprintf(&b, "IP_SET_MAX_%d=$((100 * 1024 * 1024 / 8 / 60 * $IP_DENY_SECOND_%d))\n", i, i)
		fmt.Fprintf(&b, "ipset create -exist %s hash:ip timeout $IP_DENY_SECOND_%d maxelem $IP_SET_MAX_%d counters\n", set, i, i)

		fmt.Fprintf(&b, "iptables -N %s\n", chain)
		b.WriteString(c.logRule(chain, fmt.Sprintf("-m set --match-set %s src", set), logPrefixScan))
		fmt.Fprintf(&b, "iptables -A %s -m set --match-set %s src -j DROP\n", chain, set)
		fmt.Fprintf(&b, "iptables -A %s -j SET --add-set %s src\n", chain, set)
		fmt.Fprintf(&b, "iptables -A %s -j DROP\n", chain)

		if len(r.Ports) == 0 {
			fmt.Fprintf(&b, "iptables $INPUT -p tcp --syn -m set ! --match-set %s dst -j %s\n", pubPortSet, chain)
		} else {
			for _, chunk := range chunkPorts(r.Ports) {
				fmt.Fprintf(&b, "iptables $INPUT -p tcp --syn --match multiport --dports %s -m set ! --match-set %s dst -j %s\n", chunk, pubPortSet, chain)
			}
		}
		b.WriteString(c.logRule("INPUT", fmt.Sprintf("-p tcp --syn -m set --match-set %s src --packets-gt $PORT_SCAN_MAX_%d", set, i), logPrefixScan))
		fmt.Fprintf(&b, "iptables $INPUT -p tcp --syn -m set --match-set %s src --packets-gt $PORT_SCAN_MAX_%d -j DROP\n\n", set, i)
	}
	b.WriteString("# 屏蔽非 SYN 类型的端口扫描\n")
	b.WriteString(c.logRule("INPUT", "-p tcp ! --syn -m conntrack ! --ctstate ESTABLISHED,RELATED", logPrefixScan))
	b.WriteString("iptables -A INPUT -p tcp ! --syn -m conntrack ! --ctstate ESTABLISHED,RELATED -j DROP\n\n\n")

	// ---- 开放端口 ----
	b.WriteString(section("开放端口"))
	for _, chunk := range chunkPorts(openTCP) {
		fmt.Fprintf(&b, "iptables -A INPUT -p tcp --match multiport --dports %s -j ACCEPT\n", chunk)
	}
	for _, chunk := range chunkPorts(openUDP) {
		fmt.Fprintf(&b, "iptables -A INPUT -p udp --match multiport --dports %s -j ACCEPT\n", chunk)
	}
	b.WriteString("\n# 拒绝所有其他流量\n")
	b.WriteString("iptables -A INPUT -j DROP\n")
	b.WriteString("iptables -A OUTPUT -j ACCEPT\n\n")
	b.WriteString("# 输出已设置的 iptables 规则\n")
	b.WriteString("iptables -L -v\n")

	return b.String()
}

// sortedScannerRules 端口限定规则在前，通用（端口为空）规则在后，
// 保证敏感端口能命中专属规则而不是被通用规则先吞掉。
func sortedScannerRules(rules []ScannerRule) []ScannerRule {
	out := make([]ScannerRule, len(rules))
	copy(out, rules)
	sort.SliceStable(out, func(i, j int) bool {
		ei, ej := len(out[i].Ports) == 0, len(out[j].Ports) == 0
		if ei != ej {
			return !ei
		}
		return false
	})
	return out
}

func section(title string) string {
	line := "# " + strings.Repeat("-", 97) + "\n"
	return line + "# " + title + "\n" + line
}

const header = `#!/bin/bash
# =================================================================================================
# 防火墙规则 (由防火墙管理界面生成，请勿手工编辑；如需修改请使用界面)
#
# 白名单 ip  -> 全部端口（按分组）
# 高频访问   -> 按组独立阈值，超限加入黑名单
# 开放端口   -> 应用限制策略
# 非开放端口 -> 视为端口扫描，按规则封禁
#
# 常用排查命令：
#   ipset list <set>
#   iptables -vnL
# =================================================================================================

`
