package sys

import (
	"bufio"
	"os"
	"strings"
)

// RuleLogEntry 是一条规则日志（来自内核日志中带 FWUI 前缀的 LOG 记录）。
type RuleLogEntry struct {
	Time    string `json:"time"`    // 日志时间戳
	Kind    string `json:"kind"`    // 类别 key：rate/portlimit/conn/icmp/scan
	KindTag string `json:"kindTag"` // JSON 友好名（前端用 kind 即可）
	Source  string `json:"source"`  // 来源 IP
	Port    string `json:"port"`    // 目的端口 DPT
	SrcPort string `json:"srcPort"` // 来源端口 SPT
	Proto   string `json:"proto"`   // 协议
	Iface   string `json:"iface"`   // 入接口 IN
	Message string `json:"message"` // 原始行（截断）
}

// ruleLogKinds 把日志前缀映射到类别 key。
var ruleLogKinds = []struct {
	Prefix string
	Kind   string
}{
	{"FWUI:RATE:", "rate"},
	{"FWUI:PORTLIMIT:", "portlimit"},
	{"FWUI:CONN:", "conn"},
	{"FWUI:ICMP:", "icmp"},
	{"FWUI:SCAN:", "scan"},
}

// RuleLogKindLabels 是类别中文名（供前端/展示）。
var RuleLogKindLabels = map[string]string{
	"rate":      "高频拉黑",
	"portlimit": "端口限速",
	"conn":      "连接数限制",
	"icmp":      "ICMP 限速",
	"scan":      "端口扫描",
}

// parseRuleLogLine 解析一行内核日志；匹配到 FWUI 前缀则返回条目。
func parseRuleLogLine(line string) (*RuleLogEntry, bool) {
	var kind string
	for _, k := range ruleLogKinds {
		if strings.Contains(line, k.Prefix) {
			kind = k.Kind
			break
		}
	}
	if kind == "" {
		return nil, false
	}
	e := &RuleLogEntry{
		Time:    parseKernelTime(line),
		Kind:    kind,
		KindTag: RuleLogKindLabels[kind],
		Source:  extractField(line, "SRC="),
		Port:    extractField(line, "DPT="),
		SrcPort: extractField(line, "SPT="),
		Proto:   extractField(line, "PROTO="),
		Iface:   extractField(line, "IN="),
		Message: truncate(line, 300),
	}
	return e, true
}

// ReadRuleLogs 从内核日志中提取规则日志，按类别过滤（kind 为空=全部），
// 最多返回 limit 条（最新的在前）。
func ReadRuleLogs(kind string, limit int) ([]RuleLogEntry, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	path := BanLogPath()
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	ring := make([]RuleLogEntry, 0, limit)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		e, ok := parseRuleLogLine(sc.Text())
		if !ok {
			continue
		}
		if kind != "" && e.Kind != kind {
			continue
		}
		ring = append(ring, *e)
		if len(ring) > limit {
			ring = ring[1:]
		}
	}
	// 倒序（最新在前）
	for i, j := 0, len(ring)-1; i < j; i, j = i+1, j-1 {
		ring[i], ring[j] = ring[j], ring[i]
	}
	return ring, nil
}

// RuleLogCounts 统计各类别日志条数（用于前端展示各分类数量）。
func RuleLogCounts(limit int) map[string]int {
	counts := map[string]int{"rate": 0, "portlimit": 0, "conn": 0, "icmp": 0, "scan": 0}
	entries, _ := ReadRuleLogs("", limit)
	for _, e := range entries {
		counts[e.Kind]++
	}
	return counts
}
