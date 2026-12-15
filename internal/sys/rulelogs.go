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
	Message string `json:"message"` // 完整原始日志行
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
		Message: line,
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

// RuleLogQuery 是规则日志查询参数（分页 + 搜索 + 分类过滤）。
type RuleLogQuery struct {
	Kind     string `json:"kind"`     // 类别：rate/portlimit/conn/icmp/scan（空=全部）
	Keyword  string `json:"keyword"`  // 关键词（大小写不敏感，匹配原始日志）
	Page     int    `json:"page"`     // 页码（从 1 开始）
	PageSize int    `json:"pageSize"` // 每页条数（默认 50，上限 500）
}

// RuleLogPage 是分页查询结果。
type RuleLogPage struct {
	Entries   []RuleLogEntry    `json:"entries"`
	Total     int               `json:"total"`    // 当前过滤条件（kind+keyword）下总数
	TotalAll  int               `json:"totalAll"` // 仅 keyword 过滤后的总数（所有类别）
	Page      int               `json:"page"`
	PageSize  int               `json:"pageSize"`
	PageCount int               `json:"pageCount"`
	Counts    map[string]int    `json:"counts"` // 各类别计数（受 keyword 影响）
	Kinds     map[string]string `json:"kinds"`
	LogPath   string            `json:"logPath"`
	Available bool              `json:"available"` // 是否找到内核日志且可读
}

// ReadRuleLogsPage 读取并分页规则日志（最新在前）。一次扫描完成过滤、计数与分页。
func ReadRuleLogsPage(q RuleLogQuery) *RuleLogPage {
	if q.Page < 1 {
		q.Page = 1
	}
	if q.PageSize <= 0 {
		q.PageSize = 50
	}
	if q.PageSize > 500 {
		q.PageSize = 500
	}
	out := &RuleLogPage{
		Entries:  []RuleLogEntry{},
		Page:     q.Page,
		PageSize: q.PageSize,
		Counts:   map[string]int{"rate": 0, "portlimit": 0, "conn": 0, "icmp": 0, "scan": 0},
		Kinds:    RuleLogKindLabels,
		LogPath:  BanLogPath(),
	}
	if out.LogPath == "" {
		return out
	}
	f, err := os.Open(out.LogPath)
	if err != nil {
		return out
	}
	defer f.Close()
	out.Available = true

	kw := strings.ToLower(strings.TrimSpace(q.Keyword))
	var all []RuleLogEntry // keyword 过滤后的所有条目（出现顺序=文件顺序）
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		e, ok := parseRuleLogLine(line)
		if !ok {
			continue
		}
		if kw != "" && !strings.Contains(strings.ToLower(line), kw) {
			continue
		}
		out.Counts[e.Kind]++
		all = append(all, *e)
	}
	out.TotalAll = len(all)
	// 倒序（最新在前），并按 kind 过滤
	src := make([]RuleLogEntry, 0, len(all))
	for i := len(all) - 1; i >= 0; i-- {
		if q.Kind != "" && all[i].Kind != q.Kind {
			continue
		}
		src = append(src, all[i])
	}
	out.Total = len(src)
	if out.Total == 0 {
		out.PageCount = 1
		return out
	}
	out.PageCount = (out.Total + q.PageSize - 1) / q.PageSize
	if q.Page > out.PageCount {
		q.Page = out.PageCount
		out.Page = q.Page
	}
	start := (q.Page - 1) * q.PageSize
	end := start + q.PageSize
	if start > out.Total {
		start = out.Total
	}
	if end > out.Total {
		end = out.Total
	}
	out.Entries = append(out.Entries, src[start:end]...)
	return out
}
