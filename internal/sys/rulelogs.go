package sys

import (
	"bufio"
	"os"
	"sort"
	"strings"
	"time"
)

// RuleLogEntry 是一条规则日志（来自内核日志中带 FWUI 前缀的 LOG 记录）。
type RuleLogEntry struct {
	Time    string `json:"time"`         // 日志时间戳
	Kind    string `json:"kind"`         // 类别 key：rate/portlimit/conn/icmp/scan
	KindTag string `json:"kindTag"`      // JSON 友好名（前端用 kind 即可）
	Source  string `json:"source"`       // 来源 IP
	Port    string `json:"port"`         // 目的端口 DPT
	SrcPort string `json:"srcPort"`      // 来源端口 SPT
	Proto   string `json:"proto"`        // 协议
	Iface   string `json:"iface"`        // 入接口 IN
	Message string `json:"message"`      // 完整原始日志行
	TS      int64  `json:"ts,omitempty"` // 解析出的 Unix 时间戳（用于时间筛选/统计）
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

// parseKernelTimeToTime 把内核日志时间（如 "Dec 15 09:00:01"，无年份）解析为时间。
// 年份按「若解析出的时间晚于当前时间，则视为去年」推断。
func parseKernelTimeToTime(ts string, now time.Time) (time.Time, bool) {
	ts = strings.TrimSpace(ts)
	// 形如 "Dec  7 10:00:00" 或 "Dec 15 09:00:01"
	layouts := []string{"Jan _2 15:04:05", "Jan 2 15:04:05", "Jan _2 15:04"}
	for _, ly := range layouts {
		if t, err := time.ParseInLocation(ly, ts, time.Local); err == nil {
			// 补年份
			t = t.AddDate(now.Year(), 0, 0)
			if t.After(now.Add(5 * time.Minute)) {
				t = t.AddDate(-1, 0, 0)
			}
			return t, true
		}
	}
	return time.Time{}, false
}

// FilterTime 把条目时间过滤换算为时间戳区间（0 表示不限）。
// RuleLogEntry.TS 会在解析时填充，便于比较。
func inTimeRange(entryTS, from, to int64) bool {
	if from > 0 && entryTS < from {
		return false
	}
	if to > 0 && entryTS > to {
		return false
	}
	return true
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
	if t, ok := parseKernelTimeToTime(e.Time, time.Now()); ok {
		e.TS = t.Unix()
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
	From     int64  `json:"from"`     // 起始时间（Unix 秒，0=不限）
	To       int64  `json:"to"`       // 结束时间（Unix 秒，0=不限）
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
		if !inTimeRange(e.TS, q.From, q.To) {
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

// RuleLogSummary 是规则日志的聚合统计（供总览页展示）。
type RuleLogSummary struct {
	Total        int                          `json:"total"`        // 统计窗口内的总条数
	Counts       map[string]int               `json:"counts"`       // 各类别计数
	Kinds        map[string]string            `json:"kinds"`        // 类别中文名
	TopSources   []RuleLogStatItem            `json:"topSources"`   // 来源 IP Top N
	TopPorts     []RuleLogStatItem            `json:"topPorts"`     // 目的端口 Top N
	ByHour       []RuleLogStatItem            `json:"byHour"`       // 按时间桶计数（无数据为0）
	ByHourByKind map[string][]RuleLogStatItem `json:"byHourByKind"` // 各类别按时间桶分布
	Bucket       string                       `json:"bucket"`       // 分桶粒度：minute / hour / day
	Range        string                       `json:"range"`        // 窗口：15m / 1h / 24h / 7d / custom
	RangeLabel   string                       `json:"rangeLabel"`   // 窗口展示名
	Available    bool                         `json:"available"`
	LogPath      string                       `json:"logPath"`
	From         int64                        `json:"from"`
	To           int64                        `json:"to"`
}

// RuleLogStatItem 是统计项（名称 + 计数）。
type RuleLogStatItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// RuleLogSummaryStats 读取规则日志并聚合统计。from/to 为 Unix 秒（0=不限）。
// topN 控制 Top 列表数量（默认 5）。分桶为最近 24 小时（按小时，固定 24 桶）。
func RuleLogSummaryStats(from, to int64, topN int) *RuleLogSummary {
	nowHour := time.Now().Truncate(time.Hour)
	startHour := nowHour.Add(-23 * time.Hour)
	keys := make([]string, 24)
	for i := range keys {
		keys[i] = startHour.Add(time.Duration(i) * time.Hour).Format(hourLayout)
	}
	spec := ruleLogSummarySpec{
		rangeKey: "24h", rangeLabel: "最近 24 小时", bucket: "hour",
		from: from, to: to, keys: keys,
		bucketOf: func(t time.Time) string { return t.Truncate(time.Hour).Format(hourLayout) },
	}
	return ruleLogSummary(topN, spec)
}

// RuleLogSummaryStatsRange 按最近时间范围聚合规则日志统计：
// rangeKey 为 "15m"/"1h"/"7d" 等预设；其余（含空/"24h"）为最近 24 小时。
func RuleLogSummaryStatsRange(rangeKey string, topN int) *RuleLogSummary {
	return RuleLogSummaryStatsWindow(rangeKey, 0, 0, topN)
}

const (
	hourLayout = "2006-01-02 15:00"
	minLayout  = "2006-01-02 15:04"
	dayLayout  = "2006-01-02"
)

type ruleLogSummarySpec struct {
	rangeKey   string
	rangeLabel string
	bucket     string // minute | hour | day
	from       int64
	to         int64
	keys       []string
	bucketOf   func(t time.Time) string
}

// RuleLogSummaryStatsWindow 按时间窗口聚合规则日志统计。
// rangeKey: "15m"（最近15分钟，1分钟桶）、"1h"（最近1小时，5分钟桶）、
// "24h"（默认，24小时桶）、"7d"（最近7天，按天桶）、
// "custom"（customFrom/customTo 为 Unix 秒，按跨度自动选桶）。
// topN 控制 Top 列表数量（<=0 默认 5）。
func RuleLogSummaryStatsWindow(rangeKey string, customFrom, customTo int64, topN int) *RuleLogSummary {
	spec := buildRuleLogSummarySpec(rangeKey, customFrom, customTo, time.Now())
	return ruleLogSummary(topN, spec)
}

func buildRuleLogSummarySpec(rangeKey string, customFrom, customTo int64, now time.Time) ruleLogSummarySpec {
	switch rangeKey {
	case "15m":
		end := now.Truncate(time.Minute)
		start := end.Add(-14 * time.Minute)
		keys := make([]string, 15)
		for i := range keys {
			keys[i] = start.Add(time.Duration(i) * time.Minute).Format(minLayout)
		}
		return ruleLogSummarySpec{
			rangeKey: "15m", rangeLabel: "最近 15 分钟", bucket: "minute",
			from: start.Unix(), to: now.Unix(), keys: keys,
			bucketOf: func(t time.Time) string { return t.Truncate(time.Minute).Format(minLayout) },
		}
	case "1h":
		end := now.Truncate(5 * time.Minute)
		start := end.Add(-55 * time.Minute)
		keys := make([]string, 12)
		for i := range keys {
			keys[i] = start.Add(time.Duration(i) * 5 * time.Minute).Format(minLayout)
		}
		return ruleLogSummarySpec{
			rangeKey: "1h", rangeLabel: "最近 1 小时", bucket: "minute",
			from: start.Unix(), to: now.Unix(), keys: keys,
			bucketOf: func(t time.Time) string { return t.Truncate(5 * time.Minute).Format(minLayout) },
		}
	case "7d":
		today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
		start := today.AddDate(0, 0, -6)
		keys := make([]string, 7)
		for i := range keys {
			keys[i] = start.AddDate(0, 0, i).Format(dayLayout)
		}
		return ruleLogSummarySpec{
			rangeKey: "7d", rangeLabel: "最近一周", bucket: "day",
			from: start.Unix(), to: now.Unix(), keys: keys,
			bucketOf: func(t time.Time) string { return t.Format(dayLayout) },
		}
	case "custom":
		if customFrom > 0 && customTo > customFrom {
			return buildCustomSummarySpec(customFrom, customTo)
		}
	}
	// 默认：最近 24 小时，按小时 24 桶
	end := now.Truncate(time.Hour)
	start := end.Add(-23 * time.Hour)
	keys := make([]string, 24)
	for i := range keys {
		keys[i] = start.Add(time.Duration(i) * time.Hour).Format(hourLayout)
	}
	return ruleLogSummarySpec{
		rangeKey: "24h", rangeLabel: "最近 24 小时", bucket: "hour",
		from: start.Unix(), to: now.Unix(), keys: keys,
		bucketOf: func(t time.Time) string { return t.Truncate(time.Hour).Format(hourLayout) },
	}
}

// buildCustomSummarySpec 按自定义时间跨度选择分桶粒度：
// <=15 分钟按 1 分钟；<=2 小时按 5 分钟；<=48 小时按小时；其余按天（最长 366 天）。
func buildCustomSummarySpec(from, to int64) ruleLogSummarySpec {
	const maxDays = 366
	if to-from > int64(maxDays*24*3600) {
		to = from + int64(maxDays*24*3600)
	}
	ft := time.Unix(from, 0).In(time.Local)
	tt := time.Unix(to, 0).In(time.Local)
	span := to - from
	mk := func(bucket string, step time.Duration, layout string, start, end time.Time, key func(time.Time) string) ruleLogSummarySpec {
		keys := make([]string, 0, 64)
		for cur := start; !cur.After(end) && len(keys) < 400; cur = cur.Add(step) {
			keys = append(keys, cur.Format(layout))
		}
		return ruleLogSummarySpec{
			rangeKey: "custom", rangeLabel: "自定义区间", bucket: bucket,
			from: from, to: to, keys: keys, bucketOf: key,
		}
	}
	switch {
	case span <= 15*60:
		return mk("minute", time.Minute, minLayout,
			ft.Truncate(time.Minute), tt.Truncate(time.Minute),
			func(t time.Time) string { return t.Truncate(time.Minute).Format(minLayout) })
	case span <= 2*3600:
		return mk("minute", 5*time.Minute, minLayout,
			ft.Truncate(5*time.Minute), tt.Truncate(5*time.Minute),
			func(t time.Time) string { return t.Truncate(5 * time.Minute).Format(minLayout) })
	case span <= 48*3600:
		return mk("hour", time.Hour, hourLayout,
			ft.Truncate(time.Hour), tt.Truncate(time.Hour),
			func(t time.Time) string { return t.Truncate(time.Hour).Format(hourLayout) })
	default:
		dayStart := func(t time.Time) time.Time {
			return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
		}
		return mk("day", 24*time.Hour, dayLayout,
			dayStart(ft), dayStart(tt),
			func(t time.Time) string { return t.Format(dayLayout) })
	}
}

// ruleLogSummary 是统计聚合的公共实现。
func ruleLogSummary(topN int, spec ruleLogSummarySpec) *RuleLogSummary {
	if topN <= 0 {
		topN = 5
	}
	out := &RuleLogSummary{
		Counts:     map[string]int{"rate": 0, "portlimit": 0, "conn": 0, "icmp": 0, "scan": 0},
		Kinds:      RuleLogKindLabels,
		Bucket:     spec.bucket,
		Range:      spec.rangeKey,
		RangeLabel: spec.rangeLabel,
		Available:  false,
		LogPath:    BanLogPath(),
		From:       spec.from,
		To:         spec.to,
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

	srcCount := map[string]int{}
	portCount := map[string]int{}
	keys := spec.keys
	bucketCount := map[string]int{}
	for _, k := range keys {
		bucketCount[k] = 0
	}
	bucketByKind := map[string]map[string]int{}
	for kind := range RuleLogKindLabels {
		m := map[string]int{}
		for _, k := range keys {
			m[k] = 0
		}
		bucketByKind[kind] = m
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		e, ok := parseRuleLogLine(sc.Text())
		if !ok {
			continue
		}
		if !inTimeRange(e.TS, spec.from, spec.to) {
			continue
		}
		out.Total++
		out.Counts[e.Kind]++
		if e.Source != "" {
			srcCount[e.Source]++
		}
		if e.Port != "" {
			portCount[e.Port]++
		}
		if e.TS > 0 {
			bucket := spec.bucketOf(time.Unix(e.TS, 0).In(time.Local))
			if _, ok := bucketCount[bucket]; ok {
				bucketCount[bucket]++
				if m := bucketByKind[e.Kind]; m != nil {
					m[bucket]++
				}
			}
		}
	}
	out.TopSources = topItems(srcCount, topN)
	out.TopPorts = topItems(portCount, topN)
	// 固定桶数，按时间升序
	out.ByHour = make([]RuleLogStatItem, 0, len(keys))
	for _, k := range keys {
		out.ByHour = append(out.ByHour, RuleLogStatItem{Name: k, Count: bucketCount[k]})
	}
	out.ByHourByKind = map[string][]RuleLogStatItem{}
	for kind, m := range bucketByKind {
		arr := make([]RuleLogStatItem, 0, len(keys))
		for _, k := range keys {
			arr = append(arr, RuleLogStatItem{Name: k, Count: m[k]})
		}
		out.ByHourByKind[kind] = arr
	}
	return out
}

// topItems 把 map 转为按计数降序的 Top 列表（数量超过 n 时截断，同计数按名称排序保证稳定）。
func topItems(m map[string]int, n int) []RuleLogStatItem {
	items := make([]RuleLogStatItem, 0, len(m))
	for k, v := range m {
		items = append(items, RuleLogStatItem{Name: k, Count: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count != items[j].Count {
			return items[i].Count > items[j].Count
		}
		return items[i].Name < items[j].Name
	})
	if len(items) > n {
		items = items[:n]
	}
	return items
}
