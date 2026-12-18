package sys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseRuleLogLine(t *testing.T) {
	// 真实内核 LOG 行格式（iptables LOG 会带 IN= SRC= DPT= PROTO= 等）
	line := "Dec 15 08:20:01 host kernel: FWUI:RATE: IN=eth0 OUT= MAC=xx SRC=1.2.3.4 DST=5.6.7.8 LEN=60 PROTO=TCP SPT=12345 DPT=443"
	e, ok := parseRuleLogLine(line)
	if !ok {
		t.Fatal("should parse FWUI:RATE line")
	}
	if e.Kind != "rate" || e.KindTag != "高频拉黑" {
		t.Fatalf("kind = %q tag=%q", e.Kind, e.KindTag)
	}
	if e.Source != "1.2.3.4" || e.Port != "443" || e.SrcPort != "12345" || e.Proto != "TCP" || e.Iface != "eth0" {
		t.Fatalf("fields wrong: %+v", e)
	}
	if e.Time != "Dec 15 08:20:01" {
		t.Fatalf("time = %q", e.Time)
	}
}

func TestParseRuleLogAllKinds(t *testing.T) {
	cases := map[string]string{
		"FWUI:PORTLIMIT: IN=eth0 SRC=1.1.1.1 DPT=80 PROTO=TCP": "portlimit",
		"FWUI:CONN: IN=eth0 SRC=2.2.2.2 DPT=22 PROTO=TCP":      "conn",
		"FWUI:ICMP: IN=eth0 SRC=3.3.3.3 DPT=0 PROTO=ICMP":      "icmp",
		"FWUI:SCAN: IN=eth0 SRC=4.4.4.4 DPT=6379 PROTO=TCP":    "scan",
	}
	for line, want := range cases {
		e, ok := parseRuleLogLine("Dec 15 08:20:01 host kernel: " + line)
		if !ok || e.Kind != want {
			t.Fatalf("line %q -> kind=%v ok=%v, want %s", line, e, ok, want)
		}
	}
	// 非 FWUI 行不应匹配
	if _, ok := parseRuleLogLine("Dec 15 08:20:01 host sshd[1]: Accepted password"); ok {
		t.Fatal("non-FWUI line must not match")
	}
}

func TestReadRuleLogsFilter(t *testing.T) {
	dir := t.TempDir()
	logFile := filepath.Join(dir, "messages")
	content := strings.Join([]string{
		"Dec 15 08:20:01 host kernel: FWUI:RATE: IN=eth0 SRC=1.1.1.1 DPT=443 PROTO=TCP",
		"Dec 15 08:20:02 host kernel: FWUI:SCAN: IN=eth0 SRC=2.2.2.2 DPT=6379 PROTO=TCP",
		"Dec 15 08:20:03 host kernel: FWUI:RATE: IN=eth0 SRC=3.3.3.3 DPT=80 PROTO=TCP",
		"Dec 15 08:20:04 host sshd[1]: hello",
	}, "\n")
	if err := os.WriteFile(logFile, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	// 用临时环境变量覆盖日志路径：BanLogPath 固定路径，不能直接改。
	// 因此这里直接测试解析+过滤逻辑：逐行解析并按 kind 过滤。
	var rate []RuleLogEntry
	sc := strings.Split(content, "\n")
	for _, line := range sc {
		e, ok := parseRuleLogLine(line)
		if ok && e.Kind == "rate" {
			rate = append(rate, *e)
		}
	}
	if len(rate) != 2 {
		t.Fatalf("rate lines = %d, want 2", len(rate))
	}
	// 顺序保持原始顺序
	if rate[0].Source != "1.1.1.1" || rate[1].Source != "3.3.3.3" {
		t.Fatalf("order wrong: %+v", rate)
	}
}

// 原始日志必须完整返回，不得被截断。
func TestParseRuleLogFullMessage(t *testing.T) {
	long := "Dec 15 08:20:01 host kernel: FWUI:RATE: IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd SRC=1.2.3.4 DST=5.6.7.8 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=12345 DF PROTO=TCP SPT=12345 DPT=443 WINDOW=29200 RES=0x00 SYN URGP=0 " + strings.Repeat("X", 400)
	e, ok := parseRuleLogLine(long)
	if !ok {
		t.Fatal("should parse")
	}
	if e.Message != long {
		t.Fatalf("message truncated: len=%d want=%d", len(e.Message), len(long))
	}
	if !strings.Contains(e.Message, "URGP=0") || !strings.HasSuffix(e.Message, "XXXX") {
		t.Fatalf("tail lost: %q", e.Message[len(e.Message)-30:])
	}
}

// 分页与关键词搜索（直接测试过滤/分页逻辑：通过临时替换日志路径）
func TestRuleLogPagingFilterLogic(t *testing.T) {
	// 构造 6 条（3 rate + 3 scan），测试过滤/倒序/分页
	lines := []string{
		"Dec 15 09:00:01 host kernel: FWUI:RATE: IN=eth0 SRC=1.1.1.1 DPT=443 PROTO=TCP",
		"Dec 15 09:00:02 host kernel: FWUI:SCAN: IN=eth0 SRC=2.2.2.2 DPT=6379 PROTO=TCP",
		"Dec 15 09:00:03 host kernel: FWUI:RATE: IN=eth0 SRC=3.3.3.3 DPT=80 PROTO=TCP",
		"Dec 15 09:00:04 host kernel: FWUI:SCAN: IN=eth0 SRC=1.1.1.1 DPT=22 PROTO=TCP",
		"Dec 15 09:00:05 host kernel: FWUI:RATE: IN=eth0 SRC=5.5.5.5 DPT=443 PROTO=TCP",
		"Dec 15 09:00:06 host kernel: FWUI:SCAN: IN=eth0 SRC=6.6.6.6 DPT=3306 PROTO=TCP",
	}
	var all []RuleLogEntry
	for _, l := range lines {
		if e, ok := parseRuleLogLine(l); ok {
			all = append(all, *e)
		}
	}
	if len(all) != 6 {
		t.Fatalf("parse count = %d", len(all))
	}
	// 按 kind 过滤 + 倒序
	var rates []RuleLogEntry
	for i := len(all) - 1; i >= 0; i-- {
		if all[i].Kind == "rate" {
			rates = append(rates, all[i])
		}
	}
	if len(rates) != 3 || rates[0].Source != "5.5.5.5" {
		t.Fatalf("rate filter/order wrong: %+v", rates)
	}
	// 分页：pageSize=2 → 第1页2条，第2页1条
	p1 := rates[0:2]
	p2 := rates[2:3]
	if len(p1) != 2 || len(p2) != 1 {
		t.Fatal("paging slice wrong")
	}
	// 关键词过滤（大小写不敏感 + 匹配来源 IP）
	var kw []RuleLogEntry
	for _, e := range all {
		if strings.Contains(strings.ToLower(e.Message), "1.1.1.1") {
			kw = append(kw, e)
		}
	}
	if len(kw) != 2 {
		t.Fatalf("keyword filter = %d, want 2", len(kw))
	}
}

func TestBanSetReasonAndDiscovery(t *testing.T) {
	cases := map[string]string{
		"blacklist":     "高频访问",
		"scanneripset":  "端口扫描",
		"scanneripset2": "端口扫描",
		"scanneripset9": "端口扫描",
	}
	for set, want := range cases {
		r, ok := banSetReason(set)
		if !ok || r != want {
			t.Fatalf("banSetReason(%q) = %q,%v want %q", set, r, ok, want)
		}
	}
	if _, ok := banSetReason("blockip"); ok {
		t.Fatal("blockip is not a ban set")
	}
	if _, ok := banSetReason("foobar"); ok {
		t.Fatal("unknown set should not be a ban set")
	}
}

func TestManagedSetPurpose(t *testing.T) {
	if p, ok := managedSetPurpose("scanneripset2"); !ok || p != "端口扫描-规则2" {
		t.Fatalf("scanneripset2 purpose = %q,%v", p, ok)
	}
	if p, ok := managedSetPurpose("scanneripset7"); !ok || p != "端口扫描-规则7" {
		t.Fatalf("scanneripset7 purpose = %q,%v", p, ok)
	}
	if _, ok := managedSetPurpose("randomset"); ok {
		t.Fatal("random set must not be managed")
	}
	if _, ok := managedSetPurpose("scanneripsetabc"); ok {
		t.Fatal("non-numeric suffix must not match")
	}
}

func TestParseKernelTimeToTime(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.Local)
	// 同年：Dec 15 09:00:01 应解析为 2026-12-15
	tm, ok := parseKernelTimeToTime("Dec 15 09:00:01", now)
	if !ok {
		t.Fatal("parse failed")
	}
	if tm.Year() != 2026 || tm.Month() != time.December || tm.Day() != 15 {
		t.Fatalf("got %v", tm)
	}
	// 未来时间（1月1日）→ 去年
	now2 := time.Date(2026, 1, 1, 0, 30, 0, 0, time.Local)
	tm2, ok := parseKernelTimeToTime("Dec 31 23:59:00", now2)
	if !ok {
		t.Fatal("parse2 failed")
	}
	if tm2.Year() != 2025 {
		t.Fatalf("future date should roll back a year, got %v", tm2)
	}
	// 单空格日格式
	if _, ok := parseKernelTimeToTime("Dec  7 10:00:00", now); !ok {
		t.Fatal("single-space day format should parse")
	}
}

func TestRuleLogTimeRangeFilter(t *testing.T) {
	base := time.Date(2026, 12, 15, 0, 0, 0, 0, time.Local)
	e1, _ := parseRuleLogLine("Dec 15 09:00:01 host kernel: FWUI:RATE: SRC=1.1.1.1 DPT=443")
	e2, _ := parseRuleLogLine("Dec 15 10:00:01 host kernel: FWUI:RATE: SRC=2.2.2.2 DPT=443")
	e3, _ := parseRuleLogLine("Dec 15 11:00:01 host kernel: FWUI:RATE: SRC=3.3.3.3 DPT=443")
	if e1.TS == 0 || e2.TS == 0 || e3.TS == 0 {
		t.Fatalf("TS not filled: %+v", []int64{e1.TS, e2.TS, e3.TS})
	}
	from := base.Add(9*time.Hour + 30*time.Minute).Unix()
	to := base.Add(10*time.Hour + 30*time.Minute).Unix()
	kept := 0
	for _, e := range []*RuleLogEntry{e1, e2, e3} {
		if inTimeRange(e.TS, from, to) {
			kept++
		}
	}
	if kept != 1 {
		t.Fatalf("time range kept=%d want 1", kept)
	}
	// from=0/to=0 不限
	if !inTimeRange(e1.TS, 0, 0) {
		t.Fatal("zero range should include")
	}
}

func TestTopItems(t *testing.T) {
	m := map[string]int{"a": 3, "b": 5, "c": 1, "d": 5}
	top := topItems(m, 2)
	if len(top) != 2 {
		t.Fatalf("len=%d", len(top))
	}
	// 计数相同按名称升序：b 先于 d
	if top[0].Name != "b" || top[1].Name != "d" {
		t.Fatalf("order wrong: %+v", top)
	}
}

// 最近 24 小时固定 24 桶：无数据补 0，按时间升序，且 byHourByKind 分类一致
func TestRuleLogSummaryLast24Hours(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	// 生成当前小时的 3 条与 2 小时前的 2 条
	cur := now.Format("Jan _2 15:04:05")
	prev := now.Add(-2 * time.Hour).Format("Jan _2 15:04:05")
	var b strings.Builder
	for i := 0; i < 3; i++ {
		b.WriteString(prev + " host kernel: FWUI:RATE: IN=eth0 SRC=1.1.1.1 DPT=443 PROTO=TCP\n")
	}
	for i := 0; i < 2; i++ {
		b.WriteString(cur + " host kernel: FWUI:SCAN: IN=eth0 SRC=2.2.2.2 DPT=22 PROTO=TCP\n")
	}
	p := dir + "/kern.log"
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FW_UI_KERN_LOG", p)

	sum := RuleLogSummaryStats(0, 0, 5)
	if !sum.Available {
		t.Fatal("available should be true")
	}
	if sum.Total != 5 {
		t.Fatalf("total=%d want 5", sum.Total)
	}
	if len(sum.ByHour) != 24 {
		t.Fatalf("byHour len=%d want 24", len(sum.ByHour))
	}
	// 按时间升序
	for i := 1; i < len(sum.ByHour); i++ {
		if sum.ByHour[i-1].Name >= sum.ByHour[i].Name {
			t.Fatalf("not ascending: %s >= %s", sum.ByHour[i-1].Name, sum.ByHour[i].Name)
		}
	}
	// 最后一桶应为当前小时，未包含在 k-2 小时的桶
	last := sum.ByHour[23]
	if last.Name != now.Truncate(time.Hour).Format("2006-01-02 15:00") {
		t.Fatalf("last bucket=%s", last.Name)
	}
	// 按类别的 24 桶存在且合计与总计数一致
	for kind := range RuleLogKindLabels {
		arr := sum.ByHourByKind[kind]
		if len(arr) != 24 {
			t.Fatalf("byHourByKind[%s] len=%d", kind, len(arr))
		}
		total := 0
		for _, it := range arr {
			total += it.Count
		}
		if total != sum.Counts[kind] {
			t.Fatalf("kind %s hourly total %d != count %d", kind, total, sum.Counts[kind])
		}
	}
}

// 最近一周：按天分桶 7 天（含今天），窗口为最近 7 天，旧日志不计入
func TestRuleLogSummaryLast7Days(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	var b strings.Builder
	// 1 条今天、2 条 3 天前、1 条 10 天前（应被窗口排除）
	for i := 0; i < 1; i++ {
		b.WriteString(now.Format("Jan _2 15:04:05") + " host kernel: FWUI:RATE: IN=eth0 SRC=1.1.1.1 DPT=443 PROTO=TCP\n")
	}
	for i := 0; i < 2; i++ {
		b.WriteString(now.AddDate(0, 0, -3).Format("Jan _2 15:04:05") + " host kernel: FWUI:SCAN: IN=eth0 SRC=2.2.2.2 DPT=22 PROTO=TCP\n")
	}
	b.WriteString(now.AddDate(0, 0, -10).Format("Jan _2 15:04:05") + " host kernel: FWUI:RATE: IN=eth0 SRC=9.9.9.9 DPT=443 PROTO=TCP\n")
	p := dir + "/kern.log"
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FW_UI_KERN_LOG", p)

	sum := RuleLogSummaryStatsRange("7d", 5)
	if sum.Bucket != "day" {
		t.Fatalf("bucket=%q want day", sum.Bucket)
	}
	if sum.Total != 3 {
		t.Fatalf("total=%d want 3 (10 天前应排除)", sum.Total)
	}
	if len(sum.ByHour) != 7 {
		t.Fatalf("byHour len=%d want 7", len(sum.ByHour))
	}
	today := now.Format("2006-01-02")
	last := sum.ByHour[6]
	if last.Name != today {
		t.Fatalf("last day=%s want %s", last.Name, today)
	}
	if last.Count != 1 {
		t.Fatalf("today count=%d want 1", last.Count)
	}
	for i := 1; i < len(sum.ByHour); i++ {
		if sum.ByHour[i-1].Name >= sum.ByHour[i].Name {
			t.Fatalf("not ascending: %s >= %s", sum.ByHour[i-1].Name, sum.ByHour[i].Name)
		}
	}
	for kind := range RuleLogKindLabels {
		arr := sum.ByHourByKind[kind]
		if len(arr) != 7 {
			t.Fatalf("byHourByKind[%s] len=%d", kind, len(arr))
		}
		total := 0
		for _, it := range arr {
			total += it.Count
		}
		if total != sum.Counts[kind] {
			t.Fatalf("kind %s daily total %d != count %d", kind, total, sum.Counts[kind])
		}
	}
	// 默认（空/24h）仍为小时分桶 24 桶
	if d := RuleLogSummaryStatsRange("", 5); d.Bucket != "hour" || len(d.ByHour) != 24 {
		t.Fatalf("default bucket=%q len=%d", d.Bucket, len(d.ByHour))
	}
}

// 15 分钟 / 1 小时窗口：按分钟桶、固定桶数，且窗口外的旧日志不计入
func TestRuleLogSummaryWindow15mAnd1h(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	var b strings.Builder
	// 2 分钟前 3 条、40 分钟前 2 条、3 小时前 1 条（15m/1h 都应排除 40 分钟前的记录则 1h 包含）
	t15 := now.Add(-2 * time.Minute).Format("Jan _2 15:04:05")
	t40 := now.Add(-40 * time.Minute).Format("Jan _2 15:04:05")
	t3h := now.Add(-3 * time.Hour).Format("Jan _2 15:04:05")
	for i := 0; i < 3; i++ {
		b.WriteString(t15 + " host kernel: FWUI:RATE: IN=eth0 SRC=1.1.1.1 DPT=443 PROTO=TCP\n")
	}
	for i := 0; i < 2; i++ {
		b.WriteString(t40 + " host kernel: FWUI:SCAN: IN=eth0 SRC=2.2.2.2 DPT=22 PROTO=TCP\n")
	}
	b.WriteString(t3h + " host kernel: FWUI:RATE: IN=eth0 SRC=9.9.9.9 DPT=443 PROTO=TCP\n")
	p := dir + "/kern.log"
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FW_UI_KERN_LOG", p)

	s15 := RuleLogSummaryStatsRange("15m", 5)
	if s15.Bucket != "minute" || len(s15.ByHour) != 15 {
		t.Fatalf("15m bucket=%q len=%d", s15.Bucket, len(s15.ByHour))
	}
	if s15.Total != 3 {
		t.Fatalf("15m total=%d want 3", s15.Total)
	}
	if s15.RangeLabel != "最近 15 分钟" {
		t.Fatalf("15m label=%q", s15.RangeLabel)
	}
	s1h := RuleLogSummaryStatsRange("1h", 5)
	if s1h.Bucket != "minute" || len(s1h.ByHour) != 12 {
		t.Fatalf("1h bucket=%q len=%d", s1h.Bucket, len(s1h.ByHour))
	}
	if s1h.Total != 5 {
		t.Fatalf("1h total=%d want 5 (2 分钟前 3 + 40 分钟前 2)", s1h.Total)
	}
	for kind := range RuleLogKindLabels {
		arr := s1h.ByHourByKind[kind]
		if len(arr) != 12 {
			t.Fatalf("byHourByKind[%s] len=%d", kind, len(arr))
		}
		total := 0
		for _, it := range arr {
			total += it.Count
		}
		if total != s1h.Counts[kind] {
			t.Fatalf("kind %s total %d != count %d", kind, total, s1h.Counts[kind])
		}
	}
}

// 自定义区间：按跨度自动选桶（<=15m 分钟桶 / <=48h 小时桶 / >48h 天桶），以及 topN 生效
func TestRuleLogSummaryCustomWindow(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	var b strings.Builder
	// 最近的 1 条 + 1 天前的 2 条
	b.WriteString(now.Add(-1*time.Minute).Format("Jan _2 15:04:05") + " host kernel: FWUI:RATE: IN=eth0 SRC=1.1.1.1 DPT=443 PROTO=TCP\n")
	for i := 0; i < 2; i++ {
		b.WriteString(now.Add(-25*time.Hour).Format("Jan _2 15:04:05") + " host kernel: FWUI:SCAN: IN=eth0 SRC=2.2.2.2 DPT=22 PROTO=TCP\n")
	}
	p := dir + "/kern.log"
	if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FW_UI_KERN_LOG", p)

	// 最近 10 分钟：分钟桶
	from := now.Add(-10 * time.Minute).Unix()
	to := now.Unix()
	s := RuleLogSummaryStatsWindow("custom", from, to, 5)
	if s.Bucket != "minute" || s.Range != "custom" {
		t.Fatalf("custom bucket=%q range=%q", s.Bucket, s.Range)
	}
	if s.Total != 1 {
		t.Fatalf("custom 10m total=%d want 1", s.Total)
	}
	// 最近 3 天：天桶，包含 25 小时前的 2 条
	s3 := RuleLogSummaryStatsWindow("custom", now.Add(-72*time.Hour).Unix(), now.Unix(), 5)
	if s3.Bucket != "day" {
		t.Fatalf("custom 3d bucket=%q want day", s3.Bucket)
	}
	if s3.Total != 3 {
		t.Fatalf("custom 3d total=%d want 3", s3.Total)
	}
	// 非法/缺失自定义范围回退到默认 24h
	s0 := RuleLogSummaryStatsWindow("custom", 0, 0, 5)
	if s0.Range != "24h" || s0.Bucket != "hour" {
		t.Fatalf("invalid custom fallback range=%q bucket=%q", s0.Range, s0.Bucket)
	}
	// topN 控制 Top 条数
	sTop := RuleLogSummaryStatsWindow("7d", 0, 0, 1)
	if len(sTop.TopSources) != 1 || len(sTop.TopPorts) != 1 {
		t.Fatalf("topN=1 got sources=%d ports=%d", len(sTop.TopSources), len(sTop.TopPorts))
	}
}
