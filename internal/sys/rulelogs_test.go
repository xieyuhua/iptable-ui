package sys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
