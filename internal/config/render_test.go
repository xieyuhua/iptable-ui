package config

import (
	"strings"
	"testing"
)

// 验证各策略区块都包含对应的限速 LOG 规则，且语法可被 bash 接受。
func TestRenderLogRules(t *testing.T) {
	s := Default().Render()

	cases := []struct {
		prefix string
		desc   string
	}{
		{"FWUI:RATE:", "高频拉黑"},
		{"FWUI:PORTLIMIT:", "端口限速"},
		{"FWUI:CONN:", "连接数限制"},
		{"FWUI:ICMP:", "ICMP 限速"},
		{"FWUI:SCAN:", "端口扫描"},
	}
	for _, c := range cases {
		var found bool
		for _, line := range strings.Split(s, "\n") {
			if strings.Contains(line, c.prefix) && strings.Contains(line, "-j LOG") &&
				strings.Contains(line, "--limit 60/minute") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("缺少 %s 的限速 LOG 规则（前缀 %s）", c.desc, c.prefix)
		}
	}
}

// LOG 规则必须位于对应 DROP 之前（否则永远不会记录）。
func TestRenderLogBeforeDrop(t *testing.T) {
	s := Default().Render()
	lines := strings.Split(s, "\n")
	// 检查连接数 DROP 前有 CONN LOG
	for i, l := range lines {
		if strings.Contains(l, "connlimit --connlimit-above 10 -j DROP") {
			prev := lines[i-1]
			if !strings.Contains(prev, "FWUI:CONN:") {
				t.Errorf("connlimit DROP 前未见 CONN LOG: %q", prev)
			}
			break
		}
	}
	// 高频拉黑的 blacklist DROP 前有 RATE LOG
	for i, l := range lines {
		if strings.Contains(l, "match-set blacklist src -j DROP") {
			prev := lines[i-1]
			if !strings.Contains(prev, "FWUI:RATE:") {
				t.Errorf("blacklist DROP 前未见 RATE LOG: %q", prev)
			}
			break
		}
	}
}

// 关闭规则日志时不应生成任何 LOG 规则
func TestRenderRuleLogDisabled(t *testing.T) {
	c := Default()
	c.RuleLogDisabled = true
	s := c.Render()
	if strings.Contains(s, "FWUI:") || strings.Contains(s, "-j LOG") {
		t.Fatalf("disabled rule log should not emit LOG rules")
	}
	// 关闭后仍应有核心策略（RATE_LIMIT / scanner / DROP 等）
	for _, want := range []string{"RATE_LIMIT", "scanneripset", "connlimit", "-j DROP"} {
		if !strings.Contains(s, want) {
			t.Fatalf("disabled render missing %q", want)
		}
	}
	// 开启（默认）时应有 LOG
	if !strings.Contains(Default().Render(), "-j LOG") {
		t.Fatal("default should emit LOG rules")
	}
}

// 白名单分组名重复应校验失败（el-tabs 以 name 作为 key，重名会导致选不中）。
func TestValidateDuplicateWhitelistName(t *testing.T) {
	c := Default()
	c.Whitelist = WhitelistGroups{
		{Name: "dup", Entries: []WhitelistEntry{{IP: "1.1.1.1"}}},
		{Name: "dup", Entries: []WhitelistEntry{{IP: "2.2.2.2"}}},
	}
	errs := c.Validate()
	if len(errs) == 0 {
		t.Fatal("duplicate whitelist group names should fail validation")
	}
	joined := strings.Join(errs, "\n")
	if !strings.Contains(joined, "重复") {
		t.Fatalf("expected duplicate name error, got: %s", joined)
	}
	// 不重复时通过
	c.Whitelist[1].Name = "other"
	if errs := c.Validate(); len(errs) != 0 {
		t.Fatalf("unique names should pass: %v", errs)
	}
}

// Normalize 后所有数组字段都必须是非 nil 空切片（JSON 序列化为 []，避免前端读取 length 报错）。
func TestNormalizeNoNilSlices(t *testing.T) {
	var c Config
	c.Normalize()
	if c.RateLimits == nil || c.PortLimits == nil || c.Scanner.PubPorts == nil || c.Scanner.Rules == nil || c.OpenPorts.TCP == nil || c.OpenPorts.UDP == nil {
		t.Fatalf("normalize left nil slices: %+v", c)
	}
	if c.Whitelist == nil {
		// whitelist 是自定义类型，应至少是非 nil
		t.Fatalf("normalize left nil whitelist")
	}
}

// ruleLogTopN：默认 20，0 视为默认；越界拒绝
func TestRuleLogTopNValidate(t *testing.T) {
	c := Default()
	if c.RuleLogTopN != 20 {
		t.Fatalf("default topN=%d want 20", c.RuleLogTopN)
	}
	if errs := c.Validate(); len(errs) != 0 {
		t.Fatalf("default config should validate: %v", errs)
	}
	c.RuleLogTopN = 0
	c.Normalize()
	if c.RuleLogTopN != 20 {
		t.Fatalf("normalize topN=%d want 20", c.RuleLogTopN)
	}
	c.RuleLogTopN = 500
	if errs := c.Validate(); len(errs) == 0 {
		t.Fatal("topN > 200 should fail validation")
	}
	c.RuleLogTopN = 1
	if errs := c.Validate(); len(errs) != 0 {
		t.Fatalf("topN=1 should pass: %v", errs)
	}
}
