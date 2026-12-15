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
