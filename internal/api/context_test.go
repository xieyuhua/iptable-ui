package api

import (
	"strings"
	"testing"
)

func TestBuildAIContextBasics(t *testing.T) {
	s := &Server{}
	ctx := s.buildAIContext("")
	if ctx == "" {
		t.Fatal("context should not be empty")
	}
	if !strings.Contains(ctx, "防火墙") {
		t.Fatalf("context missing role prompt: %q", ctx[:60])
	}
	// 无 ipset / 日志时仍包含小节标题
	if !strings.Contains(ctx, "## 当前封禁 IP") {
		t.Fatalf("missing ipset section: %s", ctx)
	}
}

// 通过临时设置 FW_UI_KERN_LOG 验证规则日志被纳入上下文
func TestBuildAIContextWithRuleLog(t *testing.T) {
	dir := t.TempDir()
	p := dir + "/kern.log"
	if err := writeFile(p, "Dec 15 09:00:00 host kernel: FWUI:RATE: IN=eth0 SRC=203.0.113.9 DPT=443 PROTO=TCP\n"); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FW_UI_KERN_LOG", p)
	s := &Server{}
	ctx := s.buildAIContext("")
	if !strings.Contains(ctx, "规则日志统计") || !strings.Contains(ctx, "203.0.113.9") {
		t.Fatalf("rule log not included in context: %s", ctx)
	}
}
