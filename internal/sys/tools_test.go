package sys

import "testing"

func TestRunToolRejectsUnlisted(t *testing.T) {
	// 未收录的工具
	if _, err := RunTool("rm", []string{"-rf", "/"}); err == nil {
		t.Fatal("rm must be rejected")
	}
	if _, err := RunTool("bash", []string{"-c", "id"}); err == nil {
		t.Fatal("bash must be rejected")
	}
	// 收录的工具，但参数不在示例中
	if _, err := RunTool("df", []string{"-h", ";", "id"}); err == nil {
		t.Fatal("unlisted args must be rejected")
	}
	if _, err := RunTool("ss", []string{"-tlnp", "&&", "whoami"}); err == nil {
		t.Fatal("injection args must be rejected")
	}
	// 交互式工具不提供执行
	if _, err := RunTool("iftop", nil); err == nil {
		t.Fatal("tty tool must be rejected")
	}
}

func TestRunToolAllowsListed(t *testing.T) {
	// 仅校验白名单匹配逻辑，不要求工具存在
	if !matchExample(findTool("df"), []string{"-hT"}) {
		t.Fatal("df -hT should match an example")
	}
	if matchExample(findTool("df"), []string{"-h"}) {
		t.Fatal("df -h is not in examples")
	}
	if !matchExample(findTool("ss"), []string{"-tlnp"}) {
		t.Fatal("ss -tlnp should match")
	}
	if !matchExample(findTool("lscpu"), []string{}) {
		t.Fatal("lscpu (empty args) should match")
	}
}

func TestSafeArgRegex(t *testing.T) {
	bad := []string{"a b", "a;b", "$(id)", "`id`", "a|b", "a&b", "a\nb", "a>b"}
	for _, s := range bad {
		if safeArgRe.MatchString(s) {
			t.Fatalf("arg %q must be rejected", s)
		}
	}
	good := []string{"-tlnp", "/www", "state", "established", "1.2.3.4", "--max-depth=1", "-h"}
	for _, s := range good {
		if !safeArgRe.MatchString(s) {
			t.Fatalf("arg %q should be allowed", s)
		}
	}
}

func TestToolCatalogSanity(t *testing.T) {
	cats := map[string]bool{}
	for _, c := range ToolCategories() {
		cats[c] = true
	}
	for _, tool := range ToolList() {
		if !toolNameRe.MatchString(tool.Name) {
			t.Fatalf("bad tool name: %q", tool.Name)
		}
		if !cats[tool.Category] {
			t.Fatalf("tool %s has unknown category %q", tool.Name, tool.Category)
		}
		// 可执行工具（非交互、非纯说明）至少要有一个示例
		if !tool.RequiresTTY && !tool.ExplainOnly && len(tool.Examples) == 0 {
			t.Fatalf("tool %s needs at least one example", tool.Name)
		}
		// 所有示例参数必须通过字符白名单
		for _, ex := range tool.Examples {
			for _, a := range ex.Args {
				if !safeArgRe.MatchString(a) {
					t.Fatalf("tool %s example has unsafe arg %q", tool.Name, a)
				}
			}
		}
	}
}

// 同名工具（lsof 同时出现在「网络」与「进程与调试」）的示例应都可匹配。
func TestRunToolDuplicateNameExamples(t *testing.T) {
	if len(findTools("lsof")) < 2 {
		t.Fatal("expected duplicate lsof entries across categories")
	}
	for _, args := range [][]string{{"-nP", "-i", "TCP"}, {"-nP", "-i", ":22"}} {
		var matched bool
		for _, cand := range findTools("lsof") {
			if findExample(cand, args) != nil {
				matched = true
			}
		}
		if !matched {
			t.Fatalf("lsof args %v should match an example in some category", args)
		}
	}
}
