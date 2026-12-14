package sys

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 直接设置 logStore 内部白名单（绕过 Unix 路径校验），
// 以便在任意平台验证增量/搜索逻辑。
func allowPathForTest(t *testing.T, file string) {
	t.Helper()
	logStore.Sources = []LogSource{{Name: "t", Path: file}}
	t.Cleanup(func() { logStore.Sources = nil })
}

func writeLog(t *testing.T, dir, content string) string {
	t.Helper()
	file := filepath.Join(dir, "app.log")
	if err := os.WriteFile(file, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	allowPathForTest(t, file)
	return file
}

func TestSearchLogWhitelist(t *testing.T) {
	file := writeLog(t, t.TempDir(), "line1 INFO ok\nline2 ERROR boom\nline3 ERROR fail\n")
	if _, err := SearchLog("/etc/passwd", SearchOptions{}); err == nil {
		t.Fatal("non-whitelisted must be rejected")
	}
	res, err := SearchLog(file, SearchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 3 {
		t.Fatalf("want 3 lines, got %d: %v", len(res.Lines), res.Lines)
	}
	if res.Offset <= 0 {
		t.Fatal("offset should advance")
	}
}

func TestSearchLogIncremental(t *testing.T) {
	file := writeLog(t, t.TempDir(), "a\nb\nc\n")
	first, err := SearchLog(file, SearchOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Lines) != 3 {
		t.Fatalf("want 3, got %v", first.Lines)
	}
	f, _ := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString("d\n")
	f.Close()

	second, err := SearchLog(file, SearchOptions{Offset: first.Offset})
	if err != nil {
		t.Fatal(err)
	}
	if len(second.Lines) != 1 || second.Lines[0] != "d" {
		t.Fatalf("incremental should get only 'd', got %v", second.Lines)
	}
	third, _ := SearchLog(file, SearchOptions{Offset: second.Offset})
	if len(third.Lines) != 0 {
		t.Fatalf("no new data expected, got %v", third.Lines)
	}
}

func TestSearchLogKeyword(t *testing.T) {
	file := writeLog(t, t.TempDir(), "INFO ok\nERROR boom\nERROR fail\nDEBUG x\n")
	res, err := SearchLog(file, SearchOptions{Keyword: "error"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 2 || res.Matched != 2 {
		t.Fatalf("keyword should match 2, got lines=%d matched=%d", len(res.Lines), res.Matched)
	}
	// 大小写不敏感
	res2, _ := SearchLog(file, SearchOptions{Keyword: "ERROR"})
	if len(res2.Lines) != 2 {
		t.Fatalf("case-insensitive match failed: %v", res2.Lines)
	}
}

func TestSearchLogRotation(t *testing.T) {
	file := writeLog(t, t.TempDir(), "old1\nold2\nold3\n")
	first, _ := SearchLog(file, SearchOptions{})
	// 轮转：文件变短
	if err := os.WriteFile(file, []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := SearchLog(file, SearchOptions{Offset: first.Offset})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Rotated {
		t.Fatalf("should detect rotation (offset=%d size=%d)", first.Offset, res.FileSize)
	}
	if len(res.Lines) != 1 || res.Lines[0] != "new" {
		t.Fatalf("after rotation should read from start, got %v", res.Lines)
	}
}

func TestSearchLogLimit(t *testing.T) {
	var b strings.Builder
	for i := 0; i < 100; i++ {
		b.WriteString("x ERROR line\n")
	}
	file := writeLog(t, t.TempDir(), b.String())
	res, err := SearchLog(file, SearchOptions{Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Lines) != 10 {
		t.Fatalf("limit 10, got %d", len(res.Lines))
	}
	if res.Matched != 100 {
		t.Fatalf("matched should count all 100, got %d", res.Matched)
	}
}
