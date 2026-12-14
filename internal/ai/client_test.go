package ai

import (
	"strings"
	"testing"
)

func TestDisabledByDefault(t *testing.T) {
	c := New(Config{})
	if c.Enabled() {
		t.Fatal("default config must be disabled")
	}
	if _, err := c.Analyze("log", ""); err != ErrDisabled {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

func TestRequireKey(t *testing.T) {
	c := New(Config{Enabled: true, BaseURL: "https://x", Model: "m"}) // 无 key
	if c.Enabled() {
		t.Fatal("must not be ready without key")
	}
	if _, err := c.Analyze("log", ""); err != ErrNoKey {
		t.Fatalf("want ErrNoKey, got %v", err)
	}
}

func TestStatusNoKeyLeak(t *testing.T) {
	c := New(Config{Enabled: true, BaseURL: "https://x", Model: "m", APIKey: "SECRET"})
	st := c.Status()
	for k, v := range st {
		if s, ok := v.(string); ok && strings.Contains(s, "SECRET") {
			t.Fatalf("status leaked key at %s", k)
		}
	}
	if st["ready"] != true {
		t.Fatalf("should be ready: %+v", st)
	}
}
