package ai

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestChatMultiTurn(t *testing.T) {
	var got struct {
		Model    string        `json:"model"`
		Messages []interface{} `json:"messages"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer sk-test" {
			t.Errorf("missing auth header: %q", r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		// 回显最后一条 user 消息
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": "pong"}}},
		})
	}))
	defer srv.Close()

	c := New(Config{Enabled: true, BaseURL: srv.URL + "/v1", Model: "m1", APIKey: "sk-test"})
	ans, _, err := c.Chat("SYS PROMPT", []ChatMessage{
		{Role: "user", Content: "hi"},
		{Role: "assistant", Content: "hello"},
	}, "how are you")
	if err != nil {
		t.Fatal(err)
	}
	if ans != "pong" {
		t.Fatalf("answer = %q", ans)
	}
	if got.Model != "m1" {
		t.Fatalf("model = %q", got.Model)
	}
	// 应为 system + 2 历史 + 本次 user = 4 条
	if len(got.Messages) != 4 {
		t.Fatalf("messages = %d, want 4 (%v)", len(got.Messages), got.Messages)
	}
	if !strings.Contains(strings.ToLower(srv.URL), "http") {
		t.Fatal("bad url")
	}
}

func TestChatDisabled(t *testing.T) {
	c := New(Config{})
	if _, _, err := c.Chat("x", nil, "hi"); err != ErrDisabled {
		t.Fatalf("want ErrDisabled, got %v", err)
	}
}

// 上下文过大时应截断
func TestChatContextTruncation(t *testing.T) {
	var got struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": "ok"}}},
		})
	}))
	defer srv.Close()
	c := New(Config{Enabled: true, BaseURL: srv.URL + "/v1", Model: "m", APIKey: "k"})
	big := strings.Repeat("A", 60000)
	if _, _, err := c.Chat(big, nil, "hi"); err != nil {
		t.Fatal(err)
	}
	if len(got.Messages) == 0 || len(got.Messages[0].Content) > 48000+100 {
		t.Fatalf("context not truncated: len=%d", len(got.Messages[0].Content))
	}
}

func TestChatHistoryCap(t *testing.T) {
	var got struct {
		Messages []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]string{"role": "assistant", "content": "ok"}}},
		})
	}))
	defer srv.Close()
	c := New(Config{Enabled: true, BaseURL: srv.URL + "/v1", Model: "m", APIKey: "k"})
	// 100 条历史 → 应只保留 20 条 + system + user = 22
	var hist []ChatMessage
	for i := 0; i < 100; i++ {
		role := "user"
		if i%2 == 1 {
			role = "assistant"
		}
		hist = append(hist, ChatMessage{Role: role, Content: strings.Repeat("x", 100)})
	}
	if _, _, err := c.Chat("sys", hist, "hi"); err != nil {
		t.Fatal(err)
	}
	if len(got.Messages) != 22 {
		t.Fatalf("messages=%d want 22", len(got.Messages))
	}
}
