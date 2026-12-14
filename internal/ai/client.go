package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Config 是 AI 分析配置。默认 Enabled=false（不向外部发送任何内容）。
type Config struct {
	Enabled     bool    `json:"enabled"`
	BaseURL     string  `json:"baseUrl"` // OpenAI 兼容，如 https://api.openai.com/v1
	Model       string  `json:"model"`
	APIKey      string  `json:"-"` // 不序列化给前端
	MaxTokens   int     `json:"maxTokens"`
	Temperature float64 `json:"temperature"`
}

// ErrDisabled 表示 AI 功能未启用。
var ErrDisabled = errors.New("AI 分析未启用")

// ErrNoKey 表示缺少 API Key。
var ErrNoKey = errors.New("未配置 AI API Key")

// Client 是 OpenAI 兼容的对话客户端。
type Client struct {
	cfg  Config
	http *http.Client
}

func New(cfg Config) *Client {
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: 90 * time.Second},
	}
}

// Enabled 返回功能是否可用。
func (c *Client) Enabled() bool {
	return c.cfg.Enabled && c.cfg.BaseURL != "" && c.cfg.APIKey != "" && c.cfg.Model != ""
}

// Status 返回前端可见的状态（不含密钥）。
func (c *Client) Status() map[string]any {
	return map[string]any{
		"enabled": c.cfg.Enabled,
		"ready":   c.Enabled(),
		"model":   c.cfg.Model,
		"baseUrl": c.cfg.BaseURL,
	}
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model       string        `json:"model"`
	Messages    []chatMessage `json:"messages"`
	MaxTokens   int           `json:"max_tokens,omitempty"`
	Temperature float64       `json:"temperature,omitempty"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

// Analyze 把日志内容交给模型分析，返回自然语言结论。
func (c *Client) Analyze(logContent, question string) (string, error) {
	if !c.cfg.Enabled {
		return "", ErrDisabled
	}
	if c.cfg.APIKey == "" || c.cfg.BaseURL == "" || c.cfg.Model == "" {
		return "", ErrNoKey
	}
	// 控制发送体量
	const maxLog = 40000
	if len(logContent) > maxLog {
		logContent = logContent[len(logContent)-maxLog:] // 保留末尾（最新日志）
	}
	if strings.TrimSpace(question) == "" {
		question = "请分析这些日志，定位错误原因并给出排查建议。"
	}

	system := chatMessage{Role: "system", Content: "你是资深 Linux 运维工程师。请基于用户提供的日志，" +
		"用简洁的中文指出：主要问题、可能根因、排查步骤、修复建议。若信息不足请说明还需要哪些信息。"}
	user := chatMessage{Role: "user", Content: "问题：" + question + "\n\n日志：\n" + logContent}

	payload := chatRequest{
		Model:       c.cfg.Model,
		Messages:    []chatMessage{system, user},
		MaxTokens:   c.cfg.MaxTokens,
		Temperature: c.cfg.Temperature,
	}
	if payload.MaxTokens <= 0 {
		payload.MaxTokens = 1200
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	url := strings.TrimRight(c.cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("请求 AI 服务失败: %w", err)
	}
	defer resp.Body.Close()

	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var cr chatResponse
	_ = json.Unmarshal(data, &cr)
	if resp.StatusCode != http.StatusOK {
		if cr.Error != nil && cr.Error.Message != "" {
			return "", fmt.Errorf("AI 服务返回错误(%d): %s", resp.StatusCode, cr.Error.Message)
		}
		return "", fmt.Errorf("AI 服务返回错误(%d): %s", resp.StatusCode, truncate(string(data), 300))
	}
	if len(cr.Choices) == 0 {
		return "", fmt.Errorf("AI 服务无返回内容")
	}
	return cr.Choices[0].Message.Content, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
