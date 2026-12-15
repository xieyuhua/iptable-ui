package ai

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Config 是 AI 分析配置。默认 Enabled=false（不向外部发送任何内容）。
type Config struct {
	Enabled     bool    `json:"enabled"`
	BaseURL     string  `json:"baseUrl"` // OpenAI 兼容，如 https://api.openai.com/v1
	Model       string  `json:"model"`
	APIKey      string  `json:"-"` // 不序列化给前端；持久化到独立文件时单独处理
	MaxTokens   int     `json:"maxTokens"`
	Temperature float64 `json:"temperature"`
}

// ErrDisabled 表示 AI 功能未启用。
var ErrDisabled = errors.New("AI 分析未启用")

// ErrNoKey 表示缺少 API Key。
var ErrNoKey = errors.New("未配置 AI API Key")

// Client 是 OpenAI 兼容的对话客户端，支持运行时更新配置。
type Client struct {
	mu      sync.RWMutex
	cfg     Config
	http    *http.Client
	cfgPath string // 持久化文件路径（为空则不持久化）
}

func New(cfg Config) *Client {
	return &Client{
		cfg:  cfg,
		http: &http.Client{Timeout: 90 * time.Second},
	}
}

// SetConfigPath 指定持久化文件；若文件存在则加载覆盖当前配置。
func (c *Client) SetConfigPath(path string) {
	c.mu.Lock()
	c.cfgPath = path
	c.mu.Unlock()
	if data, err := os.ReadFile(path); err == nil {
		var fileCfg Config
		// 文件里包含敏感的 apiKey，单独结构
		var persisted struct {
			Enabled     bool    `json:"enabled"`
			BaseURL     string  `json:"baseUrl"`
			Model       string  `json:"model"`
			APIKey      string  `json:"apiKey"`
			MaxTokens   int     `json:"maxTokens"`
			Temperature float64 `json:"temperature"`
		}
		if json.Unmarshal(data, &persisted) == nil {
			fileCfg = Config{
				Enabled: persisted.Enabled, BaseURL: persisted.BaseURL,
				Model: persisted.Model, APIKey: persisted.APIKey,
				MaxTokens: persisted.MaxTokens, Temperature: persisted.Temperature,
			}
			// 仅当文件里配置过才覆盖（保留 CLI/env 的初始值作兜底）
			c.mu.Lock()
			if fileCfg.BaseURL != "" {
				c.cfg.BaseURL = fileCfg.BaseURL
			}
			if fileCfg.Model != "" {
				c.cfg.Model = fileCfg.Model
			}
			if fileCfg.APIKey != "" {
				c.cfg.APIKey = fileCfg.APIKey
			}
			if fileCfg.MaxTokens > 0 {
				c.cfg.MaxTokens = fileCfg.MaxTokens
			}
			if fileCfg.Temperature != 0 {
				c.cfg.Temperature = fileCfg.Temperature
			}
			// 文件里显式为 enabled=true 才覆盖
			if fileCfg.Enabled {
				c.cfg.Enabled = true
			}
			c.mu.Unlock()
		}
	}
}

// UpdateConfig 更新运行时配置；若配置了持久化路径则写入文件（0600）。
func (c *Client) UpdateConfig(newCfg Config) error {
	if newCfg.MaxTokens < 0 || newCfg.Temperature < 0 {
		return fmt.Errorf("无效的参数")
	}
	c.mu.Lock()
	c.cfg = newCfg
	path := c.cfgPath
	c.mu.Unlock()

	if path != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		persisted := map[string]any{
			"enabled":     newCfg.Enabled,
			"baseUrl":     newCfg.BaseURL,
			"model":       newCfg.Model,
			"apiKey":      newCfg.APIKey,
			"maxTokens":   newCfg.MaxTokens,
			"temperature": newCfg.Temperature,
		}
		data, err := json.MarshalIndent(persisted, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(path, append(data, '\n'), 0o600)
	}
	return nil
}

// Snapshot 返回当前配置副本（内部用）。
func (c *Client) Snapshot() Config {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg
}

// Enabled 返回功能是否可用。
func (c *Client) Enabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.cfg.Enabled && c.cfg.BaseURL != "" && c.cfg.APIKey != "" && c.cfg.Model != ""
}

// Status 返回前端可见的状态（不含完整密钥）。
func (c *Client) Status() map[string]any {
	c.mu.RLock()
	cfg := c.cfg
	ready := cfg.Enabled && cfg.BaseURL != "" && cfg.APIKey != "" && cfg.Model != ""
	c.mu.RUnlock()
	return map[string]any{
		"enabled":     cfg.Enabled,
		"ready":       ready,
		"model":       cfg.Model,
		"baseUrl":     cfg.BaseURL,
		"maxTokens":   cfg.MaxTokens,
		"temperature": cfg.Temperature,
		"hasKey":      cfg.APIKey != "",
		"keyHint":     maskKey(cfg.APIKey),
	}
}

// maskKey 只暴露末 4 位，避免密钥泄漏。
func maskKey(k string) string {
	if len(k) <= 4 {
		return ""
	}
	return "****" + k[len(k)-4:]
}

type chatMessage struct {
	Role      string `json:"role"`
	Content   string `json:"content"`
	Reasoning string `json:"reasoning_content,omitempty"`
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
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()

	if !cfg.Enabled {
		return "", ErrDisabled
	}
	if cfg.APIKey == "" || cfg.BaseURL == "" || cfg.Model == "" {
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
		Model:       cfg.Model,
		Messages:    []chatMessage{system, user},
		MaxTokens:   cfg.MaxTokens,
		Temperature: cfg.Temperature,
	}
	if payload.MaxTokens <= 0 {
		payload.MaxTokens = 1200
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	url := strings.TrimRight(cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)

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

// ChatMessage 是一条对话消息。
type ChatMessage struct {
	Role    string `json:"role"` // user | assistant
	Content string `json:"content"`
}

// Chat 进行多轮对话。systemPrompt 为系统提示（可含上下文数据），
// history 为历史消息（不含本次 user 消息），userMsg 为本次问题。
func (c *Client) Chat(systemPrompt string, history []ChatMessage, userMsg string) (content, reasoning string, err error) {
	c.mu.RLock()
	cfg := c.cfg
	c.mu.RUnlock()
	if !cfg.Enabled {
		return "", "", ErrDisabled
	}
	if cfg.APIKey == "" || cfg.BaseURL == "" || cfg.Model == "" {
		return "", "", ErrNoKey
	}
	const maxCtx = 48000 // 上下文总量上限
	if len(systemPrompt) > maxCtx {
		systemPrompt = systemPrompt[:maxCtx] + "\n…（上下文已截断）"
	}
	msgs := make([]chatMessage, 0, len(history)+2)
	if strings.TrimSpace(systemPrompt) != "" {
		msgs = append(msgs, chatMessage{Role: "system", Content: systemPrompt})
	}
	// 历史裁剪：最多保留最近 20 条，单条 ≤ 8000 字符，避免上下文无限膨胀
	const maxHistory = 20
	const maxMsgLen = 8000
	hist := make([]chatMessage, 0, len(history))
	for _, h := range history {
		if h.Role != "user" && h.Role != "assistant" {
			continue
		}
		c := h.Content
		if len(c) > maxMsgLen {
			c = c[:maxMsgLen] + "…"
		}
		hist = append(hist, chatMessage{Role: h.Role, Content: c})
	}
	if len(hist) > maxHistory {
		hist = hist[len(hist)-maxHistory:]
	}
	msgs = append(msgs, hist...)
	msg := userMsg
	if len(msg) > maxMsgLen {
		msg = msg[:maxMsgLen] + "…"
	}
	msgs = append(msgs, chatMessage{Role: "user", Content: msg})

	payload := chatRequest{Model: cfg.Model, Messages: msgs, MaxTokens: cfg.MaxTokens, Temperature: cfg.Temperature}
	if payload.MaxTokens <= 0 {
		payload.MaxTokens = 1500
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}
	url := strings.TrimRight(cfg.BaseURL, "/") + "/chat/completions"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.APIKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return "", "", fmt.Errorf("请求 AI 服务失败: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var cr chatResponse
	_ = json.Unmarshal(data, &cr)
	if resp.StatusCode != http.StatusOK {
		if cr.Error != nil && cr.Error.Message != "" {
			return "", "", fmt.Errorf("AI 服务返回错误(%d): %s", resp.StatusCode, cr.Error.Message)
		}
		return "", "", fmt.Errorf("AI 服务返回错误(%d): %s", resp.StatusCode, truncate(string(data), 300))
	}
	if len(cr.Choices) == 0 {
		return "", "", fmt.Errorf("AI 服务无返回内容")
	}
	return cr.Choices[0].Message.Content, cr.Choices[0].Message.Reasoning, nil
}
