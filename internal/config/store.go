package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// Store 负责 JSON 配置的读写（原子写入）。
type Store struct {
	Path string
}

func NewStore(path string) *Store { return &Store{Path: path} }

// Load 读取配置；文件不存在时返回默认配置且不落盘。
func (s *Store) Load() (Config, error) {
	data, err := os.ReadFile(s.Path)
	if os.IsNotExist(err) {
		return Default(), nil
	}
	if err != nil {
		return Config{}, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{}, fmt.Errorf("解析配置失败: %w", err)
	}
	c.Normalize()
	return c, nil
}

// Save 校验后原子写入磁盘。
func (s *Store) Save(c Config) error {
	c.Normalize()
	if errs := c.Validate(); len(errs) > 0 {
		return &ValidationError{Errs: errs}
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(s.Path, append(data, '\n'))
}

// ValidationError 携带所有字段错误。
type ValidationError struct {
	Errs []string
}

func (e *ValidationError) Error() string {
	if len(e.Errs) == 0 {
		return "配置校验失败"
	}
	out := "配置校验失败:\n"
	for _, m := range e.Errs {
		out += "  - " + m + "\n"
	}
	return out
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
