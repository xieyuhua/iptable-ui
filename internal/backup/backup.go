package backup

import (
	"archive/zip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const metaFile = "meta.json"

// CaptureRules 由外部注入，返回 "文件名 -> 内容" 的运行时规则快照。
type CaptureRules func() (map[string]string, error)

// Manager 管理基于目录的备份集合。
type Manager struct {
	Dir        string
	ConfigPath string
	ScriptPath string
	Capture    CaptureRules
}

// Meta 是每个备份的描述信息。
type Meta struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"createdAt"`
	Reason    string    `json:"reason"`
	Files     []string  `json:"files"`
	HasRules  bool      `json:"hasRules"`
	SizeBytes int64     `json:"sizeBytes"`
}

type createOpts struct {
	Reason       string
	IncludeRules bool
}

// Create 生成一个备份目录，包含配置、脚本及（可选）运行时规则快照。
func (m *Manager) Create(reason string, includeRules bool) (Meta, error) {
	id := newID()
	dir := filepath.Join(m.Dir, id)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Meta{}, err
	}

	var files []string
	copyIfExists := func(src, name string) error {
		data, err := os.ReadFile(src)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
		files = append(files, name)
		return nil
	}

	if err := copyIfExists(m.ConfigPath, "firewall.json"); err != nil {
		return Meta{}, err
	}
	if err := copyIfExists(m.ScriptPath, "new.sh"); err != nil {
		return Meta{}, err
	}

	hasRules := false
	if includeRules && m.Capture != nil {
		snap, err := m.Capture()
		if err == nil && len(snap) > 0 {
			for name, content := range snap {
				safe := filepath.Base(name)
				if safe == "." || safe == string(os.PathSeparator) {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, safe), []byte(content), 0o644); err != nil {
					return Meta{}, err
				}
				files = append(files, safe)
			}
			hasRules = true
		}
	}

	sort.Strings(files)
	meta := Meta{
		ID:        id,
		CreatedAt: time.Now().UTC(),
		Reason:    reason,
		Files:     files,
		HasRules:  hasRules,
	}
	meta.SizeBytes = dirSize(dir)

	data, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return Meta{}, err
	}
	if err := os.WriteFile(filepath.Join(dir, metaFile), data, 0o644); err != nil {
		return Meta{}, err
	}
	return meta, nil
}

// List 返回按时间倒序排列的备份。
func (m *Manager) List() ([]Meta, error) {
	entries, err := os.ReadDir(m.Dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Meta
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		meta, err := m.readMeta(e.Name())
		if err != nil {
			continue
		}
		out = append(out, meta)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

// Get 返回单个备份元信息。
func (m *Manager) Get(id string) (Meta, error) {
	if err := validateID(id); err != nil {
		return Meta{}, err
	}
	return m.readMeta(id)
}

// Delete 删除一个备份目录。
func (m *Manager) Delete(id string) error {
	if err := validateID(id); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(m.Dir, id))
}

// RestoreFiles 将备份中的配置与脚本写回当前路径。
func (m *Manager) RestoreFiles(id string) error {
	if err := validateID(id); err != nil {
		return err
	}
	dir := filepath.Join(m.Dir, id)
	if _, err := os.Stat(dir); err != nil {
		return fmt.Errorf("备份不存在: %s", id)
	}
	pairs := []struct {
		src  string
		dst  string
		mode os.FileMode
	}{
		{filepath.Join(dir, "firewall.json"), m.ConfigPath, 0o644},
		{filepath.Join(dir, "new.sh"), m.ScriptPath, 0o755},
	}
	for _, p := range pairs {
		data, err := os.ReadFile(p.src)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(p.dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p.dst, data, p.mode); err != nil {
			return err
		}
	}
	return nil
}

// ReadFile 读取备份内的单个文件（供界面查看）。
func (m *Manager) ReadFile(id, name string) (string, error) {
	if err := validateID(id); err != nil {
		return "", err
	}
	if err := validateID(name); err != nil {
		return "", err
	}
	data, err := os.ReadFile(filepath.Join(m.Dir, id, name))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// Zip 将备份目录打包到 w。
func (m *Manager) Zip(id string, w *zip.Writer) error {
	if err := validateID(id); err != nil {
		return err
	}
	dir := filepath.Join(m.Dir, id)
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		f, err := w.Create(filepath.ToSlash(rel))
		if err != nil {
			return err
		}
		_, err = f.Write(data)
		return err
	})
}

func (m *Manager) readMeta(id string) (Meta, error) {
	data, err := os.ReadFile(filepath.Join(m.Dir, id, metaFile))
	if err != nil {
		return Meta{}, err
	}
	var meta Meta
	if err := json.Unmarshal(data, &meta); err != nil {
		return Meta{}, err
	}
	return meta, nil
}

// ErrInvalidID 表示备份 ID 或文件名非法（用于映射为 HTTP 400）。
var ErrInvalidID = errors.New("非法的备份 ID 或文件名")

func validateID(id string) error {
	if id == "" || strings.ContainsAny(id, `/\`) || strings.Contains(id, "..") {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return nil
}

func newID() string {
	buf := make([]byte, 3)
	_, _ = rand.Read(buf)
	return time.Now().UTC().Format("20060102-150405") + "-" + hex.EncodeToString(buf)
}

func dirSize(dir string) int64 {
	var total int64
	filepath.Walk(dir, func(_ string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			total += info.Size()
		}
		return nil
	})
	return total
}
