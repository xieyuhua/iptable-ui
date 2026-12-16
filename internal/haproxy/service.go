package haproxy

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Service 负责把配置写入 haproxy.cfg 并在系统上校验/重载。
type Service struct {
	ConfigFile string // /etc/haproxy/haproxy.cfg
	// BackupDir 可选：写入前备份旧 cfg
	BackupDir string
	// ReloadCmd 可选：自定义重载命令（默认按 systemctl reload haproxy → systemctl restart → haproxy -sf）
	ReloadCmd string
}

// Preview 返回渲染后的配置文本。
func (s *Service) Preview(c Config) string {
	c.Normalize()
	return c.Render()
}

// Check 把配置写入临时文件并用 `haproxy -c -f` 校验语法。
// 若系统没有 haproxy 命令，返回提示（不视为失败，仅校验文本渲染）。
func (s *Service) Check(c Config) (string, error) {
	c.Normalize()
	if errs := c.Validate(); len(errs) > 0 {
		return "", &ValidationError{Errs: errs}
	}
	bin, err := exec.LookPath("haproxy")
	if err != nil {
		return "系统未安装 haproxy，跳过语法检查（配置已通过字段校验）", nil
	}
	tmp, err := os.CreateTemp("", "haproxy-check-*.cfg")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.WriteString(c.Render()); err != nil {
		tmp.Close()
		return "", err
	}
	tmp.Close()
	out, err := exec.Command(bin, "-c", "-f", name).CombinedOutput()
	msg := strings.TrimSpace(string(out))
	if err != nil {
		return msg, fmt.Errorf("haproxy 配置检查失败: %s", msg)
	}
	return "haproxy 语法检查通过", nil
}

// Apply 写入目标 haproxy.cfg 并重载 HAProxy。
// 若 Config.Enabled=false，则只保存 JSON，不写入/重载（返回提示）。
func (s *Service) Apply(c Config) (string, error) {
	c.Normalize()
	if errs := c.Validate(); len(errs) > 0 {
		return "", &ValidationError{Errs: errs}
	}
	if !c.Enabled {
		return "HAProxy 总开关未启用，已保存配置但未写入/重载", nil
	}
	if s.ConfigFile == "" {
		return "", fmt.Errorf("未配置 haproxy.cfg 路径")
	}
	if os.Getuid() != 0 {
		return "", fmt.Errorf("需要 root 权限写入 haproxy.cfg 并重载 HAProxy")
	}
	// 先校验（有 haproxy 命令时）
	if bin, err := exec.LookPath("haproxy"); err == nil {
		tmp, err := os.CreateTemp("", "haproxy-check-*.cfg")
		if err == nil {
			name := tmp.Name()
			_, _ = tmp.WriteString(c.Render())
			tmp.Close()
			out, cerr := exec.Command(bin, "-c", "-f", name).CombinedOutput()
			os.Remove(name)
			if cerr != nil {
				return "", fmt.Errorf("haproxy 配置检查失败: %s", strings.TrimSpace(string(out)))
			}
		}
	}
	// 备份旧配置
	if s.BackupDir != "" {
		if old, err := os.ReadFile(s.ConfigFile); err == nil {
			_ = os.MkdirAll(s.BackupDir, 0o755)
			_ = os.WriteFile(filepath.Join(s.BackupDir, "haproxy.cfg.bak"), old, 0o644)
		}
	}
	// 原子写入
	if err := writeFileAtomic(s.ConfigFile, []byte(c.Render())); err != nil {
		return "", fmt.Errorf("写入 haproxy.cfg 失败: %w", err)
	}
	// 重载
	msg, err := s.reload()
	if err != nil {
		return "", err
	}
	return "已写入 " + s.ConfigFile + " 并" + msg, nil
}

// reload 尝试 systemctl reload haproxy，失败则 restart。
func (s *Service) reload() (string, error) {
	if s.ReloadCmd != "" {
		out, err := exec.Command("sh", "-c", s.ReloadCmd).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("重载失败: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return "执行自定义重载成功", nil
	}
	if _, err := exec.LookPath("systemctl"); err == nil {
		if out, err := exec.Command("systemctl", "reload", "haproxy").CombinedOutput(); err == nil {
			return "重载 HAProxy 成功", nil
		} else if out2, err2 := exec.Command("systemctl", "restart", "haproxy").CombinedOutput(); err2 == nil {
			return "重启 HAProxy 成功", nil
		} else {
			_ = out
			_ = out2
		}
	}
	// 没有 systemd：尝试 haproxy -sf 使用 pidfile 平滑重载
	if bin, err := exec.LookPath("haproxy"); err == nil {
		pidFile := "/var/run/haproxy.pid"
		pid, rerr := os.ReadFile(pidFile)
		args := []string{"-f", s.ConfigFile}
		if rerr == nil && strings.TrimSpace(string(pid)) != "" {
			args = append(args, "-sf", strings.TrimSpace(string(pid)))
		}
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("重载 HAProxy 失败: %s", strings.TrimSpace(string(out)))
		}
		return "重载 HAProxy 成功", nil
	}
	return "", fmt.Errorf("无法重载 HAProxy（未找到 systemctl/haproxy）")
}
