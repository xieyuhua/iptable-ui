package sys

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// Service 以 root 权限应用 new.sh。
//
// 设计要点：new.sh 的默认策略是 INPUT/OUTPUT DROP，执行瞬间会清空规则，
// 因此本服务自身启动时插入的 ACCEPT 规则会被冲掉。对远程 SSH 管理而言，
// 最稳妥的方式是脱离当前网络会话执行（systemd transient unit），
// 这样脚本执行不会因管理连接中断而半途而废，回滚也有据可查。
type Service struct {
	Opts CreateOptions
}

func NewService(opts CreateOptions) (*Service, error) {
	if err := opts.normalize(); err != nil {
		return nil, err
	}
	if err := os.Chmod(opts.ScriptPath, 0o755); err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("设置脚本可执行权限失败: %w", err)
	}
	return &Service{Opts: opts}, nil
}

// Apply 执行 new.sh。
//
// systemd 模式：通过 systemd-run 启动一次性 transient unit，立即返回；
// direct 模式：若进程已是 root，直接 syscall.Exec 替换当前进程。
func (s *Service) Apply() (string, error) {
	if os.Getuid() != 0 {
		return "", fmt.Errorf("需要 root 权限执行防火墙脚本（请用 root 运行本程序）")
	}

	switch s.Opts.Mode {
	case "systemd", "timer": // timer 为旧配置的兼容别名
		return s.applySystemd()
	case "direct":
		return s.applyDirect()
	default:
		return "", fmt.Errorf("未知执行模式: %q", s.Opts.Mode)
	}
}

var (
	capsOnce sync.Once
	capsVal  systemdRunCaps
)

func systemdCaps() systemdRunCaps {
	capsOnce.Do(func() { capsVal = probeSystemdRunCaps() })
	return capsVal
}

func (s *Service) applySystemd() (string, error) {
	if _, err := exec.LookPath("systemd-run"); err != nil {
		// 没有 systemd-run（容器/精简系统）→ 回退到脱离会话执行
		return s.applyDetached("未找到 systemd-run")
	}

	out, err := s.runSystemd(systemdCaps())
	if err == nil {
		return fmt.Sprintf("已提交执行 %s.service（等待脚本跑完）", s.Opts.TimerName), nil
	}

	msg := strings.TrimSpace(out)

	// 参数/属性兼容问题：都发生在单元启动前，可用更保守的参数安全重试。
	// 旧版 systemd（如 CentOS 7 的 219）对 -p 报 "Unknown assignment"。
	if isUnrecognizedOption(msg) || isUnknownProperty(msg) {
		out2, err2 := s.runSystemd(systemdRunCaps{ServiceType: true, Collect: true})
		if err2 == nil {
			return fmt.Sprintf("已提交执行 %s.service（已适配旧版 systemd 219）", s.Opts.TimerName), nil
		}
		msg = strings.TrimSpace(out2)
		// 再退一步：连 --service-type/--collect 都不要
		if isUnrecognizedOption(msg) {
			out3, err3 := s.runSystemd(systemdRunCaps{})
			if err3 == nil {
				return fmt.Sprintf("已提交执行 %s.service（最小参数模式）", s.Opts.TimerName), nil
			}
			msg = strings.TrimSpace(out3)
		}
	}

	// systemd 本身不可用 → 回退到脱离会话执行
	if systemdUnavailable(msg) {
		return s.applyDetached("systemd 不可用: " + firstLine(msg))
	}
	return "", fmt.Errorf("systemd-run 失败: %v: %s", err, msg)
}

func (s *Service) runSystemd(caps systemdRunCaps) (string, error) {
	cmd := exec.Command("systemd-run", SystemdRunArgs(s.Opts, caps)...)
	cmd.Dir = s.Opts.WorkDir
	if s.Opts.DBus {
		cmd.Env = append(os.Environ(), "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/systemd/private")
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// systemdUnavailable 判断错误是否表示 systemd 缺失/未运行（而非脚本执行失败）。
func systemdUnavailable(msg string) bool {
	l := strings.ToLower(msg)
	for _, kw := range []string{
		"failed to connect to bus",
		"system has not been booted with systemd",
		"is not running",
		"bus connection failed",
		"no such file or directory: /run/systemd",
		"无法连接到总线",
		"systemd 未运行",
	} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

// applyDetached 以脱离当前会话的方式执行脚本：
// 新会话（setsid）+ 输出写日志 + 不等待子进程，避免 SSH 断开导致执行中断。
// 脚本内部的 ESTABLISHED 规则会保住当前管理连接。
func (s *Service) applyDetached(reason string) (string, error) {
	logPath := filepath.Join(os.TempDir(), "firewall-apply.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return "", fmt.Errorf("%s；且无法创建日志文件: %w", reason, err)
	}
	defer logFile.Close()

	cmd := exec.Command(s.Opts.ScriptPath)
	cmd.Dir = s.Opts.WorkDir
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	detach(cmd)
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("%s；脱离会话执行失败: %w", reason, err)
	}
	// 不 Wait：子进程已在新会话中，父进程返回后继续运行。
	_ = cmd.Process.Release()
	return fmt.Sprintf("已回退为脱离会话执行（%s），输出见 %s", reason, logPath), nil
}

func (s *Service) applyDirect() (string, error) {
	if err := execReplace(s.Opts.ScriptPath); err != nil {
		return "", fmt.Errorf("执行脚本失败: %w", err)
	}
	return "脚本已执行", nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// CaptureRules 返回当前 iptables / ipset 的快照，供备份使用。
func CaptureRules() (map[string]string, error) {
	out := map[string]string{}
	if data, err := capture("iptables-save"); err == nil {
		out["iptables-save.txt"] = data
	}
	if data, err := capture("ipset", "save"); err == nil {
		out["ipset-save.txt"] = data
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("没有可用的 iptables/ipset 命令")
	}
	return out, nil
}

func capture(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	data, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return string(data), nil
}
