package sys

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"
)

var unitRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// CreateOptions 描述一次应用（执行 new.sh）的方式。
type CreateOptions struct {
	ScriptPath string
	WorkDir    string
	Mode       string // "systemd" | "direct"
	TimerName  string // systemd transient unit 名，例如 firewall-apply
	DBus       bool   // 是否带上 DBUS_SESSION_BUS_ADDRESS（SSH 会话常见需要）
}

// normalize 填充默认值并校验。
func (o *CreateOptions) normalize() error {
	if o.ScriptPath == "" {
		return fmt.Errorf("脚本路径为空")
	}
	if o.WorkDir == "" {
		o.WorkDir = "/"
	}
	if o.TimerName == "" {
		o.TimerName = "firewall-apply"
	}
	if !unitRe.MatchString(o.TimerName) {
		return fmt.Errorf("非法 systemd unit 名: %q", o.TimerName)
	}
	if o.Mode == "" {
		o.Mode = "systemd"
	}
	return nil
}

// systemdRunCaps 记录本机 systemd-run 实际支持的参数。
// 老版本（CentOS 7 的 systemd 219）差异极大：
//   - 完全没有 -p/--property（任何 -p 都会报 Unknown assignment）
//   - 没有 --no-block
//   - 用 --service-type=TYPE 指定服务类型
//   - 没有 --collect 以外的 -G（有 --collect）
type systemdRunCaps struct {
	Property    bool // 支持 -p/--property
	ServiceType bool // 支持 --service-type=TYPE
	NoBlock     bool // 支持 --no-block
	Collect     bool // 支持 --collect
	Description bool // 支持 --description
}

// probeSystemdRunCaps 解析 `systemd-run --help` 判断参数支持情况。
func probeSystemdRunCaps() systemdRunCaps {
	out, err := exec.Command("systemd-run", "--help").CombinedOutput()
	if err != nil {
		return systemdRunCaps{}
	}
	s := string(out)
	return systemdRunCaps{
		Property:    strings.Contains(s, "--property"),
		ServiceType: strings.Contains(s, "--service-type"),
		NoBlock:     strings.Contains(s, "--no-block"),
		Collect:     strings.Contains(s, "--collect"),
		Description: strings.Contains(s, "--description"),
	}
}

// SystemdRunArgs 构造 systemd-run 的参数（不含可执行文件名）。
//
// 兼容策略：
//   - 新版：-p Type=oneshot + -p WorkingDirectory/StandardOutput/StandardError
//   - 旧版 219：只能用 --service-type=oneshot；WorkingDirectory 等属性不支持，
//     因此用 `sh -c 'cd <dir> && exec <script>'` 实现等效行为，并把输出重定向到日志。
func SystemdRunArgs(o CreateOptions, caps systemdRunCaps) []string {
	args := []string{"--unit=" + o.TimerName}
	if caps.Description {
		args = append(args, "--description=Firewall apply (transient)")
	}
	if caps.Collect {
		args = append(args, "--collect")
	}
	if caps.NoBlock {
		args = append(args, "--no-block")
	}

	if caps.Property {
		// 新版：直接设置属性
		args = append(args,
			"-p", "Type=oneshot",
			"-p", "WorkingDirectory="+o.WorkDir,
			"-p", "StandardOutput=journal",
			"-p", "StandardError=journal",
			o.ScriptPath,
		)
		return args
	}

	// 旧版：没有 -p。Type 用 --service-type；工作目录/输出用 sh -c 包装实现。
	if caps.ServiceType {
		args = append(args, "--service-type=oneshot")
	}
	wrapped := fmt.Sprintf("cd %s && exec %s", shellQuote(o.WorkDir), shellQuote(o.ScriptPath))
	args = append(args, "/bin/sh", "-c", wrapped)
	return args
}

// shellQuote 用单引号包裹，用于拼接到 sh -c 的字符串中。
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// isUnrecognizedOption 判断错误是否由不支持的 CLI 参数引起。
// 此类错误发生在 systemd-run 启动任何单元之前，重试是安全的。
func isUnrecognizedOption(msg string) bool {
	l := strings.ToLower(msg)
	for _, kw := range []string{
		"unrecognized option",
		"invalid option",
		"unknown option",
		"无法识别的选项",
		"无效选项",
	} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

// isUnknownProperty 判断错误是否由 systemd 不支持的属性引起
// （如旧版对 -p 报 "Unknown assignment Type=oneshot"）。
func isUnknownProperty(msg string) bool {
	l := strings.ToLower(msg)
	for _, kw := range []string{
		"unknown assignment",
		"unknown property",
		"failed to create bus message",
		"未知赋值",
	} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}
