//go:build !windows

package sys

import (
	"os"
	"os/exec"
	"syscall"
)

// detach 让子进程脱离当前会话，SSH 断开后仍继续运行。
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

// execReplace 用脚本替换当前进程。
func execReplace(script string) error {
	return syscall.Exec(script, []string{script}, os.Environ())
}
