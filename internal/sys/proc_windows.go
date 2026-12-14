//go:build windows

package sys

import (
	"fmt"
	"os/exec"
	"syscall"
)

const createNewProcessGroup = 0x00000200
const detachedProcess = 0x00000008

// detach 在 Windows 上以独立进程组启动（无 setsid 概念）。
func detach(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup | detachedProcess,
	}
}

// execReplace 在 Windows 上不支持 exec 替换。
func execReplace(string) error {
	return fmt.Errorf("direct 模式不支持 Windows，请使用 systemd 模式（会回退为独立进程执行）")
}
