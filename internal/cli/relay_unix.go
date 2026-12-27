//go:build !windows

package cli

import (
	"os/exec"
	"syscall"
)

func detachCmd(cmd *exec.Cmd, _ bool) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}
}
