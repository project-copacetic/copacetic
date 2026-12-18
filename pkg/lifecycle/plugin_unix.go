//go:build unix

package lifecycle

import (
	"os/exec"
	"syscall"
)

// A plugin may be a script. Cancel its helpers as well as the shell.
func configurePluginProcess(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
