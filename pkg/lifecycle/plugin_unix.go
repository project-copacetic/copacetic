//go:build unix

package lifecycle

import (
	"os/exec"
	"sync"
	"syscall"
)

// A plugin may be a script. Its process group belongs to this lookup.
func runPlugin(cmd *exec.Cmd) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = sync.OnceValue(func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	})
	err := cmd.Run()
	// A successful plugin can leave helpers running with redirected streams.
	// WaitDelay only bounds inherited pipes. Clean up on every exit.
	if cmd.ProcessState != nil {
		_ = cmd.Cancel()
	}
	return err
}
