//go:build !unix

package lifecycle

import "os/exec"

// Use CommandContext's default cancellation on platforms without Unix process groups.
func runPlugin(cmd *exec.Cmd) error { return cmd.Run() }
