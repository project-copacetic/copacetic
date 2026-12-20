//go:build !unix

package lifecycle

import "os/exec"

// Use CommandContext's default cancellation on platforms without Unix process groups.
func configurePluginProcess(*exec.Cmd) {}
