//go:build windows

package native

import (
	"os/exec"
	"strconv"
)

func configureProcessGroup(cmd *exec.Cmd) {
	// Windows process tree cleanup is handled via taskkill /T /F on timeout.
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	pid := strconv.Itoa(cmd.Process.Pid)
	_ = exec.Command("taskkill", "/T", "/F", "/PID", pid).Run()
	_ = cmd.Process.Kill()
}
