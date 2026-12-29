// Command wslshim bridges Linux binary-analysis CLIs from a Windows/MSYS shell
// into WSL. Copying this binary to names such as objdump.exe or gdb.exe makes
// that command transparently execute inside WSL while inheriting the current
// working directory (relative paths keep working).
package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	msysDrivePath = regexp.MustCompile(`^/(?:cygdrive/)?([A-Za-z])/(.*)$`)
	windowsDrive  = regexp.MustCompile(`^([A-Za-z]):[\\/](.*)$`)
)

func main() {
	tool := strings.TrimSuffix(filepath.Base(os.Args[0]), filepath.Ext(os.Args[0]))
	args := os.Args[1:]
	if tool == "" || tool == "wslshim" || tool == "wslshim.exe" {
		if len(args) == 0 {
			fmt.Fprintln(os.Stderr, "wslshim: missing tool name")
			os.Exit(2)
		}
		tool = args[0]
		args = args[1:]
	}
	wslPath, err := exec.LookPath("wsl.exe")
	if err != nil {
		fmt.Fprintf(os.Stderr, "wslshim: wsl.exe not found in PATH: %v\n", err)
		os.Exit(127)
	}
	converted := make([]string, 0, len(args)+2)
	converted = append(converted, "-e", tool)
	for _, arg := range args {
		converted = append(converted, translatePath(arg))
	}
	cmd := exec.Command(wslPath, converted...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if runErr := cmd.Run(); runErr != nil {
		var exitErr *exec.ExitError
		if errors.As(runErr, &exitErr) {
			os.Exit(exitErr.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "wslshim: %s failed: %v\n", tool, runErr)
		os.Exit(1)
	}
}

func translatePath(arg string) string {
	if m := msysDrivePath.FindStringSubmatch(arg); m != nil {
		return "/mnt/" + strings.ToLower(m[1]) + "/" + m[2]
	}
	if m := windowsDrive.FindStringSubmatch(arg); m != nil {
		return "/mnt/" + strings.ToLower(m[1]) + "/" + strings.ReplaceAll(m[2], `\`, "/")
	}
	return arg
}
