package native

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"time"
)

// toolProbeCmd prints one available CLI per line, then a line starting with PY:
// containing importable Python binary-analysis modules. It is executed once at
// startup so every challenge bootstrap knows which tools are actually present.
const toolProbeCmd = `for c in objdump readelf nm strings gdb gdb-multiarch radare2 rizin r2 r2agent patchelf qemu-x86_64 qemu-aarch64 qemu-aarch64-static seccomp-tools one_gadget ROPgadget ropper checksec strace ltrace python3 nmap socat sshpass proxychains4 chisel nuclei wsl; do command -v "$c" >/dev/null 2>&1 && printf "%s\n" "$c"; done
printf "PY:%s\n" "$(python3 -c "import importlib.util as u; print(' '.join(m for m in ['pwn','capstone','elftools','z3','angr','lief','r2pipe','ropper','unicorn','keystone','pefile','requests','httpx','boto3','impacket'] if u.find_spec(m)))" 2>/dev/null || true)"
if [ -n "$WITCHTRIAL_WORDLISTS_DIR" ] && [ -d "$WITCHTRIAL_WORDLISTS_DIR" ]; then printf "WL:%s\n" "$WITCHTRIAL_WORDLISTS_DIR"; fi
for d in "$WITCHTRIAL_CVE_LIB" /root/nuclei-templates/http/cves /opt/witchtrial/nuclei-templates/http/cves; do if [ -n "$d" ] && [ -d "$d" ]; then printf "CVE:%s\n" "$d"; break; fi; done`

type envToolSet struct {
	available    map[string]bool
	python       []string
	wordlistsDir string
	cveLib       string
}

func (e envToolSet) has(name string) bool { return e.available[name] }

// DetectEnvironmentNote probes the shell environment once and returns a compact
// capability summary for bootstrap messages. It never fails the engine startup.
func DetectEnvironmentNote(ctx context.Context, shell ShellExecutor) string {
	if shell == nil {
		return ""
	}
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	res, err := shell.Exec(probeCtx, "", toolProbeCmd, 8*time.Second)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return "Runtime Environment: probe failed (" + err.Error() + "); use `command -v` before relying on optional CLIs."
	}
	set := parseEnvToolSet(string(res.Output))
	return formatEnvironmentNote(set)
}

func parseEnvToolSet(text string) envToolSet {
	set := envToolSet{available: map[string]bool{}}
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "PY:") {
			set.python = strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "PY:")))
			continue
		}
		if strings.HasPrefix(line, "WL:") {
			set.wordlistsDir = strings.TrimSpace(strings.TrimPrefix(line, "WL:"))
			continue
		}
		if strings.HasPrefix(line, "CVE:") {
			set.cveLib = strings.TrimSpace(strings.TrimPrefix(line, "CVE:"))
			continue
		}
		// command -v may print a path or bare name; ignore hint lines.
		if strings.HasPrefix(strings.ToUpper(line), "[") {
			continue
		}
		name := line
		if idx := strings.LastIndexAny(line, `/\`); idx >= 0 {
			name = line[idx+1:]
		}
		name = strings.TrimSuffix(strings.ToLower(name), ".exe")
		if name != "" {
			set.available[name] = true
		}
	}
	return set
}

func formatEnvironmentNote(set envToolSet) string {
	critical := []string{
		"objdump", "readelf", "nm", "strings", "gdb", "gdb-multiarch",
		"radare2", "rizin", "r2", "patchelf", "qemu-x86_64", "qemu-aarch64",
		"seccomp-tools", "one_gadget", "ropgadget", "ropper", "python3",
		"nmap", "socat", "sshpass", "proxychains4", "chisel", "nuclei",
	}
	var avail, missing []string
	for _, name := range critical {
		if set.has(name) {
			avail = append(avail, name)
		} else {
			missing = append(missing, name)
		}
	}
	var b strings.Builder
	b.WriteString("Runtime Environment: OS=")
	b.WriteString(runtime.GOOS)
	b.WriteString("; available=[")
	b.WriteString(strings.Join(avail, ", "))
	b.WriteString("]")
	if len(missing) > 0 {
		b.WriteString("; missing=[")
		b.WriteString(strings.Join(missing, ", "))
		b.WriteString("]")
	}
	if len(set.python) > 0 {
		b.WriteString("; python_modules=[")
		b.WriteString(strings.Join(set.python, ", "))
		b.WriteString("]")
	}
	if set.wordlistsDir != "" {
		b.WriteString("; wordlists=")
		b.WriteString(set.wordlistsDir)
		b.WriteString(" (paths.txt, usernames.txt, passwords.txt, lfi.txt, sqli.txt)")
	}
	if set.cveLib != "" {
		b.WriteString("; cve_lib=")
		b.WriteString(set.cveLib)
		b.WriteString(" (lookup: witchtrial-cve <product|CVE-ID>; replay: nuclei -duc -u http://TARGET -t <yaml> or curl)")
	}
	if set.has("wsl") {
		b.WriteString("; WSL bridge: run Linux tools via `wsl -e <tool>` and ELF binaries via `wsl -e ./binary [args]` (relative paths inherit cwd)")
	}
	b.WriteString(". If a required CLI is missing, use the installed Python modules, `mcpctl` (if the MCP daemon is running), or load the relevant skill before assuming the capability is absent.")
	return b.String()
}
