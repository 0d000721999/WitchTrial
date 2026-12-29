#!/usr/bin/env bash
set -euo pipefail

# 1. Verify all 6 WitchTrial Go binaries are present and runnable
for bin in witchtrial-watchdog witchtrial-engine witchtrial-cve skillctl mcpd mcpctl; do
  command -v "$bin" >/dev/null
  "$bin" --version >/dev/null
done

# 2. Verify core CLI utilities (web/pwn/reverse/crypto/misc/intranet/cloud/evasion)
for cmd in curl jq rg file strings objdump readelf nm gdb gdb-multiarch \
           patchelf radare2 qemu-x86_64 qemu-aarch64 ROPgadget ropper \
           seccomp-tools one_gadget tshark binwalk exiftool socat xxd \
           openssl ip ss dig nmap smbclient john steghide zbarimg ffmpeg tesseract \
           nuclei; do
  command -v "$cmd" >/dev/null
done

# 3. Verify Python virtualenv core packages
/opt/venv/bin/python -c "import httpx, pwn, Crypto, gmpy2, sympy, z3, boto3, capstone, elftools, angr, lief, r2pipe, pefile, unicorn, keystone"
command -v vol >/dev/null

# 4. Verify nuclei http/cves index and witchtrial-cve lookup
CVE_DIR="${WITCHTRIAL_CVE_LIB:-/root/nuclei-templates/http/cves}"
test -d "$CVE_DIR"
[ "$(find "$CVE_DIR" -type f \( -name '*.yaml' -o -name '*.yml' \) | wc -l)" -gt 100 ]
witchtrial-cve --dirs | grep -q "http/cves"
witchtrial-cve "sharepoint" | head -n 3 >/dev/null || true

# 5. Verify read-only skill index across all domains and MCP registry config
skillctl search "http" --top 1 >/dev/null
skillctl search "multi-stage pivot" --domain intranet --top 1 >/dev/null
skillctl search "cloud metadata" --domain cloud --top 1 >/dev/null
skillctl search "waf bypass" --domain evasion --top 1 >/dev/null
skillctl search "network protocol service" --domain pwn --top 1 >/dev/null
skillctl load intranet/multi-stage-playbook >/dev/null
skillctl load pwn/elf-triage >/dev/null
mcpd --validate-config "${WITCHTRIAL_MCP_REGISTRY:-/etc/witchtrial/mcp-registry.yaml}"

echo "verify-tools: all checks passed"
