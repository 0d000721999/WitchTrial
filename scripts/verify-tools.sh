#!/usr/bin/env bash
set -euo pipefail

# 1. Verify all 5 Aegis Go binaries are present and runnable
for bin in aegis-watchdog aegis-engine skillctl mcpd mcpctl; do
  command -v "$bin" >/dev/null
  "$bin" --version >/dev/null
done

# 2. Verify core CLI utilities (web/pwn/reverse/crypto/misc/intranet/cloud/evasion)
for cmd in curl jq rg file strings objdump readelf nm gdb gdb-multiarch \
           patchelf radare2 qemu-x86_64 qemu-aarch64 ROPgadget ropper \
           seccomp-tools one_gadget tshark binwalk exiftool socat xxd \
           openssl ip ss dig nmap smbclient john steghide zbarimg ffmpeg tesseract; do
  command -v "$cmd" >/dev/null
done

# 3. Verify Python virtualenv core packages
/opt/venv/bin/python -c "import httpx, pwn, Crypto, gmpy2, sympy, z3, boto3, capstone, elftools, angr, lief, r2pipe, pefile, unicorn, keystone"
command -v vol >/dev/null

# 4. Verify read-only skill index across all domains and MCP registry config
skillctl search "http" --top 1 >/dev/null
skillctl search "multi-stage pivot" --domain intranet --top 1 >/dev/null
skillctl search "cloud metadata" --domain cloud --top 1 >/dev/null
skillctl search "waf bypass" --domain evasion --top 1 >/dev/null
skillctl search "network protocol service" --domain pwn --top 1 >/dev/null
skillctl load intranet/multi-stage-playbook >/dev/null
skillctl load pwn/elf-triage >/dev/null
mcpd --validate-config "${AEGIS_MCP_REGISTRY:-/etc/aegis/mcp-registry.yaml}"

echo "verify-tools: all checks passed"
