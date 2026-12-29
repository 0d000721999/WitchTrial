#!/usr/bin/env bash
set -euo pipefail

# Build Windows WSL bridge shims next to witchtrial-engine.exe so Linux binary
# analysis tools (objdump/readelf/nm/strings/gdb) work from Git Bash PATH.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p bin
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o bin/wslshim.exe ./cmd/wslshim
for tool in objdump readelf nm strings gdb addr2line size objcopy ar c++filt; do
  cp bin/wslshim.exe "bin/${tool}.exe"
done
echo "built WSL shims in $ROOT/bin"
