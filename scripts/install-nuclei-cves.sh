#!/bin/bash
# Install pinned nuclei binary and official projectdiscovery/nuclei-templates
# http/cves tree. Product lookup is done by `witchtrial-cve` / grep; the full
# tree is never printed or used for blind scanning.
set -euo pipefail

NUCLEI_URL="${NUCLEI_URL:-https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip}"
NUCLEI_SHA256="${NUCLEI_SHA256:-ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6}"
TEMPLATES_URL="${TEMPLATES_URL:-https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/e5f19e6144135e107962bb943231413796fd7fe7}"
TEMPLATES_SHA256="${TEMPLATES_SHA256:-0dc334333848bd189a589247d6f4eed0d0f9cb9956c00cc45c569630817aaf43}"
DEST="${WITCHTRIAL_NUCLEI_ROOT:-/root/nuclei-templates}"
CVES="$DEST/http/cves"
EXTRAS="${WITCHTRIAL_CVE_POC:-/opt/witchtrial/cve-poc}"

# Install tools directly; do not propagate a host proxy.
export HTTP_PROXY= HTTPS_PROXY= ALL_PROXY= FTP_PROXY=
export http_proxy= https_proxy= all_proxy= ftp_proxy=
export NO_PROXY="*" no_proxy="*"

count_yaml() {
  local root="$1"
  find "$root" -type f \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null | wc -l
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

if command -v nuclei >/dev/null 2>&1 && nuclei -version >/dev/null 2>&1; then
  echo "nuclei already installed: $(command -v nuclei)"
else
  echo "fetch nuclei"
  curl -fsSL --retry 4 --retry-delay 2 -A "witchtrial-nuclei" -o "$tmp/nuclei.zip" "$NUCLEI_URL"
  echo "$NUCLEI_SHA256  $tmp/nuclei.zip" | sha256sum -c -
  mkdir -p "$tmp/nuclei"
  unzip -q "$tmp/nuclei.zip" -d "$tmp/nuclei"
  test -f "$tmp/nuclei/nuclei"
  install -m 0755 "$tmp/nuclei/nuclei" /usr/local/bin/nuclei
  echo "installed nuclei: $(/usr/local/bin/nuclei -version 2>&1 | head -n 1)"
fi

if [ -d "$CVES" ] && [ "$(count_yaml "$CVES")" -gt 100 ]; then
  echo "nuclei http/cves already $(count_yaml "$CVES") files -> $CVES"
else
  echo "fetch nuclei-templates http/cves"
  curl -fsSL --retry 4 --retry-delay 2 -A "witchtrial-nuclei-cves" -o "$tmp/nt.tgz" "$TEMPLATES_URL"
  echo "$TEMPLATES_SHA256  $tmp/nt.tgz" | sha256sum -c -
  mkdir -p "$tmp/nt"
  tar -xzf "$tmp/nt.tgz" -C "$tmp/nt"
  src="$(find "$tmp/nt" -maxdepth 3 -type d -path '*/http/cves' | head -n 1)"
  if [ -z "$src" ] || [ ! -d "$src" ]; then
    echo "tarball missing http/cves" >&2
    exit 1
  fi
  n="$(count_yaml "$src")"
  if [ "$n" -lt 100 ]; then
    echo "http/cves too small: $n" >&2
    exit 1
  fi
  mkdir -p "$DEST/http"
  rm -rf "$CVES"
  cp -a "$src" "$CVES"
  license="$(find "$tmp/nt" -maxdepth 2 -type f -name 'LICENSE.md' | head -n 1)"
  if [ -n "$license" ]; then
    cp "$license" "$DEST/LICENSE.md"
  fi
  printf 'upstream=https://github.com/projectdiscovery/nuclei-templates\ncommit=e5f19e6144135e107962bb943231413796fd7fe7\npath=http/cves\nfiles=%s\n' "$n" >"$DEST/SOURCE.txt"
  echo "nuclei http/cves $n files -> $CVES"
fi

mkdir -p "$EXTRAS/nuclei"
chmod -R a+rX "$DEST" "$EXTRAS"
