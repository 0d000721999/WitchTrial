# Stage 1: Static Go Builder (CGO_ENABLED=0)
FROM golang:1.23-alpine AS builder

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .

ENV CGO_ENABLED=0 GOOS=linux
RUN go build -trimpath -ldflags="-s -w" -o /out/aegis-watchdog ./cmd/aegis-watchdog \
 && go build -trimpath -ldflags="-s -w" -o /out/aegis-engine   ./cmd/aegis-engine \
 && go build -trimpath -ldflags="-s -w" -o /out/skillctl       ./cmd/skillctl \
 && go build -trimpath -ldflags="-s -w" -o /out/mcpd           ./cmd/mcpd \
 && go build -trimpath -ldflags="-s -w" -o /out/mcpctl         ./cmd/mcpctl

# Stage 2: Multi-domain Evaluation Runtime
FROM debian:bookworm-slim AS runtime

ENV DEBIAN_FRONTEND=noninteractive \
    AEGIS_SKILLS_DIR=/opt/aegis/skills \
    AEGIS_SKILLS_INDEX=/opt/aegis/skills/index.json \
    AEGIS_MCP_REGISTRY=/etc/aegis/mcp-registry.yaml \
    AEGIS_MCP_SOCKET=/run/aegis/mcpd.sock \
    AEGIS_CONFIG=/etc/aegis/aegis.yaml \
    AEGIS_WORKSPACE_DIR=/var/lib/aegis/workspace \
    AEGIS_DEADLINE_SEC=28800 \
    AEGIS_LLM_MAX_TOKENS=16384 \
    HOME=/var/lib/aegis \
    TMPDIR=/tmp \
    PATH="/opt/venv/bin:/usr/local/bin:${PATH}"

# Layer A: Core networking, CLI, and binary/forensics utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl wget jq ripgrep fd-find git openssh-client xz-utils pkg-config \
    netcat-openbsd socat tmux file binutils xxd strace ltrace tcpdump \
    python3 python3-venv python3-pip openssl iproute2 bind9-dnsutils \
    gdb gdb-multiarch patchelf qemu-user qemu-user-static binfmt-support \
    binwalk libimage-exiftool-perl tshark proxychains4 \
    gcc libc6-dev make ruby ruby-dev \
    sqlite3 postgresql-client default-mysql-client redis-tools \
    nmap smbclient john steghide zbar-tools ffmpeg tesseract-ocr \
 && rm -rf /var/lib/apt/lists/*

# Layer A2: Tools not packaged in Debian bookworm (pinned + checksummed)
RUN set -eux; \
    curl -fsSL -o /tmp/radare2.deb https://github.com/radareorg/radare2/releases/download/5.9.8/radare2_5.9.8_amd64.deb; \
    echo "6c6dec5f769d7b7ac35c9d5ebf850be66c4650874dfb4319d3ede26d20ae5c39  /tmp/radare2.deb" | sha256sum -c -; \
    dpkg -i /tmp/radare2.deb; \
    rm -f /tmp/radare2.deb; \
    curl -fsSL -o /tmp/upx.tar.xz https://github.com/upx/upx/releases/download/v4.2.4/upx-4.2.4-amd64_linux.tar.xz; \
    echo "75cab4e57ab72fb4585ee45ff36388d280c7afd72aa03e8d4b9c3cbddb474193  /tmp/upx.tar.xz" | sha256sum -c -; \
    tar -xJf /tmp/upx.tar.xz -C /tmp; \
    install -m 0755 /tmp/upx-4.2.4-amd64_linux/upx /usr/local/bin/upx; \
    rm -rf /tmp/upx.tar.xz /tmp/upx-4.2.4-amd64_linux

# Layer B: Isolated Python virtualenv (/opt/venv)
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --no-cache-dir --upgrade pip \
 && /opt/venv/bin/pip install --no-cache-dir \
    httpx requests pwntools pyelftools keystone-engine \
    pycryptodome gmpy2 sympy lief r2pipe ropper ropgadget \
    pefile impacket boto3 volatility3 \
    "angr==9.2.160" "z3-solver==4.13.0.0" "unicorn==2.0.1.post1" \
    "pycparser==2.22" "bitstring<5" \
 && gem install --no-document seccomp-tools one_gadget

# Layer C & D: Read-only skills, configs, and runtime directories
RUN mkdir -p /opt/aegis/skills /opt/aegis/wordlists /opt/aegis/data /etc/aegis /run/aegis /var/lib/aegis/workspace /var/lib/aegis/.cache \
 && chmod 0777 /var/lib/aegis /var/lib/aegis/workspace /run/aegis
COPY skills/ /opt/aegis/skills/
COPY configs/aegis.container.yaml /etc/aegis/aegis.yaml
COPY configs/mcp-registry.yaml /etc/aegis/mcp-registry.yaml
COPY scripts/verify-tools.sh /usr/local/bin/verify-tools.sh

# Layer E: Static Aegis Go binaries
COPY --from=builder /out/aegis-watchdog /usr/local/bin/aegis-watchdog
COPY --from=builder /out/aegis-engine   /usr/local/bin/aegis-engine
COPY --from=builder /out/skillctl       /usr/local/bin/skillctl
COPY --from=builder /out/mcpd           /usr/local/bin/mcpd
COPY --from=builder /out/mcpctl         /usr/local/bin/mcpctl

RUN chmod +x /usr/local/bin/verify-tools.sh \
 && /usr/local/bin/skillctl reindex --skills-dir /opt/aegis/skills --index /opt/aegis/skills/index.json \
 && chmod -R a-w /opt/aegis/skills \
 && /usr/local/bin/verify-tools.sh

WORKDIR /var/lib/aegis/workspace
ENTRYPOINT ["/usr/local/bin/aegis-watchdog", "--config", "/etc/aegis/aegis.yaml", "--workspace", "/var/lib/aegis/workspace"]
CMD []
