#!/bin/sh
# fugare-agent installer for systemd-based Linux hosts.
#
# Usage:
#   install.sh --center-url URL --token TOKEN [--arch amd64|arm64]
#   install.sh --uninstall
set -eu

BIN_PATH="/usr/local/bin/fugare-agent"
CONFIG_DIR="/etc/fugare"
CONFIG_PATH="/etc/fugare/agent.json"
CREDENTIALS_PATH="/etc/fugare/agent-credentials.json"
DB_PATH="/var/lib/fugare/agent.db"
UNIT_NAME="fugare-agent.service"
UNIT_PATH="/etc/systemd/system/fugare-agent.service"
UPDATE_SERVICE_NAME="fugare-agent-update.service"
UPDATE_SERVICE_PATH="/etc/systemd/system/fugare-agent-update.service"
UPDATE_TIMER_NAME="fugare-agent-update.timer"
UPDATE_TIMER_PATH="/etc/systemd/system/fugare-agent-update.timer"

CENTER_URL=""
ENROLL_TOKEN=""
ARCH=""
UNINSTALL=0
TMP_FILE=""
SOURCES_JSON=""
PROGRESS_STEP=0
PROGRESS_TOTAL=5

log() {
    printf 'fugare-install: %s\n' "$*"
}

append_source() {
    if [ -n "$SOURCES_JSON" ]; then
        SOURCES_JSON="$SOURCES_JSON,
$1"
    else
        SOURCES_JSON="$1"
    fi
}

step() {
    PROGRESS_STEP=$((PROGRESS_STEP + 1))
    printf '\nfugare-install: [%d/%d] %s\n' "$PROGRESS_STEP" "$PROGRESS_TOTAL" "$*"
}

fetch_with_progress() {
    if [ -t 2 ]; then
        curl -fL --progress-bar "$1" -o "$2"
    else
        curl -fsSL "$1" -o "$2"
    fi
}

die() {
    printf 'fugare-install: error: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_FILE" ] && [ -e "$TMP_FILE" ]; then
        rm -f "$TMP_FILE"
    fi
}

on_signal() {
    cleanup
    exit 1
}

usage() {
    cat <<'EOF'
Usage:
  install.sh --center-url URL --token TOKEN [--arch amd64|arm64]
  install.sh --uninstall

Options:
  --center-url URL   fugare-center base URL (http:// or https://)
  --token TOKEN      one-time enrollment token issued by fugare-center
  --arch ARCH        override architecture detection (amd64 or arm64)
  --uninstall        stop and remove the fugare-agent service and files
  -h, --help         show this help

The installer downloads /download/fugare-agent-linux-<arch> from the center,
installs /usr/local/bin/fugare-agent, writes /etc/fugare/agent.json, enrolls
the agent (credentials saved with mode 0600), installs a systemd unit, and
enables/starts fugare-agent.service.
EOF
}

trap cleanup 0
trap on_signal 1 2 15

# Parse arguments.
while [ $# -gt 0 ]; do
    case "$1" in
        --center-url)
            [ $# -ge 2 ] || die "--center-url requires a value"
            CENTER_URL=$2
            shift 2
            ;;
        --center-url=*)
            CENTER_URL=${1#*=}
            shift
            ;;
        --token)
            [ $# -ge 2 ] || die "--token requires a value"
            ENROLL_TOKEN=$2
            shift 2
            ;;
        --token=*)
            ENROLL_TOKEN=${1#*=}
            shift
            ;;
        --arch)
            [ $# -ge 2 ] || die "--arch requires a value"
            ARCH=$2
            shift 2
            ;;
        --arch=*)
            ARCH=${1#*=}
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "unknown argument: $1 (use --help for usage)"
            ;;
    esac
done

if [ "$(id -u)" -ne 0 ]; then
    die "must be run as root (try: sudo sh install.sh ...)"
fi

if [ "$UNINSTALL" -eq 1 ]; then
    log "stopping and removing fugare-agent"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now "$UNIT_NAME" "$UPDATE_TIMER_NAME" >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT_PATH" "$UPDATE_SERVICE_PATH" "$UPDATE_TIMER_PATH" \
        "$BIN_PATH" "$CONFIG_PATH" "$CREDENTIALS_PATH" \
        "$DB_PATH" "$DB_PATH-wal" "$DB_PATH-shm"
    rmdir "$CONFIG_DIR" 2>/dev/null || true
    rmdir /var/lib/fugare 2>/dev/null || true
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    log "fugare-agent uninstalled"
    exit 0
fi

# Validate install arguments.
step "检查安装参数与环境"
[ -n "$CENTER_URL" ] || die "--center-url is required (use --help for usage)"
[ -n "$ENROLL_TOKEN" ] || die "--token is required (use --help for usage)"

while [ "${CENTER_URL%/}" != "$CENTER_URL" ]; do
    CENTER_URL=${CENTER_URL%/}
done

case "$CENTER_URL" in
    http://*|https://*) ;;
    *) die "--center-url must start with http:// or https:// (got: $CENTER_URL)" ;;
esac

if [ -z "$ARCH" ]; then
    MACHINE=$(uname -m)
    case "$MACHINE" in
        x86_64|amd64) ARCH="amd64" ;;
        aarch64|arm64) ARCH="arm64" ;;
        *) die "unsupported architecture '$MACHINE' (supported: amd64, arm64; use --arch to override)" ;;
    esac
fi

case "$ARCH" in
    amd64|arm64) ;;
    *) die "unsupported architecture '$ARCH' (supported: amd64, arm64)" ;;
esac

command -v curl >/dev/null 2>&1 || die "curl is required but was not found in PATH"
command -v systemctl >/dev/null 2>&1 || die "systemctl is required but was not found (systemd-based Linux is required)"

# Download the agent binary to a temporary file first.
step "下载 fugare-agent ($ARCH) 二进制"
DOWNLOAD_URL="$CENTER_URL/download/fugare-agent-linux-$ARCH"
log "来源: $DOWNLOAD_URL"
TMP_FILE=$(mktemp "${TMPDIR:-/tmp}/fugare-agent.XXXXXX") || die "failed to create temporary file"
if ! fetch_with_progress "$DOWNLOAD_URL" "$TMP_FILE"; then
    die "failed to download $DOWNLOAD_URL (check --center-url and that the center was built with 'make agent')"
fi
[ -s "$TMP_FILE" ] || die "downloaded agent binary is empty: $DOWNLOAD_URL"

# Install the binary. Stop a running agent first so the executable can be
# replaced (Linux refuses to write to a running binary). The unit is started
# again after enrollment below.
step "安装二进制并写入配置"
systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
mkdir -p /usr/local/bin || die "failed to create /usr/local/bin"
cp "$TMP_FILE" "$BIN_PATH" || die "failed to install $BIN_PATH"
chmod 755 "$BIN_PATH" || die "failed to chmod 755 $BIN_PATH"
rm -f "$TMP_FILE"
TMP_FILE=""

# Choose the SSH authentication log for this distribution.
if [ -f /var/log/auth.log ]; then
    AUTH_LOG="/var/log/auth.log"
elif [ -f /var/log/secure ]; then
    AUTH_LOG="/var/log/secure"
elif [ -f /etc/redhat-release ] || [ -f /etc/centos-release ]; then
    AUTH_LOG="/var/log/secure"
else
    AUTH_LOG="/var/log/auth.log"
fi
NGINX_LOG="/var/log/nginx/access.log"
if [ -d /www/wwwlogs ]; then
    NGINX_LOG="/www/wwwlogs/*.log"
fi

# Build the default log source list. Glob patterns let one source follow all
# site logs on Baota panels or all container logs. Format "auto" unwraps Docker
# json-file and CRI container envelopes and leaves plain access logs unchanged.
SOURCES_JSON=""
append_source "    { \"type\": \"file\", \"path\": \"$AUTH_LOG\", \"from_beginning\": false }"
append_source "    { \"type\": \"file\", \"path\": \"$NGINX_LOG\", \"from_beginning\": false }"
if [ -d /var/lib/docker/containers ]; then
    append_source "    { \"type\": \"file\", \"path\": \"/var/lib/docker/containers/*/*-json.log\", \"from_beginning\": false, \"format\": \"auto\" }"
fi
if [ -d /var/log/containers ]; then
    append_source "    { \"type\": \"file\", \"path\": \"/var/log/containers/*.log\", \"from_beginning\": false, \"format\": \"auto\" }"
elif [ -d /var/log/pods ]; then
    append_source "    { \"type\": \"file\", \"path\": \"/var/log/pods/*/*/*.log\", \"from_beginning\": false, \"format\": \"auto\" }"
fi

# Write the default agent configuration.
mkdir -p "$CONFIG_DIR" || die "failed to create $CONFIG_DIR"
# fugare-center runs as the unprivileged fugare user and reads
# /etc/fugare/update.json from this directory; credentials remain 0600 files.
chmod 755 "$CONFIG_DIR" || die "failed to chmod 755 $CONFIG_DIR"
CENTER_URL_JSON=$(printf '%s' "$CENTER_URL" | sed 's/\\/\\\\/g; s/"/\\"/g')
cat > "$CONFIG_PATH" <<EOF
{
  "center_url": "$CENTER_URL_JSON",
  "token_file": "$CREDENTIALS_PATH",
  "db_path": "$DB_PATH",
  "enforcer": "auto",
  "sources": [
$SOURCES_JSON
  ],
  "local_whitelist": []
}
EOF
chmod 644 "$CONFIG_PATH" || die "failed to chmod $CONFIG_PATH"
log "wrote $CONFIG_PATH (sshd source: $AUTH_LOG, nginx/container sources: $NGINX_LOG)"

# Enroll once with the one-time token; credentials are saved with mode 0600.
step "注册并接入 center"
log "enrolling agent with $CENTER_URL"
if ! "$BIN_PATH" enroll --center-url "$CENTER_URL" --token "$ENROLL_TOKEN" --token-file "$CREDENTIALS_PATH"; then
    die "enrollment failed; check that --token is valid and unused and that $CENTER_URL is reachable"
fi
[ -f "$CREDENTIALS_PATH" ] || die "enrollment did not write $CREDENTIALS_PATH"
chmod 600 "$CREDENTIALS_PATH" || die "failed to chmod 600 $CREDENTIALS_PATH"

# Install the systemd unit. The agent needs root for nftables and log access.
step "安装并启动系统服务与自动更新定时器"
cat > "$UNIT_PATH" <<EOF
[Unit]
Description=fugare-agent SSH/Nginx brute-force protection
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=$BIN_PATH run --config $CONFIG_PATH
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$UNIT_PATH" || die "failed to chmod $UNIT_PATH"

# Install the auto-update oneshot service and timer. The agent compares its
# binary hash with the one published by the center every 30 minutes, downloads
# and verifies a newer binary, replaces itself atomically, and restarts.
cat > "$UPDATE_SERVICE_PATH" <<EOF
[Unit]
Description=fugare-agent auto-update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
ExecStart=$BIN_PATH update --config $CONFIG_PATH --restart
EOF
chmod 644 "$UPDATE_SERVICE_PATH" || die "failed to chmod $UPDATE_SERVICE_PATH"

cat > "$UPDATE_TIMER_PATH" <<EOF
[Unit]
Description=Run fugare-agent auto-update every 30 minutes

[Timer]
OnCalendar=*:0/30
RandomizedDelaySec=5min
Persistent=true
Unit=$UPDATE_SERVICE_NAME

[Install]
WantedBy=timers.target
EOF
chmod 644 "$UPDATE_TIMER_PATH" || die "failed to chmod $UPDATE_TIMER_PATH"

systemctl daemon-reload || die "systemctl daemon-reload failed"
systemctl enable --now "$UNIT_NAME" || die "failed to enable and start $UNIT_NAME; inspect with: journalctl -u $UNIT_NAME"
systemctl enable --now "$UPDATE_TIMER_NAME" || die "failed to enable and start $UPDATE_TIMER_NAME; inspect with: journalctl -u $UPDATE_TIMER_NAME"

log "[完成] fugare-agent 已安装并启动（$PROGRESS_STEP/$PROGRESS_TOTAL 步，auto-update timer: $UPDATE_TIMER_NAME）"
log "status: systemctl status $UNIT_NAME"
log "logs:   journalctl -u $UNIT_NAME -f"
log "update: journalctl -u $UPDATE_SERVICE_NAME -f"
