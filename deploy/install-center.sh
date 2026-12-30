#!/bin/sh
# fugare-center one-command installer for systemd-based Linux hosts.
#
# Usage:
#   curl -fsSL https://<download-base>/install-center.sh | sudo sh
#   curl -fsSL https://<download-base>/install-center.sh | sudo sh -s -- --version v1.0.0
#   sh install-center.sh [options]
#
# It installs fugare-center and fugarectl from the release download base,
# creates a dedicated "fugare" system user, writes and starts the systemd unit,
# bootstraps the admin account, and (by default) enrolls this host as an agent.
set -eu

DEFAULT_DOWNLOAD_BASE="__DOWNLOAD_BASE__"
SERVICE_USER="fugare"
BIN_PATH="/usr/local/bin/fugare-center"
CTL_PATH="/usr/local/bin/fugarectl"
AGENT_BIN_PATH="/usr/local/bin/fugare-agent"
CONFIG_DIR="/etc/fugare"
ENV_FILE="/etc/fugare/center.env"
AGENT_CONFIG_PATH="/etc/fugare/agent.json"
AGENT_CREDENTIALS_PATH="/etc/fugare/agent-credentials.json"
DATA_DIR="/var/lib/fugare"
DB_PATH="/var/lib/fugare/fugare-center.db"
AGENT_DB_PATH="/var/lib/fugare/agent.db"
UNIT_NAME="fugare-center.service"
UNIT_PATH="/etc/systemd/system/fugare-center.service"
AGENT_UNIT_NAME="fugare-agent.service"
AGENT_UNIT_PATH="/etc/systemd/system/fugare-agent.service"
AGENT_UPDATE_SERVICE_PATH="/etc/systemd/system/fugare-agent-update.service"
AGENT_UPDATE_TIMER_NAME="fugare-agent-update.timer"
AGENT_UPDATE_TIMER_PATH="/etc/systemd/system/fugare-agent-update.timer"
UPDATE_CONFIG_PATH="/etc/fugare/update.json"
UPDATE_SERVICE_NAME="fugare-update.service"
UPDATE_SERVICE_PATH="/etc/systemd/system/fugare-update.service"
UPDATE_TIMER_NAME="fugare-update.timer"
UPDATE_TIMER_PATH="/etc/systemd/system/fugare-update.timer"
UPDATE_PATH_NAME="fugare-update.path"
UPDATE_PATH_PATH="/etc/systemd/system/fugare-update.path"
UPDATE_TRIGGER_PATH="/var/lib/fugare/update-requested"

DOWNLOAD_BASE="${FUGARE_DOWNLOAD_BASE:-$DEFAULT_DOWNLOAD_BASE}"
VERSION="${FUGARE_VERSION:-latest}"
UPDATE_CHANNEL="${FUGARE_UPDATE_CHANNEL:-latest}"
LISTEN_ADDR=":7261"
ADMIN_USER="admin"
ADMIN_PASSWORD_ARG=""
WITH_AGENT=1
FORCE_AGENT=0
OPEN_FIREWALL=0
AUTO_UPDATE=0
SKIP_CHECKSUM=0
UNINSTALL=0
PURGE=0
TMP_DIR=""
FRESH_DB=0
ADMIN_PASSWORD=""
PORT=""
PROGRESS_STEP=0
PROGRESS_TOTAL=7

log() {
    printf 'fugare-install: %s\n' "$*"
}

step() {
    PROGRESS_STEP=$((PROGRESS_STEP + 1))
    printf '\nfugare-install: [%d/%d] %s\n' "$PROGRESS_STEP" "$PROGRESS_TOTAL" "$*"
}

warn() {
    printf 'fugare-install: warning: %s\n' "$*" >&2
}

die() {
    printf 'fugare-install: error: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

on_signal() {
    cleanup
    exit 1
}

trap cleanup 0
trap on_signal 1 2 15

usage() {
    cat <<'EOF'
Usage:
  curl -fsSL https://<download-base>/install-center.sh | sudo sh
  install-center.sh [options]

Options:
  --version VERSION        本次安装下载的版本目录（默认 latest，例如 v1.0.0）
  --channel CHANNEL        后续检查/更新的发布通道（默认 latest；下载目录 <download-base>/<channel>/）
  --download-base URL      安装包下载根地址（默认读取脚本内置地址或 FUGARE_DOWNLOAD_BASE）
  --listen ADDR            center 监听地址（默认 :7261）
  --admin-user NAME        初始管理员用户名（默认 admin）
  --admin-password PASS    初始管理员密码（默认随机生成并打印一次）
  --no-agent               只安装 center，不接入本机 agent
  --force-agent            本机已接入 agent 时也重新安装
  --open-firewall          尝试在 ufw/firewalld 放行监听端口（默认不修改防火墙）
  --auto-update            启用每日自动检查并应用更新（默认关闭，由面板提示后手动确认更新）
  --no-auto-update         不启用每日自动更新（默认行为）
  --skip-checksum          跳过 SHA256 校验（默认校验失败即中止）
  --uninstall              停止并删除 center 与本机 agent（保留 center 数据库）
  --purge                  与 --uninstall 一起使用：同时删除数据库和 fugare 系统用户
  -h, --help               显示此帮助

Flow:
  1. 下载并安装 fugare-center 与 fugarectl（linux/amd64 或 linux/arm64）
  2. 创建 fugare 系统用户、/var/lib/fugare 数据目录与 systemd 服务
  3. 启动 center，生成并打印初始管理员密码（仅首次安装）
  4. 默认创建一次性注册 token 并接入本机 agent（需要 curl、systemd 与 nftables）
  5. 默认不自动应用更新：登录面板后由面板提示新版本，管理员确认后执行更新；可加 --auto-update 启用每日自动更新 timer；agent 每 30 分钟自动检查更新
EOF
}

# Parse arguments.
while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || die "--version requires a value"
            VERSION=$2
            shift 2
            ;;
        --version=*)
            VERSION=${1#*=}
            shift
            ;;
        --channel)
            [ $# -ge 2 ] || die "--channel requires a value"
            UPDATE_CHANNEL=$2
            shift 2
            ;;
        --channel=*)
            UPDATE_CHANNEL=${1#*=}
            shift
            ;;
        --download-base)
            [ $# -ge 2 ] || die "--download-base requires a value"
            DOWNLOAD_BASE=$2
            shift 2
            ;;
        --download-base=*)
            DOWNLOAD_BASE=${1#*=}
            shift
            ;;
        --listen)
            [ $# -ge 2 ] || die "--listen requires a value"
            LISTEN_ADDR=$2
            shift 2
            ;;
        --listen=*)
            LISTEN_ADDR=${1#*=}
            shift
            ;;
        --admin-user)
            [ $# -ge 2 ] || die "--admin-user requires a value"
            ADMIN_USER=$2
            shift 2
            ;;
        --admin-user=*)
            ADMIN_USER=${1#*=}
            shift
            ;;
        --admin-password)
            [ $# -ge 2 ] || die "--admin-password requires a value"
            ADMIN_PASSWORD_ARG=$2
            shift 2
            ;;
        --admin-password=*)
            ADMIN_PASSWORD_ARG=${1#*=}
            shift
            ;;
        --no-agent)
            WITH_AGENT=0
            shift
            ;;
        --force-agent)
            FORCE_AGENT=1
            shift
            ;;
        --open-firewall)
            OPEN_FIREWALL=1
            shift
            ;;
        --auto-update)
            AUTO_UPDATE=1
            shift
            ;;
        --no-auto-update)
            AUTO_UPDATE=0
            shift
            ;;
        --skip-checksum)
            SKIP_CHECKSUM=1
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        --purge)
            PURGE=1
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
    die "must be run as root (try: curl -fsSL .../install-center.sh | sudo sh)"
fi

if [ "$UNINSTALL" -eq 1 ]; then
    log "stopping and removing fugare-center and local fugare-agent"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now "$UNIT_NAME" "$UPDATE_PATH_NAME" "$UPDATE_TIMER_NAME" "$AGENT_UNIT_NAME" "$AGENT_UPDATE_TIMER_NAME" >/dev/null 2>&1 || true
    fi
    rm -f "$UNIT_PATH" "$UPDATE_SERVICE_PATH" "$UPDATE_TIMER_PATH" "$UPDATE_PATH_PATH" "$UPDATE_TRIGGER_PATH" \
        "$AGENT_UNIT_PATH" "$AGENT_UPDATE_SERVICE_PATH" "$AGENT_UPDATE_TIMER_PATH" \
        "$BIN_PATH" "$CTL_PATH" "$AGENT_BIN_PATH"
    rm -f "$ENV_FILE" "$UPDATE_CONFIG_PATH" "$AGENT_CONFIG_PATH" "$AGENT_CREDENTIALS_PATH"
    rmdir "$CONFIG_DIR" 2>/dev/null || true
    rm -f "$AGENT_DB_PATH" "$AGENT_DB_PATH-wal" "$AGENT_DB_PATH-shm"
    if [ "$PURGE" -eq 1 ]; then
        rm -rf "$DATA_DIR"
        userdel "$SERVICE_USER" >/dev/null 2>&1 || true
        log "removed data directory $DATA_DIR and system user $SERVICE_USER"
    else
        if [ -f "$DB_PATH" ]; then
            log "kept center database $DB_PATH (use --purge to delete it)"
        fi
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    log "fugare-center uninstalled"
    exit 0
fi

# Validate install arguments.
step "检查安装环境与参数"
case "$VERSION" in
    ''|*[!A-Za-z0-9._-]*) die "invalid --version: $VERSION" ;;
esac
case "$UPDATE_CHANNEL" in
    ''|*[!A-Za-z0-9._-]*) die "invalid --channel: $UPDATE_CHANNEL" ;;
esac
while [ "${DOWNLOAD_BASE%/}" != "$DOWNLOAD_BASE" ]; do
    DOWNLOAD_BASE=${DOWNLOAD_BASE%/}
done
if [ "$DOWNLOAD_BASE" = "__DOWNLOAD_BASE__" ] || [ -z "$DOWNLOAD_BASE" ]; then
    die "download base is not configured: pass --download-base https://your-domain/path or set FUGARE_DOWNLOAD_BASE"
fi
case "$DOWNLOAD_BASE" in
    http://*|https://*) ;;
    *) die "--download-base must start with http:// or https:// (got: $DOWNLOAD_BASE)" ;;
esac
case "$LISTEN_ADDR" in
    *:*) PORT=${LISTEN_ADDR##*:} ;;
    *) die "--listen must include a port, for example :7261 (got: $LISTEN_ADDR)" ;;
esac
case "$PORT" in
    ''|*[!0-9]*) die "cannot parse port from --listen $LISTEN_ADDR" ;;
esac
case "$ADMIN_USER" in
    *[!A-Za-z0-9_.-]*|'') die "--admin-user may only contain letters, numbers, _ . -" ;;
esac
if [ -n "$ADMIN_PASSWORD_ARG" ]; then
    case "$ADMIN_PASSWORD_ARG" in
        *'
'*) die "--admin-password must not contain a newline" ;;
        *"'"*) die "--admin-password must not contain a single quote" ;;
        *\\*) die "--admin-password must not contain a backslash" ;;
    esac
    pw_len=$(printf '%s' "$ADMIN_PASSWORD_ARG" | wc -c | tr -d ' ')
    [ "$pw_len" -ge 8 ] || die "--admin-password must be at least 8 characters"
    [ "$pw_len" -le 256 ] || die "--admin-password must be at most 256 characters"
fi

command -v curl >/dev/null 2>&1 || die "curl is required but was not found in PATH"
command -v systemctl >/dev/null 2>&1 || die "systemctl is required but was not found (systemd-based Linux is required)"
command -v awk >/dev/null 2>&1 || die "awk is required but was not found in PATH"
command -v od >/dev/null 2>&1 || die "od is required but was not found in PATH"

MACHINE=$(uname -m)
case "$MACHINE" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) die "unsupported architecture '$MACHINE' (supported: amd64, arm64)" ;;
esac

fetch() {
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 "$1" -o "$2"
}

# Large release artifacts show curl's progress bar when stderr is a terminal,
# while redirected logs stay clean and keep the same non-interactive behavior.
fetch_with_progress() {
    if [ -t 2 ]; then
        curl -fL --progress-bar --retry 3 --connect-timeout 15 --max-time 600 "$1" -o "$2"
    else
        fetch "$1" "$2"
    fi
}

wait_for_center_health() {
    health_attempt=0
    printf 'fugare-install: 等待 center 健康检查 '
    while [ "$health_attempt" -lt 30 ]; do
        if curl -fsS --max-time 2 "http://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; then
            printf ' 通过（%ss）\n' "$health_attempt"
            return 0
        fi
        sleep 1
        health_attempt=$((health_attempt + 1))
        printf '.'
    done
    printf '\n'
    return 1
}

is_public_ip() {
    ip_candidate=$1
    case "$ip_candidate" in
        ''|*[!0-9a-fA-F:.]*) return 1 ;;
        *:*)
            case "$ip_candidate" in
                ::1|fe80:*|fc*|fd*) return 1 ;;
            esac
            case "$ip_candidate" in
                *:*:*) return 0 ;;
                *) return 1 ;;
            esac
            ;;
        *)
            printf '%s\n' "$ip_candidate" | awk -F. '
                NF != 4 { exit 1 }
                {
                    for (i = 1; i <= 4; i++) {
                        if ($i !~ /^[0-9]+$/ || $i + 0 < 0 || $i + 0 > 255) exit 1
                    }
                    if ($1 == 0 || $1 == 10 || $1 == 127) exit 1
                    if ($1 == 169 && $2 == 254) exit 1
                    if ($1 == 172 && $2 >= 16 && $2 <= 31) exit 1
                    if ($1 == 192 && $2 == 168) exit 1
                    if ($1 == 100 && $2 >= 64 && $2 <= 127) exit 1
                    exit 0
                }'
            ;;
    esac
}

# Ask a few public echo services for the server's egress address. The local
# answer from hostname -I / ip route is often a private VPC address on cloud
# hosts, so a validated public lookup takes precedence for the panel URL.
detect_public_ip() {
    for lookup_url in \
        "https://ipv4.icanhazip.com" \
        "https://ifconfig.me/ip" \
        "https://api-ipv4.ip.sb/ip" \
        "https://api.ipify.org"; do
        lookup_ip=$(curl -fsSL --connect-timeout 2 --max-time 4 "$lookup_url" 2>/dev/null | tr -d ' \r\n' || true)
        if is_public_ip "$lookup_ip"; then
            printf '%s\n' "$lookup_ip"
            return 0
        fi
    done
    lookup_ip=$(curl -fsSL --connect-timeout 2 --max-time 4 "https://myip.ipip.net" 2>/dev/null \
        | tr -d '\r' | sed -n 's/.*IP：\([0-9a-fA-F:.]*\).*/\1/p' | head -n 1 || true)
    if is_public_ip "$lookup_ip"; then
        printf '%s\n' "$lookup_ip"
        return 0
    fi
    return 1
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        die "sha256sum or shasum is required (or use --skip-checksum)"
    fi
}

verify_checksum() {
    verify_name=$1
    expected=$(awk -v n="$verify_name" '$2 == n || $2 == "*" n {print $1; exit}' "$TMP_DIR/SHA256SUMS")
    [ -n "$expected" ] || die "SHA256SUMS does not contain $verify_name"
    actual=$(sha256_file "$TMP_DIR/$verify_name")
    [ "$actual" = "$expected" ] || die "checksum mismatch for $verify_name (expected $expected, got $actual)"
}

install_nftables() {
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq </dev/null >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq nftables </dev/null >/dev/null 2>&1 && return 0
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q nftables </dev/null >/dev/null 2>&1 && return 0
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q nftables </dev/null >/dev/null 2>&1 && return 0
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache nftables </dev/null >/dev/null 2>&1 && return 0
    fi
    return 1
}

create_enrollment_token() {
    if command -v runuser >/dev/null 2>&1; then
        runuser -u "$SERVICE_USER" -- "$CTL_PATH" token create --db "$DB_PATH" --ttl 24h --created-by installer --raw
    elif command -v su >/dev/null 2>&1; then
        su -s /bin/sh "$SERVICE_USER" -c "'$CTL_PATH' token create --db '$DB_PATH' --ttl 24h --created-by installer --raw"
    else
        die "runuser or su is required to run fugarectl as $SERVICE_USER"
    fi
}

# Record whether the database already exists before anything creates it. On a
# fresh install the installer generates the initial admin password; on an
# existing database the current admin credentials are preserved.
if [ -f "$DB_PATH" ]; then
    FRESH_DB=0
else
    FRESH_DB=1
fi

if [ "$FRESH_DB" -eq 0 ] && [ -n "$ADMIN_PASSWORD_ARG" ]; then
    warn "existing database detected; --admin-password is ignored (use fugarectl passwd to change it)"
fi

# Download release artifacts to a temporary directory and verify checksums.
step "下载 fugare $VERSION ($ARCH) 安装包"
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/fugare-install.XXXXXX") || die "failed to create temporary directory"
log "来源: $DOWNLOAD_BASE/$VERSION"
for artifact in "fugare-center-linux-$ARCH" "fugarectl-linux-$ARCH"; do
    log "下载 $artifact"
    if ! fetch_with_progress "$DOWNLOAD_BASE/$VERSION/$artifact" "$TMP_DIR/$artifact"; then
        die "failed to download $DOWNLOAD_BASE/$VERSION/$artifact (check --download-base and --version)"
    fi
    [ -s "$TMP_DIR/$artifact" ] || die "downloaded file is empty: $artifact"
done

step "校验安装包 SHA-256"
if [ "$SKIP_CHECKSUM" -eq 0 ]; then
    if ! fetch "$DOWNLOAD_BASE/$VERSION/SHA256SUMS" "$TMP_DIR/SHA256SUMS"; then
        die "failed to download $DOWNLOAD_BASE/$VERSION/SHA256SUMS (use --skip-checksum to bypass)"
    fi
    verify_checksum "fugare-center-linux-$ARCH"
    verify_checksum "fugarectl-linux-$ARCH"
    log "checksum verified"
else
    warn "skipping checksum verification"
fi

# Stop an existing center before replacing its binary.
step "安装二进制、服务用户与数据目录"
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$UNIT_NAME" >/dev/null 2>&1 || true
fi

# Install binaries.
mkdir -p /usr/local/bin || die "failed to create /usr/local/bin"
cp "$TMP_DIR/fugare-center-linux-$ARCH" "$BIN_PATH" || die "failed to install $BIN_PATH"
cp "$TMP_DIR/fugarectl-linux-$ARCH" "$CTL_PATH" || die "failed to install $CTL_PATH"
chmod 755 "$BIN_PATH" "$CTL_PATH" || die "failed to chmod installed binaries"

# Create the service user and data/config directories.
if ! id -u "$SERVICE_USER" >/dev/null 2>&1; then
    command -v useradd >/dev/null 2>&1 || die "useradd is required to create the $SERVICE_USER system user"
    NOLOGIN=$(command -v nologin || true)
    [ -n "$NOLOGIN" ] || NOLOGIN=/usr/sbin/nologin
    useradd --system --home-dir "$DATA_DIR" --shell "$NOLOGIN" --user-group "$SERVICE_USER" \
        || die "failed to create system user $SERVICE_USER"
fi
mkdir -p "$DATA_DIR" "$CONFIG_DIR" || die "failed to create data directories"
chown "$SERVICE_USER:$SERVICE_USER" "$DATA_DIR" || die "failed to chown $DATA_DIR"
chmod 750 "$DATA_DIR" || die "failed to chmod $DATA_DIR"
# fugare-center runs as the unprivileged fugare user and reads
# /etc/fugare/update.json from this directory; credentials remain 0600 files.
chmod 755 "$CONFIG_DIR" || die "failed to chmod $CONFIG_DIR"

# Generate the initial admin password on a fresh install. The password is
# passed to the first center start through a 0600 EnvironmentFile and removed
# once the service is healthy; only the argon2id hash stays in the database.
if [ "$FRESH_DB" -eq 1 ]; then
    if [ -n "$ADMIN_PASSWORD_ARG" ]; then
        ADMIN_PASSWORD=$ADMIN_PASSWORD_ARG
    else
        ADMIN_PASSWORD=$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')
    fi
    (
        umask 077
        cat > "$ENV_FILE" <<EOF
FUGARE_ADMIN_USERNAME='$ADMIN_USER'
FUGARE_ADMIN_PASSWORD='$ADMIN_PASSWORD'
EOF
    ) || die "failed to write $ENV_FILE"
    chmod 600 "$ENV_FILE" || die "failed to chmod $ENV_FILE"
fi

# Write and start the center systemd unit.
step "写入并启动 fugare-center 服务"
cat > "$UNIT_PATH" <<EOF
[Unit]
Description=fugare-center
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=$SERVICE_USER
Group=$SERVICE_USER
EnvironmentFile=-$ENV_FILE
ExecStart=$BIN_PATH -listen $LISTEN_ADDR -db $DB_PATH
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$UNIT_PATH" || die "failed to chmod $UNIT_PATH"
systemctl daemon-reload || die "systemctl daemon-reload failed"
systemctl enable --now "$UNIT_NAME" || die "failed to enable and start $UNIT_NAME; inspect with: journalctl -u $UNIT_NAME"

# Wait for the center health endpoint before reporting success.
if ! wait_for_center_health; then
    warn "fugare-center did not become healthy within 30s; inspect: journalctl -u $UNIT_NAME -n 80"
    exit 1
fi

# The initial password has been written to the database on first start; do not
# keep the plaintext EnvironmentFile around.
if [ -f "$ENV_FILE" ]; then
    rm -f "$ENV_FILE"
fi

# Persist the release source so the panel and "fugarectl update" can check
# <download_base>/<channel>/SHA256SUMS and apply newer binaries.
step "配置自动更新服务与防火墙"
JSON_DOWNLOAD_BASE=$(printf '%s' "$DOWNLOAD_BASE" | sed 's/\\/\\\\/g; s/"/\\"/g')
cat > "$UPDATE_CONFIG_PATH" <<EOF
{
  "download_base": "$JSON_DOWNLOAD_BASE",
  "channel": "$UPDATE_CHANNEL",
  "health_url": "http://127.0.0.1:$PORT/api/health"
}
EOF
chmod 644 "$UPDATE_CONFIG_PATH" || die "failed to chmod $UPDATE_CONFIG_PATH"

# The update oneshot service is always installed: the panel requests it after
# an administrator confirms an update, and the optional timer starts it
# automatically for hosts that opt into unattended updates. ExecStartPre clears
# the request marker so fugare-update.path can trigger again on the next
# confirmation.
cat > "$UPDATE_SERVICE_PATH" <<EOF
[Unit]
Description=fugare-center update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
ExecStartPre=/bin/sh -c 'rm -f $UPDATE_TRIGGER_PATH'
ExecStart=$CTL_PATH update --config $UPDATE_CONFIG_PATH
EOF
chmod 644 "$UPDATE_SERVICE_PATH" || die "failed to chmod $UPDATE_SERVICE_PATH"

# fugare-center runs as the unprivileged fugare user. Instead of granting it
# systemctl privileges, it writes $UPDATE_TRIGGER_PATH inside its own data
# directory; this path unit runs as root and starts fugare-update.service in a
# separate systemd unit so the update can safely stop and replace center.
cat > "$UPDATE_PATH_PATH" <<EOF
[Unit]
Description=Watch for panel-requested fugare-center updates

[Path]
PathExists=$UPDATE_TRIGGER_PATH
Unit=$UPDATE_SERVICE_NAME

[Install]
WantedBy=paths.target
EOF
chmod 644 "$UPDATE_PATH_PATH" || die "failed to chmod $UPDATE_PATH_PATH"
systemctl daemon-reload || die "systemctl daemon-reload failed"
systemctl enable "$UPDATE_PATH_NAME" || die "failed to enable $UPDATE_PATH_NAME"
systemctl restart "$UPDATE_PATH_NAME" || die "failed to start $UPDATE_PATH_NAME; inspect with: systemctl status $UPDATE_PATH_NAME"

if [ "$AUTO_UPDATE" -eq 1 ]; then
    cat > "$UPDATE_TIMER_PATH" <<EOF
[Unit]
Description=Run fugare-center auto-update daily

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
Unit=$UPDATE_SERVICE_NAME

[Install]
WantedBy=timers.target
EOF
    chmod 644 "$UPDATE_TIMER_PATH" || die "failed to chmod $UPDATE_TIMER_PATH"
    systemctl daemon-reload || die "systemctl daemon-reload failed"
    systemctl enable --now "$UPDATE_TIMER_NAME" || die "failed to enable and start $UPDATE_TIMER_NAME; inspect with: journalctl -u $UPDATE_TIMER_NAME"
    UPDATE_STATUS="面板确认更新已启用，并已开启每日自动更新（通道 $UPDATE_CHANNEL）"
else
    systemctl disable --now "$UPDATE_TIMER_NAME" >/dev/null 2>&1 || true
    rm -f "$UPDATE_TIMER_PATH"
    systemctl daemon-reload >/dev/null 2>&1 || true
    UPDATE_STATUS="面板提示后手动确认更新（通道 $UPDATE_CHANNEL，未启用自动更新）"
fi

# Optionally open the listen port in the local firewall.
if [ "$OPEN_FIREWALL" -eq 1 ]; then
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
        ufw allow "$PORT/tcp" >/dev/null && log "ufw: allowed $PORT/tcp"
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        firewall-cmd --permanent --add-port="$PORT/tcp" >/dev/null \
            && firewall-cmd --reload >/dev/null \
            && log "firewalld: allowed $PORT/tcp"
    fi
fi

# Enroll the local host as an agent unless disabled.
step "安装并接入本机 agent"
AGENT_STATUS="未安装（使用 --no-agent）"
if [ "$WITH_AGENT" -eq 1 ]; then
    if [ "$FORCE_AGENT" -eq 0 ] && [ -f "$AGENT_CREDENTIALS_PATH" ] && [ -x "$AGENT_BIN_PATH" ]; then
        log "local agent is already enrolled; skipping reinstall (use --force-agent to reinstall)"
        systemctl enable --now "$AGENT_UNIT_NAME" >/dev/null 2>&1 || true
        AGENT_STATUS="已接入（沿用现有凭证）"
    else
        if ! command -v nft >/dev/null 2>&1; then
            log "nftables not found, trying to install it"
            install_nftables || true
        fi
        if ! command -v nft >/dev/null 2>&1; then
            warn "nftables (nft) is not available; skipping local agent (install nftables and rerun, or use --no-agent)"
            AGENT_STATUS="未安装（缺少 nftables）"
        else
            TOKEN=""
            token_attempt=0
            while [ "$token_attempt" -lt 5 ]; do
                if TOKEN=$(create_enrollment_token 2>/dev/null); then
                    if [ -n "$TOKEN" ]; then
                        break
                    fi
                fi
                token_attempt=$((token_attempt + 1))
                sleep 1
            done
            if [ -z "$TOKEN" ]; then
                warn "failed to create local enrollment token; skipping local agent"
                AGENT_STATUS="未安装（创建注册 token 失败）"
            else
                if ! fetch "http://127.0.0.1:$PORT/install.sh" "$TMP_DIR/install-agent.sh"; then
                    warn "failed to download /install.sh from the local center; skipping local agent"
                    AGENT_STATUS="未安装（下载安装脚本失败）"
                elif ! sh "$TMP_DIR/install-agent.sh" --center-url "http://127.0.0.1:$PORT" --token "$TOKEN" --arch "$ARCH"; then
                    warn "local agent installation failed; inspect: journalctl -u $AGENT_UNIT_NAME"
                    AGENT_STATUS="安装失败"
                else
                    AGENT_STATUS="已接入"
                fi
            fi
        fi
    fi
fi

# Summarize access information.
LOCAL_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
if [ -z "$LOCAL_IP" ] && command -v ip >/dev/null 2>&1; then
    LOCAL_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}' || true)
fi
[ -n "$LOCAL_IP" ] || LOCAL_IP="<服务器IP>"
case "$LISTEN_ADDR" in
    127.0.0.1:*|localhost:*|"[::1]:"*)
        ACCESS_HOST="127.0.0.1"
        ACCESS_KIND="本机"
        ;;
    *)
        ACCESS_HOST=$(detect_public_ip || true)
        if [ -n "$ACCESS_HOST" ]; then
            ACCESS_KIND="公网"
        else
            ACCESS_HOST=$LOCAL_IP
            ACCESS_KIND="本机检测地址"
            warn "无法自动获取公网 IP，面板地址使用本机检测到的地址；请用实际公网 IP 访问"
        fi
        ;;
esac
case "$ACCESS_HOST" in
    *:*) ACCESS_HOST_URL="[$ACCESS_HOST]" ;;
    *) ACCESS_HOST_URL=$ACCESS_HOST ;;
esac

printf '\n'
printf 'fugare-install: [完成] %d/%d 步已完成\n' "$PROGRESS_STEP" "$PROGRESS_TOTAL"
printf '============================================================\n'
printf ' fugare 安装完成\n'
printf ' 面板地址:   http://%s:%s（%s）\n' "$ACCESS_HOST_URL" "$PORT" "$ACCESS_KIND"
if [ "$ACCESS_HOST" != "127.0.0.1" ]; then
    printf ' 本机地址:   http://127.0.0.1:%s\n' "$PORT"
fi
printf ' 管理员:     %s\n' "$ADMIN_USER"
if [ "$FRESH_DB" -eq 1 ]; then
    printf ' 初始密码:   %s\n' "$ADMIN_PASSWORD"
    printf '             （仅显示一次，请立即保存并登录后修改）\n'
else
    printf ' 初始密码:   沿用现有数据库中的密码\n'
    printf '             （忘记可执行: fugarectl passwd --db %s）\n' "$DB_PATH"
fi
printf ' 本机 agent: %s\n' "$AGENT_STATUS"
printf ' 默认规则:   首次启动自动启用 5 条常用封禁规则\n'
printf ' 自动更新:   %s\n' "$UPDATE_STATUS"
printf ' 数据目录:   %s\n' "$DATA_DIR"
printf ' 常用命令:   systemctl status %s\n' "$UNIT_NAME"
printf '             journalctl -u %s -f\n' "$UNIT_NAME"
printf '             fugarectl update --config %s --check\n' "$UPDATE_CONFIG_PATH"
printf ' 云服务器请记得在安全组放行 %s/tcp\n' "$PORT"
printf '============================================================\n'
