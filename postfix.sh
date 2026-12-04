#!/usr/bin/env bash
# postfix.sh - 交互式「只发不收」邮件中继：Postfix + OpenDKIM（Debian / Ubuntu）
#
#   curl -fsSL https://raw.githubusercontent.com/DarkJimiHole/postfix/main/postfix.sh -o postfix.sh && sudo bash postfix.sh
#
# 装在一台出站 25 端口能用的 VPS 上，替 25 端口被封的服务器发通知邮件：
#   其它服务器 --WireGuard 隧道--> 本机 Postfix（只监听隧道地址）--> 收件域名的 MX（例如 Cloudflare Email Routing）
# - 只接受指定隧道 IP 的连接，只发往白名单里的收件地址，发件人只能是本机的发信域名：不会变成垃圾邮件中转
# - OpenDKIM 签名；脚本给出要添加的 SPF / DKIM / DMARC 记录，并检查是否生效
# - Postfix 自带队列：对方暂时拒收时自动重试（最多 1 天）
#   命令行：sudo bash postfix.sh [status|test|dns|check]
set -euo pipefail

VERSION=1.0.1
MARK="# managed-by: postfix.sh"
ST=/etc/postfix-sh                        # 本脚本的状态目录
CONF=$ST/config
CLIENTS_FILE=$ST/clients
RCPTS_FILE=$ST/recipients
FW_FILE=$ST/firewall                      # 已添加的防火墙规则，卸载 / 修改时删除
PF=/etc/postfix
MAP_RCPT=$PF/postfix-sh-recipients        # 收件人白名单
MAP_SENDER=$PF/postfix-sh-senders         # 信封发件人只能是 @发信域名
MAP_HEADER=$PF/postfix-sh-header-checks   # 信头 From 只能是 @发信域名（DKIM / DMARC 对齐）
DKIM_CONF=/etc/opendkim.conf
DKIM_KEYS=/etc/opendkim/keys
DKIM_HOSTS=/etc/opendkim/postfix-sh-hosts
DKIM_PORT=8891
# Debian 12 / Ubuntu：postfix@-.service 是真正的实例；Debian 13：postfix.service 直接运行，两个都写
DROPINS=(/etc/systemd/system/postfix.service.d/postfix-sh.conf /etc/systemd/system/postfix@-.service.d/postfix-sh.conf)
SYSCTL=/etc/sysctl.d/90-postfix-sh.conf
LOGROTATE=/etc/logrotate.d/postfix-sh
LOG=/var/log/postfix.log
RESOLVER=1.1.1.1                          # 查 DNS 记录用（Cloudflare 托管的域名在这里最先生效）
CF_MX=mx.cloudflare.net

# ---------------------------------------------------------------- 输出
if [ -t 1 ]; then R=$'\e[31m'; G=$'\e[32m'; Y=$'\e[33m'; B=$'\e[1m'; N=$'\e[0m'; else R=; G=; Y=; B=; N=; fi
info() { echo "${G}==>${N} $*"; }
warn() { echo "${Y}警告：${N}$*" >&2; }
die()  { echo "${R}错误：${N}$*" >&2; exit 1; }
hr()   { echo "------------------------------------------------------------"; }
ok()   { echo "  ${G}✓${N} $*"; }
bad()  { echo "  ${R}✗${N} $*"; FAILS=$((FAILS + 1)); }
meh()  { echo "  ${Y}?${N} $*"; }

# 交互输入：stdin 是终端就读 stdin；用 curl | bash 运行时 stdin 是脚本本身，改读 /dev/tty
if [ -t 0 ]; then IN=/dev/stdin
elif { : < /dev/tty; } 2>/dev/null; then IN=/dev/tty
else IN=/dev/stdin; fi

# ask "提示" "默认值" -> 结果在 $REPLY
ask() {
    local prompt="$1" def="${2:-}"
    if [ -n "$def" ]; then printf '%s [%s]: ' "$prompt" "$def"; else printf '%s: ' "$prompt"; fi
    IFS= read -r REPLY < "$IN" || REPLY=""
    REPLY="${REPLY#"${REPLY%%[![:space:]]*}"}"; REPLY="${REPLY%"${REPLY##*[![:space:]]}"}"
    [ -n "$REPLY" ] || REPLY="$def"
}
confirm() {   # confirm "问题" y|n(默认)
    local def="${2:-y}"
    ask "$1 (y/n)" "$def"
    [[ "$REPLY" =~ ^[Yy] ]]
}

# ---------------------------------------------------------------- 校验
O4='(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])'   # 0-255，不允许前导 0
valid_ipv4()   { [[ "$1" =~ ^$O4\.$O4\.$O4\.$O4$ ]]; }
valid_domain() { [ ${#1} -le 253 ] && [[ "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}$ ]]; }
valid_email()  { [[ "$1" =~ ^[A-Za-z0-9._%+-]{1,64}@([^@]+)$ ]] && valid_domain "${BASH_REMATCH[1]}"; }

is_private_ip() {   # 10/8 172.16/12 192.168/16 100.64/10（Tailscale 等）
    valid_ipv4 "$1" || return 1
    local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}"
    [ "$a" = 10 ] || { [ "$a" = 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ]; } || { [ "$a" = 192 ] && [ "$b" = 168 ]; } \
        || { [ "$a" = 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ]; }
}
not_public_ip() {
    is_private_ip "$1" && return 0
    valid_ipv4 "$1" || return 1
    local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}"
    [ "$a" = 127 ] || [ "$a" = 0 ] || { [ "$a" = 169 ] && [ "$b" = 254 ]; }
}
# 客户端：私有 IPv4，或 /24 ~ /32 的私有网段
valid_client() {
    local ip="${1%/*}" len=32
    [[ "$1" == */* ]] && len="${1##*/}"
    [[ "$len" =~ ^[0-9]+$ ]] && [ "$len" -ge 24 ] && [ "$len" -le 32 ] && is_private_ip "$ip"
}

lower() { tr '[:upper:]' '[:lower:]'; }
# "a, b，c" -> 每行一个
split_list() { printf '%s\n' "$1" | tr '，, \t' '\n\n\n\n' | sed '/^$/d'; }
join_list()  { sed '/^$/d' | paste -sd, - | sed 's/,/, /g'; }
file_list()  { [ -f "$1" ] || return 0; { grep -v '^#' "$1" || true; } | sed '/^[[:space:]]*$/d' | join_list; }

# ---------------------------------------------------------------- 环境
need_root() { [ "$(id -u)" -eq 0 ] || die "请用 root 运行：sudo bash $0"; }
need_apt()  { command -v apt-get >/dev/null || die "只支持 Debian / Ubuntu（需要 apt-get）"; }

APT_UPDATED=
apt_update() {
    [ -n "$APT_UPDATED" ] && return 0
    info "更新软件源…"
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null || warn "apt-get update 有报错，继续尝试安装"
    APT_UPDATED=1
}
apt_install() {
    apt_update
    DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$@" >/dev/null || die "安装 $* 失败"
}
pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }

need_tools() {   # dig curl openssl ip/ss
    local pkgs=()
    command -v dig >/dev/null     || pkgs+=("$(apt-cache show bind9-dnsutils >/dev/null 2>&1 && echo bind9-dnsutils || echo dnsutils)")
    command -v curl >/dev/null    || pkgs+=(curl)
    command -v openssl >/dev/null || pkgs+=(openssl)
    command -v ss >/dev/null      || pkgs+=(iproute2)
    [ -d /etc/ssl/certs ] && [ -n "$(ls /etc/ssl/certs 2>/dev/null)" ] || pkgs+=(ca-certificates)
    [ ${#pkgs[@]} -eq 0 ] && return 0
    info "安装工具：${pkgs[*]}"
    apt_update
    apt_install "${pkgs[@]}"
}

# ---------------------------------------------------------------- 网络 / DNS
q() { command -v dig >/dev/null || return 0; dig +short +time=3 +tries=2 "$@" 2>/dev/null | grep -v '^;' || true; }
txt() { q @"$RESOLVER" TXT "$1" | sed 's/" "//g; s/^"//; s/"$//'; }
mx_of() { q @"$RESOLVER" MX "$1" | awk '{print $2}' | sed 's/\.$//' | lower; }
mx_is_cf() { mx_of "$1" | grep -q "\.$CF_MX$"; }

detect_public_ip() {
    local ip="" u
    for u in https://api.ipify.org https://ifconfig.me/ip https://ipv4.icanhazip.com; do
        ip=$(curl -4 -fsS --max-time 5 "$u" 2>/dev/null | tr -d '[:space:]') || true
        valid_ipv4 "$ip" && { echo "$ip"; return; }
    done
    echo ""
}

# smtp_probe 主机 [等欢迎语的秒数] [端口] -> PROBE 里是对方的第一行，PROBE_SECS 是用了几秒
#   返回 0 = 收到 220；3 = 收到了但不是 220（例如 554 拒绝本机 IP）；2 = TCP 连上了但没等到欢迎语；1 = 连不上
# 只走 IPv4（Postfix 配置了 inet_protocols = ipv4）。nc -z 只测 TCP，这里还要等对方的 220 欢迎语：
# 有的收件服务器会故意晚几秒到几十秒才打招呼，Postfix 会等 300 秒，所以「没等到」不等于发不出去。
PROBE="" PROBE_SECS=0
smtp_probe() {
    local wait="${2:-30}" port="${3:-25}" ip t0 rc=0
    PROBE=""; PROBE_SECS=0
    if valid_ipv4 "$1"; then ip="$1"; else ip=$(getent ahostsv4 "$1" 2>/dev/null | awk 'NR == 1 {print $1}'); fi
    [ -n "$ip" ] || return 1
    t0=$SECONDS
    PROBE=$(timeout $((wait + 10)) bash -c '
        exec 3<>"/dev/tcp/$1/$2" || exit 1
        IFS= read -r -t "$3" l <&3 || exit 2
        printf "%s" "$l"' _ "$ip" "$port" "$wait" 2>/dev/null) || rc=$?
    PROBE_SECS=$((SECONDS - t0))
    PROBE="${PROBE%$'\r'}"
    case $rc in
        0) [[ "$PROBE" == 220* ]] && return 0; return 3 ;;
        2) return 2 ;;
        *) return 1 ;;   # 1 = 连接被拒 / 不可达，124 = 连接超时
    esac
}
probe_text() {   # probe_text 主机 返回码 -> 一句话说明
    local slow=""
    [ "$PROBE_SECS" -ge 3 ] && slow="（对方 ${PROBE_SECS} 秒后才打招呼，Postfix 会等，不影响）"
    case $2 in
        0) echo "能连上 $1：$PROBE$slow" ;;
        3) echo "$1 拒绝了本机：$PROBE" ;;
        2) echo "能连上 $1 的 25 端口，但 ${PROBE_SECS} 秒内没等到欢迎语（对方故意延迟或断开；Postfix 最多等 300 秒，测试邮件能发出就没问题）" ;;
        *) echo "连不上 $1 的 25 端口：本机出站 25 被封？（自查：nc -4 -vz -w 5 $1 25）" ;;
    esac
}

check_port25() {   # 本机能不能连出 25 端口：TCP 能通就算通过，打印说明
    local h rc
    for h in "route1.$CF_MX" gmail-smtp-in.l.google.com; do
        rc=0; smtp_probe "$h" 30 || rc=$?
        [ "$rc" = 1 ] || { probe_text "$h" "$rc"; return 0; }
    done
    return 1
}

# 本机的私有 IPv4："接口 IP wg|other"，WireGuard 接口排在前面
local_addrs() {
    local wgs i a
    wgs=" $(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{sub(/@.*/, "", $2); print $2}' | tr '\n' ' ') "
    ip -o -4 addr show 2>/dev/null | awk '{split($4, a, "/"); print $2, a[1]}' | while read -r i a; do
        is_private_ip "$a" || continue
        case "$i" in docker*|br-*|veth*|virbr*|lo) continue ;; esac
        if [[ "$wgs" == *" $i "* ]]; then echo "$i $a wg"; else echo "$i $a other"; fi
    done | sort -s -k3,3r
}
is_local_ip() { ip -o -4 addr show 2>/dev/null | awk '{split($4, a, "/"); print a[1]}' | grep -qx "$1"; }
iface_of()    { ip -o -4 addr show 2>/dev/null | awk -v ip="$1" '{split($4, a, "/"); if (a[1] == ip) {print $2; exit}}'; }
is_wg_iface() { ip -o link show type wireguard 2>/dev/null | awk -F': ' '{sub(/@.*/, "", $2); print $2}' | grep -qx "$1"; }

# WireGuard 对端的 /32 地址（默认的客户端列表）
wg_peers() {
    command -v wg >/dev/null || return 0
    wg show "$1" allowed-ips 2>/dev/null | tr '\t ' '\n\n' | grep -E '^[0-9.]+/32$' | sed 's#/32$##' | grep -vx "${LISTEN:-}" || true
}

# ---------------------------------------------------------------- 状态
cfg() { [ -f "$CONF" ] && sed -n "s/^$1=//p" "$CONF" | head -1; return 0; }
installed() { [ -f "$CONF" ]; }
load() {
    installed || die "还没有安装：先选「安装 / 重新配置」"
    DOMAIN=$(cfg DOMAIN); PUBLIC_IP=$(cfg PUBLIC_IP); LISTEN=$(cfg LISTEN); IFACE=$(cfg IFACE)
    SELECTOR=$(cfg SELECTOR); BACKUP=$(cfg BACKUP)
    CLIENTS=$(file_list "$CLIENTS_FILE"); RCPTS=$(file_list "$RCPTS_FILE")
}
save_state() {
    mkdir -p "$ST"; chmod 700 "$ST"
    cat > "$CONF" <<EOF
$MARK
DOMAIN=$DOMAIN
PUBLIC_IP=$PUBLIC_IP
LISTEN=$LISTEN
IFACE=$IFACE
SELECTOR=$SELECTOR
BACKUP=$BACKUP
EOF
    { echo "$MARK"; split_list "$CLIENTS"; } > "$CLIENTS_FILE"
    { echo "$MARK"; split_list "$RCPTS"; } > "$RCPTS_FILE"
}

dkim_key()    { echo "$DKIM_KEYS/$DOMAIN/$SELECTOR.private"; }
dkim_pubkey() { openssl rsa -in "$(dkim_key)" -pubout -outform DER 2>/dev/null | base64 -w0; }
spf_value() {
    if mx_is_cf "$DOMAIN"; then echo "v=spf1 ip4:$PUBLIC_IP include:_spf.$CF_MX ~all"
    else echo "v=spf1 ip4:$PUBLIC_IP -all"; fi
}

# ---------------------------------------------------------------- 提问
ask_public_ip() {
    local def="${1:-}"
    [ -n "$def" ] || { info "检测公网 IP…"; def=$(detect_public_ip); }
    while :; do
        ask "本机公网 IPv4（写进 SPF，反向解析也设在它上面）" "$def"
        valid_ipv4 "$REPLY" || { echo "格式不对：请输入形如 1.2.3.4 的 IPv4 地址"; continue; }
        if not_public_ip "$REPLY"; then
            warn "$REPLY 不是公网地址"
            confirm "仍然使用？" n || continue
        fi
        PUBLIC_IP="$REPLY"; break
    done
}

ask_domain() {
    local def="${1:-}" d a
    echo "发信域名：邮件的发件人是 xxx@发信域名，也是本机的主机名（HELO）和反向解析的名字。"
    echo "建议用一个${B}专用的子域名${N}，例如 notify.example.com（example.com 换成你在 Cloudflare 上的域名）。"
    while :; do
        ask "发信域名" "$def"
        d=$(printf '%s' "$REPLY" | lower)
        valid_domain "$d" || { echo "格式不对：只填域名，例如 notify.example.com"; continue; }
        if mx_is_cf "$d"; then
            warn "$d 本身在用 Cloudflare Email Routing 收信。建议换成它的子域名（例如 notify.$d），SPF 记录不会互相影响"
            confirm "仍然使用 $d？" n || continue
        fi
        a=$(q @"$RESOLVER" A "$d" | { grep -E '^[0-9.]+$' || true; } | head -1)
        if [ -n "$a" ] && [ "$a" != "$PUBLIC_IP" ]; then
            warn "$d 已有 A 记录指向 $a（网站？Cloudflare 代理？）。发信域名的 A 记录需要指向本机 $PUBLIC_IP"
            confirm "仍然使用 $d（之后要改它的 A 记录）？" n || continue
        fi
        DOMAIN="$d"; break
    done
}

ask_listen() {
    local rows=() i def=0 n=0 iface ip kind haswg=""
    mapfile -t rows < <(local_addrs)
    hr
    echo "Postfix 监听哪个地址？要发信的服务器通过这个地址连进来，应当是 ${B}WireGuard 隧道地址${N}。"
    echo "（本机 127.0.0.1 总是会监听，用来本机测试）"
    for i in "${!rows[@]}"; do
        read -r iface ip kind <<< "${rows[$i]}"
        n=$((i + 1))
        if [ "$kind" = wg ]; then echo "  $n) $ip  （WireGuard 接口 $iface）"; haswg=1
        else echo "  $n) $ip  （接口 $iface，${Y}不是 WireGuard${N}）"; fi
        if [ "$ip" = "${1:-}" ] || { [ "$def" = 0 ] && [ "$kind" = wg ] && [ -z "${1:-}" ]; }; then def=$n; fi
    done
    echo "  0) 只监听 127.0.0.1（只能本机测试，其它服务器连不上）"
    if [ -z "$haswg" ]; then
        warn "没检测到 WireGuard 接口。先用 wg.sh 把本机和要发信的服务器组网：https://github.com/DarkJimiHole/wg"
        echo "  注意：wg.sh 的两个「客户端」之间默认不互通，本机和发信服务器其中一台要做服务端。"
    fi
    while :; do
        ask "选择（序号，或直接输入本机的一个私有 IP）" "$def"
        if [ "$REPLY" = 0 ]; then LISTEN=""; IFACE=""; return 0; fi
        if [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le ${#rows[@]} ]; then
            read -r IFACE LISTEN kind <<< "${rows[$((REPLY - 1))]}"; return 0
        fi
        if valid_ipv4 "$REPLY" && is_private_ip "$REPLY" && is_local_ip "$REPLY"; then
            LISTEN="$REPLY"; IFACE=$(iface_of "$REPLY"); return 0
        fi
        echo "无效：输入上面的序号，或者本机网卡上的一个私有 IPv4"
    done
}

ask_clients() {
    local def="${1:-}" c bad_one list
    [ -n "$LISTEN" ] || { CLIENTS=""; return 0; }
    [ -n "$def" ] || def=$(wg_peers "$IFACE" | join_list)
    hr
    echo "允许哪些服务器发信？填它们的${B}隧道 IP${N}（例如 whmcs-sniper 那台的 10.66.66.2），多个用逗号隔开。"
    echo "只有这些 IP 能连本机的 $LISTEN:25；也可以填 /24 ~ /32 的网段，但不建议"
    while :; do
        ask "客户端 IP" "$def"
        list=$(split_list "$REPLY")
        [ -n "$list" ] || { echo "至少填一个"; continue; }
        bad_one=""
        while read -r c; do
            valid_client "$c" || { bad_one="$c 不是私有 IPv4（10.x / 172.16-31.x / 192.168.x / 100.64-127.x）"; break; }
            [ "${c%/*}" = "$LISTEN" ] && { bad_one="$c 是本机自己的地址"; break; }
        done <<< "$list"
        [ -z "$bad_one" ] || { echo "$bad_one"; continue; }
        CLIENTS=$(printf '%s\n' "$list" | awk '!seen[$0]++' | join_list)
        while read -r c; do
            local dev; dev=$(ip -o route get "${c%/*}" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p')
            [ -z "$dev" ] || [ "$dev" = "$IFACE" ] || warn "$c 不经过 $IFACE（路由走 $dev），它可能连不上 $LISTEN"
        done <<< "$list"
        return 0
    done
}

ask_rcpts() {
    local def="${1:-}" list r bad_one mx
    hr
    echo "允许发往哪些收件地址？一般是你在 ${B}Cloudflare Email Routing${N} 里建的转发地址（例如 alert@example.com），"
    echo "多个用逗号隔开。发往其它地址的邮件一律拒收，所以就算发信服务器被入侵，本机也不会被拿去发垃圾邮件。"
    while :; do
        ask "收件地址" "$def"
        list=$(split_list "$REPLY" | lower)
        [ -n "$list" ] || { echo "至少填一个"; continue; }
        bad_one=""
        while read -r r; do
            valid_email "$r" || { bad_one="$r 不是有效的邮箱地址"; break; }
            [ "${r##*@}" = "$DOMAIN" ] && { bad_one="$r 和发信域名相同：收件地址要用别的域名（例如 Cloudflare 上的主域名）"; break; }
        done <<< "$list"
        [ -z "$bad_one" ] || { echo "$bad_one"; continue; }
        while read -r r; do
            mx=$(mx_of "${r##*@}" | head -1)
            if [ -z "$mx" ]; then warn "${r##*@} 查不到 MX 记录（还没开启 Email Routing？）"
            elif [[ "$mx" == *".$CF_MX" ]]; then echo "  $r → Cloudflare Email Routing"
            else echo "  $r → $mx（不是 Cloudflare，也能发，只是直接投到这个邮箱商）"; fi
        done <<< "$list"
        RCPTS=$(printf '%s\n' "$list" | awk '!seen[$0]++' | join_list)
        return 0
    done
}

# ---------------------------------------------------------------- 写配置
write_maps() {
    local re="${DOMAIN//./\\.}"
    { echo "$MARK"; split_list "$RCPTS" | sed 's/$/ OK/'; } > "$MAP_RCPT"
    { echo "$MARK"; echo "/^[^@]+@${re}\$/ OK"; } > "$MAP_SENDER"
    cat > "$MAP_HEADER" <<EOF
$MARK
if /^From:/
!/@${re}>?[[:space:]]*\$/ REJECT From header must be an address @$DOMAIN (postfix.sh)
endif
EOF
}

write_postfix() {
    local nets="127.0.0.0/8" c
    while read -r c; do [ -n "$c" ] && nets="$nets $c"; done < <(split_list "$CLIENTS")
    echo "$DOMAIN" > /etc/mailname
    postconf -e \
        "myhostname = $DOMAIN" \
        "myorigin = /etc/mailname" \
        "mydestination = \$myhostname, localhost" \
        "relayhost =" \
        "inet_interfaces = all" \
        "inet_protocols = ipv4" \
        "mynetworks = $nets" \
        "smtpd_banner = \$myhostname ESMTP" \
        "biff = no" \
        "disable_vrfy_command = yes" \
        "smtpd_helo_required = yes" \
        "smtpd_client_restrictions = permit_mynetworks, reject" \
        "smtpd_relay_restrictions = permit_mynetworks, reject" \
        "smtpd_sender_restrictions = check_sender_access regexp:$MAP_SENDER, reject" \
        "smtpd_recipient_restrictions = check_recipient_access texthash:$MAP_RCPT, reject" \
        "header_checks = regexp:$MAP_HEADER" \
        "local_header_rewrite_clients = permit_mynetworks" \
        "smtpd_client_event_limit_exceptions =" \
        "smtpd_client_message_rate_limit = 30" \
        "smtpd_client_connection_rate_limit = 60" \
        "message_size_limit = 1048576" \
        "maximal_queue_lifetime = 1d" \
        "bounce_queue_lifetime = 1d" \
        "local_recipient_maps =" \
        "luser_relay = root" \
        "smtpd_tls_security_level = none" \
        "smtp_tls_security_level = may" \
        "smtpd_milters = inet:127.0.0.1:$DKIM_PORT" \
        "non_smtpd_milters = \$smtpd_milters" \
        "milter_default_action = accept" \
        "disable_mime_output_conversion = yes" \
        "maillog_file = $LOG"
    # Debian 按「Local only」安装时把这两项设成了 error（只投本机），删掉恢复默认的 smtp / relay
    postconf -X default_transport relay_transport
    # 监听：master.cf 里的 smtp 服务换成只绑 127.0.0.1 和隧道地址
    local n
    for n in $(postconf -M 2>/dev/null | awk '$2 == "inet" && ($1 == "smtp" || $1 ~ /:(smtp|25)$/) {print $1}'); do
        postconf -MX "$n/inet"
    done
    postconf -M "127.0.0.1:smtp/inet=127.0.0.1:smtp inet n - y - - smtpd"
    [ -z "$LISTEN" ] || postconf -M "$LISTEN:smtp/inet=$LISTEN:smtp inet n - y - - smtpd"
}

write_opendkim() {
    local dir="$DKIM_KEYS/$DOMAIN" key c
    key=$(dkim_key)
    mkdir -p "$dir"
    if [ ! -s "$key" ]; then
        info "生成 DKIM 密钥（RSA 2048）"
        opendkim-genkey -b 2048 -s "$SELECTOR" -d "$DOMAIN" -D "$dir"
    fi
    chown -R opendkim:opendkim "$DKIM_KEYS"
    chmod 700 "$DKIM_KEYS" "$dir"; chmod 600 "$key"
    { echo "$MARK"; echo 127.0.0.1; echo ::1; echo localhost
      while read -r c; do [ -n "$c" ] && echo "$c"; done < <(split_list "$CLIENTS"); } > "$DKIM_HOSTS"
    chmod 644 "$DKIM_HOSTS"
    if [ -f "$DKIM_CONF" ] && ! grep -qx "$MARK" "$DKIM_CONF" && [ ! -f "$DKIM_CONF.postfix-sh.bak" ]; then
        cp -a "$DKIM_CONF" "$DKIM_CONF.postfix-sh.bak"
    fi
    cat > "$DKIM_CONF" <<EOF
$MARK
# 只签名不验证：给 InternalHosts 发来的、From 是 @$DOMAIN 的邮件加 DKIM 签名
Syslog                  yes
SyslogSuccess           yes
LogWhy                  yes
Mode                    s
Canonicalization        relaxed/simple
OversignHeaders         From
SignatureAlgorithm      rsa-sha256
Domain                  $DOMAIN
Selector                $SELECTOR
KeyFile                 $key
InternalHosts           $DKIM_HOSTS
Socket                  inet:$DKIM_PORT@127.0.0.1
UserID                  opendkim
UMask                   007
PidFile                 /run/opendkim/opendkim.pid
EOF
}

write_system() {
    local f after="After=opendkim.service"
    [ -n "$IFACE" ] && [ -f "/etc/wireguard/$IFACE.conf" ] && after="$after wg-quick@$IFACE.service"
    for f in "${DROPINS[@]}"; do
        mkdir -p "$(dirname "$f")"
        printf '%s\n[Unit]\n%s\n' "$MARK" "$after" > "$f"
    done
    systemctl daemon-reload 2>/dev/null || true
    if [ -n "$LISTEN" ]; then
        # 隧道还没起来时（开机、重启 WireGuard）Postfix 也能绑定隧道地址
        printf '%s\nnet.ipv4.ip_nonlocal_bind = 1\n' "$MARK" > "$SYSCTL"
        sysctl -q -p "$SYSCTL" >/dev/null 2>&1 || warn "设置 net.ipv4.ip_nonlocal_bind 失败（容器？）：WireGuard 没起来时 Postfix 会启动失败"
    else
        rm -f "$SYSCTL"
    fi
    cat > "$LOGROTATE" <<EOF
$LOG {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF
}

# ---------------------------------------------------------------- 防火墙
ufw_on()       { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; }
firewalld_on() { command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; }
fw_rich()      { echo "rule family=ipv4 source address=$1 destination address=$2 port port=25 protocol=tcp accept"; }

fw_remove() {
    [ -f "$FW_FILE" ] || return 0
    local kind c l reload=""
    while read -r kind c l; do
        case "$kind" in
            ufw) ufw delete allow proto tcp from "$c" to "$l" port 25 >/dev/null 2>&1 || true ;;
            firewalld) firewall-cmd -q --permanent --remove-rich-rule="$(fw_rich "$c" "$l")" 2>/dev/null || true; reload=1 ;;
        esac
    done < "$FW_FILE"
    [ -z "$reload" ] || firewall-cmd -q --reload 2>/dev/null || true
    rm -f "$FW_FILE"
}

fw_add() {
    [ -n "$LISTEN" ] || return 0
    local c
    : > "$FW_FILE"
    if ufw_on; then
        while read -r c; do
            ufw allow proto tcp from "$c" to "$LISTEN" port 25 comment "postfix.sh" >/dev/null && echo "ufw $c $LISTEN" >> "$FW_FILE"
        done < <(split_list "$CLIENTS")
        info "ufw 已放行 $CLIENTS → $LISTEN:25"
    elif firewalld_on; then
        while read -r c; do
            firewall-cmd -q --permanent --add-rich-rule="$(fw_rich "$c" "$LISTEN")" && echo "firewalld $c $LISTEN" >> "$FW_FILE"
        done < <(split_list "$CLIENTS")
        firewall-cmd -q --reload
        info "firewalld 已放行 $CLIENTS → $LISTEN:25"
    fi
}

# ---------------------------------------------------------------- 应用
apply_all() {   # 按当前变量写好全部配置并重启服务
    write_maps
    write_postfix
    write_opendkim
    write_system
    save_state
    fw_remove
    fw_add
    systemctl enable -q opendkim postfix 2>/dev/null || true
    systemctl restart opendkim || { journalctl -u opendkim -n 20 --no-pager 2>/dev/null || true; die "OpenDKIM 启动失败（上面是日志）"; }
    systemctl restart postfix || true
    verify || die "Postfix 没有正常运行，见上面的提示"
}

verify() {
    local good=1 i
    postfix check 2>&1 | sed 's/^/  /' || true
    for i in 1 2 3 4 5; do
        ss -Hltn "sport = :25" 2>/dev/null | grep -q "127.0.0.1:25" && break
        sleep 1
    done
    ss -Hltn "sport = :$DKIM_PORT" 2>/dev/null | grep -q "127.0.0.1:$DKIM_PORT" || { warn "OpenDKIM 没有监听 127.0.0.1:$DKIM_PORT"; good=; }
    ss -Hltn "sport = :25" 2>/dev/null | grep -q "127.0.0.1:25" || { warn "Postfix 没有监听 127.0.0.1:25"; good=; }
    if [ -n "$LISTEN" ] && ! ss -Hltn "sport = :25" 2>/dev/null | grep -q "$LISTEN:25"; then
        warn "Postfix 没有监听 $LISTEN:25"; good=
    fi
    if [ -z "$good" ]; then
        echo "Postfix 日志（$LOG）最后几行："
        tail -n 15 "$LOG" 2>/dev/null | sed 's/^/  /' || true
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------- 安装
install() {
    need_apt
    need_tools
    local reconf="" p25
    DOMAIN="" PUBLIC_IP="" LISTEN="" IFACE="" SELECTOR=mail BACKUP="" CLIENTS="" RCPTS=""
    if installed; then load; reconf=1; fi

    hr
    if [ -n "$reconf" ]; then echo "${B}重新配置${N}（回车保留当前值；DKIM 密钥不变，除非换了发信域名）"
    else echo "${B}安装只发不收的邮件中继${N}（Postfix + OpenDKIM）"; fi
    hr

    info "检查本机能否连出 25 端口…"
    if p25=$(check_port25); then ok "$p25"
    else
        warn "连不上外面的 25 端口（route1.$CF_MX、gmail-smtp-in.l.google.com，只测 IPv4）：这台 VPS 可能也封了出站 25，装好也发不出信"
        confirm "仍然继续？" n || exit 0
    fi

    ask_public_ip "$PUBLIC_IP"
    local old_domain="$DOMAIN"
    ask_domain "$DOMAIN"
    [ -z "$old_domain" ] || [ "$old_domain" = "$DOMAIN" ] || warn "换了发信域名：会为 $DOMAIN 生成新的 DKIM 密钥，DNS 记录要按新域名重新添加"
    ask_listen "$LISTEN"
    ask_clients "$CLIENTS"
    ask_rcpts "$RCPTS"

    hr
    echo "${B}确认配置${N}"
    echo "  发信域名      $DOMAIN（发件人只能是 xxx@$DOMAIN）"
    echo "  公网 IP       $PUBLIC_IP"
    echo "  监听          ${LISTEN:+$LISTEN:25（$IFACE）、}127.0.0.1:25"
    echo "  允许的客户端  ${CLIENTS:-（无，只能本机发信）}"
    echo "  收件白名单    $RCPTS"
    hr
    confirm "开始${reconf:+重新}配置？" y || exit 0

    if ! pkg_installed postfix; then
        pkg_installed exim4-base && warn "将用 Postfix 替换本机的 exim4"
        echo "postfix postfix/main_mailer_type select Local only" | debconf-set-selections
        echo "postfix postfix/mailname string $DOMAIN" | debconf-set-selections
    elif [ -z "$reconf" ]; then
        BACKUP="/etc/postfix.bak-postfix-sh-$(date +%Y%m%d-%H%M%S)"
        cp -a "$PF" "$BACKUP"
        info "本机已装有 Postfix，原配置备份到 $BACKUP"
    fi
    info "安装 Postfix、OpenDKIM…"
    apt_install postfix opendkim opendkim-tools
    apply_all

    hr
    info "${G}安装完成${N}：${LISTEN:+$LISTEN:25 和 }127.0.0.1:25 已在监听"
    show_dns
    remote_hint
    echo "下一步：添加好上面的 DNS 记录后，运行 ${B}sudo bash $0${N} → 「检查 DNS」，全部通过后 →「发送测试邮件」"
}

# ---------------------------------------------------------------- DNS
show_dns() {
    load
    local p spf; p=$(dkim_pubkey); spf=$(spf_value)
    [ -n "$p" ] || die "读不到 DKIM 密钥 $(dkim_key)"
    hr
    echo "${B}在 Cloudflare（$DOMAIN 所在域名）的 DNS 里添加这些记录：${N}"
    echo
    echo "  ${B}1. A${N}     名称 $DOMAIN"
    echo "           内容 $PUBLIC_IP          ${Y}代理状态必须是「仅 DNS」（灰云）${N}"
    echo
    echo "  ${B}2. TXT${N}   名称 $DOMAIN"
    echo "           内容 $spf"
    echo
    echo "  ${B}3. TXT${N}   名称 $SELECTOR._domainkey.$DOMAIN"
    echo "           内容 v=DKIM1; k=rsa; p=$p"
    echo
    echo "  ${B}4. TXT${N}   名称 _dmarc.$DOMAIN"
    echo "           内容 v=DMARC1; p=none"
    echo
    echo "  ${B}5. 反向解析（PTR）${N}：在 VPS 商的控制台把 $PUBLIC_IP 的反向解析设成 $DOMAIN"
    echo "     （没有这个选项就发工单；设不了也能发，但更容易被当成垃圾邮件）"
    echo
    echo "  名称一栏填完整域名即可，Cloudflare 会自动去掉主域名部分。一个名称只能有一条 SPF（v=spf1）记录。"
    if mx_is_cf "$DOMAIN"; then
        echo "  ${Y}$DOMAIN 在用 Cloudflare Email Routing：把它原有的 SPF 记录改成上面这条，不要新增第二条${N}"
    fi
    hr
}

check_dns() {
    load
    need_tools
    FAILS=0
    local a spf n p want dm ptr r d mx rev bl res
    hr; echo "${B}检查 $DOMAIN 的发信配置${N}（通过 $RESOLVER 查询；刚添加的记录可能要等几分钟）"

    a=$(q @"$RESOLVER" A "$DOMAIN" | { grep -E '^[0-9.]+$' || true; } | join_list)
    if [ "$a" = "$PUBLIC_IP" ]; then ok "A     $DOMAIN → $PUBLIC_IP"
    elif [ -z "$a" ]; then bad "A     $DOMAIN 没有 A 记录（应为 $PUBLIC_IP，仅 DNS）"
    else bad "A     $DOMAIN → $a，应为 $PUBLIC_IP（Cloudflare 里要设为「仅 DNS」灰云）"; fi

    spf=$(txt "$DOMAIN" | grep -i '^v=spf1' || true)
    n=$(printf '%s' "$spf" | grep -c . || true)
    if [ "$n" = 0 ]; then bad "SPF   没有找到，应为：$(spf_value)"
    elif [ "$n" -gt 1 ]; then bad "SPF   有 $n 条 v=spf1 记录，只能保留一条"
    elif [[ " $spf " =~ [[:space:]]ip4:${PUBLIC_IP//./\\.}(/32)?[[:space:]] ]]; then ok "SPF   $spf"
    else bad "SPF   $spf 里没有 ip4:$PUBLIC_IP"; fi

    want=$(dkim_pubkey)
    p=$(txt "$SELECTOR._domainkey.$DOMAIN" | tr -d ' ' | sed -n 's/.*[;]*p=\([A-Za-z0-9+/=]*\).*/\1/p' | head -1)
    if [ -z "$p" ]; then bad "DKIM  $SELECTOR._domainkey.$DOMAIN 没有找到"
    elif [ "$p" = "$want" ]; then ok "DKIM  $SELECTOR._domainkey.$DOMAIN 和本机密钥一致"
    else bad "DKIM  $SELECTOR._domainkey.$DOMAIN 和本机密钥不一致：按「显示 DNS 记录」重新复制"; fi

    dm=$(txt "_dmarc.$DOMAIN" | grep -i '^v=DMARC1' | head -1 || true)
    if [ -n "$dm" ]; then ok "DMARC $dm"; else meh "DMARC _dmarc.$DOMAIN 没有找到（建议添加：v=DMARC1; p=none）"; fi

    ptr=$(q -x "$PUBLIC_IP" | sed 's/\.$//' | lower | head -1)
    if [ "$ptr" = "$DOMAIN" ]; then ok "PTR   $PUBLIC_IP → $DOMAIN"
    elif [ -z "$ptr" ]; then bad "PTR   $PUBLIC_IP 没有反向解析（在 VPS 商控制台设成 $DOMAIN）"
    else bad "PTR   $PUBLIC_IP → $ptr，应为 $DOMAIN（在 VPS 商控制台修改）"; fi

    while read -r r; do
        d="${r##*@}"; mx=$(mx_of "$d" | head -1)
        if [ -z "$mx" ]; then bad "收件  $r：$d 没有 MX 记录（Cloudflare 里开启 Email Routing）"
        elif [[ "$mx" == *".$CF_MX" ]]; then ok "收件  $r → Cloudflare Email Routing（$mx）"
        else meh "收件  $r → $mx（不是 Cloudflare，直接投递到这个邮箱商）"; fi
    done < <(split_list "$RCPTS")

    mx=$(mx_of "$(split_list "$RCPTS" | head -1 | sed 's/.*@//')" | head -1)
    if [ -n "$mx" ]; then
        local rc=0; smtp_probe "$mx" 30 || rc=$?
        case $rc in
            0) ok "25    $(probe_text "$mx" 0)" ;;
            2) meh "25    $(probe_text "$mx" 2)" ;;
            *) bad "25    $(probe_text "$mx" "$rc")" ;;
        esac
    fi

    rev=$(awk -F. '{print $4"."$3"."$2"."$1}' <<< "$PUBLIC_IP")
    for bl in zen.spamhaus.org bl.spamcop.net b.barracudacentral.org; do
        res=$(q +tries=1 A "$rev.$bl" | grep -E '^127\.' | head -1 || true)
        if [ -z "$res" ]; then ok "黑名单 未列入 $bl"
        elif [[ "$res" == 127.255.255.* ]]; then meh "黑名单 $bl 拒绝了查询（本机用的是公共 DNS），可到 https://check.spamhaus.org 手动查 $PUBLIC_IP"
        else bad "黑名单 $PUBLIC_IP 被 $bl 列入（$res），收件方可能拒收"; fi
    done
    hr
    if [ "$FAILS" = 0 ]; then info "${G}检查通过${N}，可以「发送测试邮件」了"
    else warn "$FAILS 项未通过。SPF 或 DKIM 至少要有一项通过，否则 Cloudflare 会拒收"; fi
}

# ---------------------------------------------------------------- 测试
send_test() {
    load
    local rcpts=() i rcpt from mid subj qid line status host
    mapfile -t rcpts < <(split_list "$RCPTS")
    if [ ${#rcpts[@]} -gt 1 ]; then
        for i in "${!rcpts[@]}"; do echo "  $((i + 1))) ${rcpts[$i]}"; done
        while :; do
            ask "发给哪个地址" 1
            [[ "$REPLY" =~ ^[0-9]+$ ]] && [ "$REPLY" -ge 1 ] && [ "$REPLY" -le ${#rcpts[@]} ] && break
            echo "输入上面的序号"
        done
        rcpt="${rcpts[$((REPLY - 1))]}"
    else
        rcpt="${rcpts[0]}"
    fi
    host=$(hostname 2>/dev/null || echo "?")
    from="test@$DOMAIN"
    mid="postfix-sh-$(date +%s)-$RANDOM@$DOMAIN"
    subj="postfix.sh 测试邮件 $(date '+%F %T')"
    {
        echo "From: postfix.sh <$from>"
        echo "To: <$rcpt>"
        echo "Subject: =?UTF-8?B?$(printf '%s' "$subj" | base64 -w0)?="
        echo "Message-ID: <$mid>"
        echo "Date: $(LC_ALL=C date -R)"
        echo "MIME-Version: 1.0"
        echo "Content-Type: text/plain; charset=UTF-8"
        echo "Content-Transfer-Encoding: 8bit"
        echo
        echo "这是 postfix.sh 在 $host（$PUBLIC_IP）上发出的测试邮件。"
        echo
        echo "收到它说明：本机 Postfix → $rcpt 的收件服务器（Cloudflare Email Routing）→ 你的邮箱，整条链路是通的。"
        echo "在邮箱里查看原始邮件（显示原文），Authentication-Results 里应当有 spf=pass 和 dkim=pass。"
    } | /usr/sbin/sendmail -i -f "$from" -- "$rcpt" || die "交给 Postfix 失败"
    info "已交给 Postfix（$from → $rcpt），等待投递结果，最多 60 秒…"

    for ((i = 0; i < 30; i++)); do
        sleep 2
        [ -n "${qid:-}" ] || qid=$({ grep -F "message-id=<$mid>" "$LOG" 2>/dev/null || true; } | sed -nE 's/.* ([0-9A-Za-z]+): message-id=.*/\1/p' | tail -1)
        [ -n "${qid:-}" ] || continue
        line=$({ grep -F " $qid: to=<" "$LOG" 2>/dev/null || true; } | { grep -F "status=" || true; } | tail -1)
        [ -n "$line" ] && break
    done
    [ -n "${qid:-}" ] || { warn "日志里没找到这封信，见 $LOG"; return 1; }
    if journalctl -u opendkim --since "-5min" --no-pager 2>/dev/null | grep -F "$qid" | grep -q "DKIM-Signature field added"; then
        ok "已加 DKIM 签名（d=$DOMAIN, s=$SELECTOR）"
    else
        meh "没在 OpenDKIM 日志里看到这封信的签名记录（journalctl -u opendkim）"
    fi
    [ -n "$line" ] || { warn "60 秒内没有投递结果，稍后用「查看状态」确认（队列 ID $qid）"; return 1; }
    status=$(sed -nE 's/.* status=([a-z]+) .*/\1/p' <<< "$line")
    local why; why=$(sed -nE 's/.* status=[a-z]+ \((.*)\)$/\1/p' <<< "$line")
    case "$status" in
        sent)     ok "投递成功：$why"
                  echo "  对方已接收，一般几秒到几分钟内到达目标邮箱。没收到的话看看垃圾箱" ;;
        deferred) warn "暂时投递失败，Postfix 会自动重试：$why" ;;
        *)        bad "被拒收：$why"
                  echo "  多半是 SPF / DKIM 没通过：运行「检查 DNS」" ;;
    esac
}

remote_hint() {
    load
    [ -n "$LISTEN" ] || return 0
    local r; r=$(split_list "$RCPTS" | head -1)
    hr
    echo "${B}在发信服务器（例如 whmcs-sniper）上测试${N}，复制运行其中一条（发件人可以是任意 xxx@$DOMAIN）："
    echo
    echo "printf 'From: sniper@$DOMAIN\\r\\nTo: $r\\r\\nSubject: test from %s\\r\\n\\r\\nhello\\r\\n' \"\$(hostname)\" | curl -sS --max-time 20 smtp://$LISTEN:25 --mail-from sniper@$DOMAIN --mail-rcpt $r -T - && echo OK"
    echo
    echo "python3 -c \"import smtplib;from email.message import EmailMessage as M;m=M();m['From']='sniper@$DOMAIN';m['To']='$r';m['Subject']='test';m.set_content('hello');smtplib.SMTP('$LISTEN',25,timeout=15).send_message(m);print('OK')\""
    echo
    echo "然后在这里「查看状态」看投递结果"
    hr
}

# ---------------------------------------------------------------- 修改
edit_clients() {
    load
    [ -n "$LISTEN" ] || die "当前只监听 127.0.0.1：先「安装 / 重新配置」选一个隧道地址"
    echo "当前允许的客户端：${CLIENTS:-（无）}"
    ask_clients "$CLIENTS"
    apply_all
    info "已更新允许的客户端：$CLIENTS"
}

edit_rcpts() {
    load
    echo "当前收件白名单：$RCPTS"
    ask_rcpts "$RCPTS"
    apply_all
    info "已更新收件白名单：$RCPTS"
}

# ---------------------------------------------------------------- 状态 / 卸载
state_str() { if "$@" >/dev/null 2>&1; then echo "${G}运行中${N}"; else echo "${R}未运行${N}"; fi; }

status() {
    load
    local qline
    hr
    echo "${B}postfix.sh $VERSION${N}  发信域名 $DOMAIN  公网 IP $PUBLIC_IP"
    echo "  Postfix   $(state_str postfix status)   监听 ${LISTEN:+$LISTEN:25、}127.0.0.1:25"
    echo "  OpenDKIM  $(state_str systemctl is-active -q opendkim)   selector $SELECTOR"
    echo "  客户端    ${CLIENTS:-（无）}"
    echo "  收件白名单 $RCPTS"
    qline=$(postqueue -p 2>/dev/null | tail -n 1)
    if [[ "$qline" == *"is empty"* ]]; then echo "  队列      空"; else echo "  队列      ${Y}${qline#-- }${N}"; fi
    hr
    echo "${B}最近的投递${N}（$LOG）"
    if [ -f "$LOG" ] && grep -q " status=" "$LOG"; then
        grep " to=<.* status=" "$LOG" | tail -n 10 | sed -nE \
            's/^([^ ]+( +[0-9]+ [0-9:]+)?) .* to=<([^>]*)>.* status=([a-z]+) \((.*)\)$/  \1  \3  \4  \5/p' | cut -c1-180 |
            sed "s/  sent  /  ${G}sent${N}  /; s/  deferred  /  ${Y}deferred${N}  /; s/  bounced  /  ${R}bounced${N}  /"
    else
        echo "  （还没有）"
    fi
    if [ -f "$LOG" ] && grep -q "NOQUEUE: reject" "$LOG"; then
        echo "${B}最近拒收的连接${N}"
        grep "NOQUEUE: reject" "$LOG" | tail -n 5 | sed -nE 's/^([^ ]+( +[0-9]+ [0-9:]+)?) .*NOQUEUE: reject: (.{0,150}).*$/  \1  \3/p'
    fi
    hr
    if [[ "$qline" != *"is empty"* ]] && [ -n "$qline" ]; then
        postqueue -p 2>/dev/null | sed 's/^/  /' | head -n 20
        if confirm "立即重试队列里的邮件？" n; then postqueue -f; info "已触发重试，稍后再看状态"
        elif confirm "删除队列里的全部邮件？" n; then postsuper -d ALL >/dev/null 2>&1 || true; info "队列已清空"; fi
    fi
}

uninstall() {
    load
    confirm "确认卸载？Postfix 和 OpenDKIM 会被停止" n || return 0
    fw_remove
    systemctl disable --now postfix opendkim >/dev/null 2>&1 || true
    local f
    for f in "${DROPINS[@]}"; do rm -f "$f"; rmdir "$(dirname "$f")" 2>/dev/null || true; done
    rm -f "$SYSCTL" "$LOGROTATE"
    systemctl daemon-reload 2>/dev/null || true
    rm -f "$MAP_RCPT" "$MAP_SENDER" "$MAP_HEADER" "$DKIM_HOSTS"
    if confirm "同时删除 DKIM 密钥？（以后重装会生成新密钥，DNS 里的 DKIM 记录也要换）" n; then
        rm -rf "${DKIM_KEYS:?}/$DOMAIN"
    fi
    if confirm "删除 postfix、opendkim 软件包及其配置？" y; then
        DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 purge -y -qq postfix opendkim opendkim-tools >/dev/null || warn "删除软件包失败"
        info "已删除 Postfix、OpenDKIM"
    else
        [ ! -f "$DKIM_CONF.postfix-sh.bak" ] || mv -f "$DKIM_CONF.postfix-sh.bak" "$DKIM_CONF"
        info "已停止 Postfix、OpenDKIM（软件包和 /etc/postfix 保留）"
    fi
    [ -z "$BACKUP" ] || echo "安装前的 Postfix 配置备份在 $BACKUP"
    rm -rf "$ST"
    echo "不再使用的话，记得删掉 DNS 里 $DOMAIN 的 A、SPF、DKIM、DMARC 记录和反向解析"
}

# ---------------------------------------------------------------- 菜单
menu() {
    echo
    echo "${B}postfix.sh $VERSION${N} - 只发不收的邮件中继（Postfix + OpenDKIM）"
    if installed; then echo "  已安装：发信域名 $(cfg DOMAIN)，监听 $(cfg LISTEN | sed 's/$/:25、/;s/^:25、$//')127.0.0.1:25"; fi
    echo "  1) 安装 / 重新配置"
    echo "  2) 显示要添加的 DNS 记录"
    echo "  3) 检查 DNS 记录和 IP 黑名单"
    echo "  4) 发送测试邮件"
    echo "  5) 查看状态（队列、最近投递）"
    echo "  6) 修改允许的客户端 IP"
    echo "  7) 修改收件人白名单"
    echo "  8) 显示在发信服务器上的测试命令"
    echo "  9) 卸载"
    echo "  0) 退出"
    ask "请选择" ""
    case "$REPLY" in
        1) install ;;
        2) show_dns ;;
        3) check_dns ;;
        4) send_test ;;
        5) status ;;
        6) edit_clients ;;
        7) edit_rcpts ;;
        8) remote_hint ;;
        9) uninstall ;;
        0|q|"") exit 0 ;;
        *) echo "无效选项" ;;
    esac
}

case "${1:-}" in
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -v|--version) echo "$VERSION"; exit 0 ;;
    status) need_root; status; exit 0 ;;
    test)   need_root; send_test; exit 0 ;;
    dns)    need_root; show_dns; exit 0 ;;
    check)  need_root; check_dns; exit 0 ;;
    "") ;;
    *) die "未知参数 $1（可用：status test dns check）" ;;
esac
need_root
menu
