#!/usr/bin/env bash
#===============================================================================
# AllinOne (Allin1) — interactive server manager for Ubuntu 24.04 LTS and 26.04 LTS
#   Jitsi Meet · ownCloud Infinite Scale
#   VPN: WireGuard (hwdsl2) or OpenVPN (angristan) — both installers embedded
#   OS hardening · Fail2ban · SSH VPN-only lockdown · Rollback
#   v11.0: VPN client-to-client traffic on/off (WireGuard and OpenVPN) — asked at install,
#          switchable any time from the VPN menu
# Usage : sudo bash jitsi-wg-manager.sh   [--force-os] [--help]
#===============================================================================
MGR_VERSION="11.0"
set -euo pipefail

#=== Globals & paths ============================================================
SELF=$(readlink -f "${BASH_SOURCE[0]}")
STATE_DIR="/var/lib/jitsi-wg-manager"
LOG="/var/log/jitsi-wg-manager.log"
REPORT_DIR="/root/jitsi-reports"
JITSI_BASE_DIR="/opt/jitsi"
JITSI_CFG_DIR="$JITSI_BASE_DIR/.jitsi-meet-cfg"
JITSI_FALLBACK_TAG="stable-11248"
OCIS_BASE_DIR="/opt/ocis"
OCIS_DIR="$OCIS_BASE_DIR/ocis_full"            # folder name fixes volume names ocis_full_*
OCIS_REPO="https://github.com/owncloud/ocis.git"
OCIS_FALLBACK_TAG="8.2.3"
OCIS_SMTP_OVERRIDE="manager-smtp.yml"
OCIS_EDGE_OVERRIDE="manager-edge.yml"            # switches ownCloud's own Traefik off (shared proxy serves it)
JITSI_EDGE_OVERRIDE="manager-edge.yml"           # attaches Jitsi's web container to the shared proxy
EDGE_DIR="/opt/edge"                             # shared web proxy (Traefik) for every web app on 80/443
EDGE_NET="edge"; EDGE_CTR="edge-traefik"; EDGE_CERTS_VOL="edge_certs"
EDGE_TRAEFIK_TAG="v3.6.10"
WG_SCRIPT="/opt/wireguard-install.sh"
WG_CONF="/etc/wireguard/wg0.conf"
WG_SUBNET="10.7.0.0/24"
OVPN_SCRIPT="/opt/openvpn-install.sh"
OVPN_CONF="/etc/openvpn/server/server.conf"
OVPN_SUBNET="10.8.0.0/24"
OVPN_LOG="/var/log/openvpn-install.log"
OVPN_SOCK="/var/run/openvpn-server/server.sock"
OVPN_MANIFEST="/etc/openvpn/server/openvpn-install.conf"   # installer's policy record (read by its uninstaller)
OVPN_IPT_ADD="/etc/iptables/add-openvpn-rules.sh"
OVPN_NFT="/etc/nftables/openvpn.nft"
OVPN_SYSCTL="/etc/sysctl.d/99-openvpn.conf"
WG_IFACE="wg0"
WG_C2C_UNIT="/etc/systemd/system/wg-c2c-isolation.service"
F2B_JAIL="/etc/fail2ban/jail.local"
SSHD_DROPIN="/etc/ssh/sshd_config.d/99-hardening.conf"
WIPE_SCRIPT="/usr/local/bin/jitsi-privacy-wipe.sh"
FORCE_OS="no"; OS_CODENAME="noble"
SUPPORTED_UBUNTU="24.04 26.04"   # Ubuntu LTS releases this manager accepts without --force-os

#=== Helpers ====================================================================
c_g="\e[32m"; c_y="\e[33m"; c_r="\e[31m"; c_b="\e[36m"; c_w="\e[1m"; c_0="\e[0m"
[[ -n "${NO_COLOR:-}" ]] && { c_g=""; c_y=""; c_r=""; c_b=""; c_w=""; c_0=""; }
# Rich UI palette + animations: only on a real colour terminal (piped/logged output stays plain)
UI_TTY="no"; [[ -t 1 && "${TERM:-dumb}" != dumb && -z "${NO_COLOR:-}" ]] && UI_TTY="yes"
if [[ "$UI_TTY" == yes ]]; then
  u_0="\e[0m"; u_b="\e[1m"; u_d="\e[2m"; u_g="\e[1;32m"; u_y="\e[1;33m"; u_r="\e[1;31m"
  u_k="\e[1;38;5;45m"; u_m="\e[38;5;213m"; u_v="\e[38;5;141m"; u_s="\e[38;5;244m"
else u_0=""; u_b=""; u_d=""; u_g=""; u_y=""; u_r=""; u_k=""; u_m=""; u_v=""; u_s=""; fi
log()  { echo -e "${c_g}[+]${c_0} $*" | tee -a "$LOG"; }
warn() { echo -e "${c_y}[!]${c_0} $*" | tee -a "$LOG"; }
die()  { echo -e "${c_r}[x]${c_0} $*" | tee -a "$LOG"; exit 1; }
ui_rule() { local l; printf -v l '%*s' "$1" ''; printf '%s' "${l// /${2:-━}}"; }   # ui_rule N [char]
hdr()  { # section header: styled on screen, plain "==== text ====" in the log
  echo "==== $* ====" >> "$LOG"
  title "$*"
}
title() { # screen-only header (not written to the log)
  if [[ "$UI_TTY" == yes ]]; then
    local t="$*" pad; pad=$(( 74 - ${#t} )); (( pad < 3 )) && pad=3
    echo -e "\n${u_k}━━ ◆ ${u_b}${t}${u_0} ${u_v}$(ui_rule "$pad")${u_0}"
  else echo -e "\n${c_b}==== $* ====${c_0}"; fi
}
note() { echo -e "   ${u_k:-$c_b}i${c_0}${u_0} $*"; }
audit(){ echo "$(date '+%F %T') $*" >> "$LOG"; }
ui_dot() { # ui_dot on|off|warn -> coloured status dot
  case $1 in on) echo -e "${u_g}●${u_0}" ;; warn) echo -e "${u_y}●${u_0}" ;; *) echo -e "${u_s}○${u_0}" ;; esac
}
ui_step() { # ui_step N TOTAL "text" -> progress line for long installs, e.g. [2/5] ▰▰▱▱▱ Downloading
  local i bar=""; for (( i = 1; i <= $2; i++ )); do (( i <= $1 )) && bar+="▰" || bar+="▱"; done
  echo -e "\n  ${u_v}[$1/$2]${u_0} ${u_k}${bar}${u_0} ${u_b}$3${u_0}"
}
#--- success gates: every check prints a PASS / WARN / FAIL line and joins the job's checklist ---
GATE_LOG=()   # "STATUS|check|detail" for the current job (an update of the same check replaces it)
gate_reset() { GATE_LOG=(); }
gate_set() { # gate_set PASS|WARN|FAIL "check" "detail"
  local i st=$1 name=$2 det=${3:-} e
  for i in "${!GATE_LOG[@]}"; do
    e=${GATE_LOG[$i]#*|}; [[ "${e%%|*}" == "$name" ]] && unset 'GATE_LOG[i]'
  done
  GATE_LOG=("${GATE_LOG[@]}" "$st|$name|$det")
  echo "$(date '+%F %T') GATE $st $name — $det" >> "$LOG"
  if [[ "$UI_TTY" == yes ]]; then
    case $st in
      PASS) echo -e "  \e[1;38;5;16;48;5;48m ✔ PASS \e[0m ${u_b}${name}${u_0} ${u_s}·${u_0} ${det}" ;;
      WARN) echo -e "  \e[1;38;5;16;48;5;220m ⚠ WARN \e[0m ${u_b}${name}${u_0} ${u_s}·${u_0} ${det}" ;;
      *)    echo -e "  \e[1;38;5;231;48;5;196m ✘ FAIL \e[0m ${u_b}${name}${u_0} ${u_s}·${u_0} ${det}" ;;
    esac
  else echo "  [$st] $name — $det"; fi
}
gate_pass() { gate_set PASS "$@"; }
gate_warn() { gate_set WARN "$@"; }
gate_fail() { gate_set FAIL "$@"; }
gate_status() { local e; for e in "${GATE_LOG[@]}"; do [[ "${e#*|}" == "$1|"* ]] && { echo "${e%%|*}"; return; }; done; }
gate_summary() { # gate_summary "Job" -> coloured checklist of every check of this job
  [[ ${#GATE_LOG[@]} -gt 0 ]] || return 0
  local e st name det p=0 w=0 f=0 t bar="" i
  title "Validation checklist — $1"
  for e in "${GATE_LOG[@]}"; do
    IFS='|' read -r st name det <<<"$e"
    case $st in
      PASS) p=$((p+1)); printf '   %b✔%b  %-30s %b%s%b\n' "$u_g" "$u_0" "$name" "$u_s" "$det" "$u_0" ;;
      WARN) w=$((w+1)); printf '   %b⚠%b  %-30s %b%s%b\n' "$u_y" "$u_0" "$name" "$u_y" "$det" "$u_0" ;;
      *)    f=$((f+1)); printf '   %b✘%b  %-30s %b%s%b\n' "$u_r" "$u_0" "$name" "$u_r" "$det" "$u_0" ;;
    esac
  done
  t=$((p + w + f))
  for (( i = 0; i < t; i++ )); do
    if (( i < p )); then bar+="${u_g}█"; elif (( i < p + w )); then bar+="${u_y}█"; else bar+="${u_r}█"; fi
  done
  echo -e "\n   ${bar}${u_0}  ${u_b}${p}/${t} passed${u_0}$( ((w)) && echo ", ${u_y}${w} warning(s)${u_0}")$( ((f)) && echo ", ${u_r}${f} failed${u_0}")"
}
gate_summary_plain() { # checklist for reports (no colours)
  local e st name det
  for e in "${GATE_LOG[@]}"; do IFS='|' read -r st name det <<<"$e"; printf '   [%s] %-30s %s\n' "$st" "$name" "$det"; done
}
ui_wait() { # ui_wait SECONDS "message" -> animated spinner on a terminal, plain sleep otherwise
  if [[ "$UI_TTY" != yes ]]; then sleep "$1"; return 0; fi
  local frames=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏) i n=$(( $1 * 10 )) fd REPLY
  # an fd that never has data: 'read -t' on it is a fork-free 0.1 s sleep (fallback: external sleep)
  { exec {fd}<> <(:); } 2>/dev/null || fd=""   # group: the 2>/dev/null must not stick to the shell
  for (( i = 0; i < n; i++ )); do
    printf '\r  %b%s%b %s %b(%ds)%b ' "$u_k" "${frames[i % 10]}" "$u_0" "$2" "$u_d" $(( (n - i + 9) / 10 )) "$u_0"
    if [[ -n "$fd" ]]; then read -rt 0.1 -u "$fd" || true; else sleep 0.1; fi
  done
  if [[ -n "$fd" ]]; then exec {fd}<&-; fi
  printf '\r\e[K'
}
ui_splash() { # animated "AllinOne" logo, once at start (terminal only, under a second)
  [[ "$UI_TTY" == yes ]] || return 0
  # block letters (6 rows each); colour per letter: "All" cyan→blue, "in" violet, "One" pink→orange
  local -a A=(" █████╗ " "██╔══██╗" "███████║" "██╔══██║" "██║  ██║" "╚═╝  ╚═╝")
  local -a L=("██╗     " "██║     " "██║     " "██║     " "███████╗" "╚══════╝")
  local -a I=("██╗" "██║" "██║" "██║" "██║" "╚═╝")
  local -a N=("███╗   ██╗" "████╗  ██║" "██╔██╗ ██║" "██║╚██╗██║" "██║ ╚████║" "╚═╝  ╚═══╝")
  local -a O=(" ██████╗ " "██╔═══██╗" "██║   ██║" "██║   ██║" "╚██████╔╝" " ╚═════╝ ")
  local -a E=("███████╗" "██╔════╝" "█████╗  " "██╔══╝  " "███████╗" "╚══════╝")
  local -a word=(A L L I N O N E) col=(51 45 39 141 177 205 209 214) shade=(30 24 25 54 90 125 130 136)
  local r k letter row line
  echo
  for (( r = 0; r < 6; r++ )); do
    line="   "
    for k in "${!word[@]}"; do
      letter=${word[k]}; row="${letter}[$r]"; row=${!row}
      # solid blocks in the letter's colour, the shadow strokes in a darker tone of it
      line+="\e[38;5;${shade[k]}m${row//█/\\e[38;5;${col[k]}m█\\e[38;5;${shade[k]}m}"
    done
    echo -e "${line}${u_0}"; sleep 0.04
  done
  local -a g=(51 45 39 33 63 99 135 171 207 205 209 214) bar="" i
  for (( i = 0; i < 66; i++ )); do bar+="\e[38;5;${g[i * ${#g[@]} / 66]}m━"; done
  echo -e "   ${bar}${u_0}"
  local tag="   ✦ A L L - I N - O N E   ·   S E R V E R   M A N A G E R   ·   v${MGR_VERSION}"
  printf '%b%s%b\n' "\e[1;38;5;213m" "$tag" "$u_0"
  echo -e "   \e[38;5;51m◆ Jitsi Meet\e[0m  \e[38;5;141m◆ ownCloud\e[0m  \e[38;5;205m◆ WireGuard / OpenVPN\e[0m  \e[38;5;214m◆ Hardening\e[0m  \e[38;5;48m◆ Firewall\e[0m"
}
randpw() { # 20 random alphanumerics; finite input, so no SIGPIPE under 'set -o pipefail'
  local p=""
  while (( ${#p} < 20 )); do p+=$(head -c 64 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9'); done
  printf '%s' "${p:0:20}"
}
pause() { read -rp $'\n  Press Enter to return to the menu... ' || true; }
usage() { echo "Usage: sudo bash $0 [--force-os] [--help]  (interactive menu)"; exit 0; }

# choose VAR "Title" "BackLabel" "opt1" "opt2" ...
#   Renders options 1..N plus "0) BackLabel". Enter = 0 (back/cancel).
choose() {
  local var=$1 title=$2 back=$3; shift 3
  local opts=("$@") i ans pr def=0 mark
  # Enter = the option labelled "(default)" / "(Recommended)"; in a wizard whose 0 cancels the
  # installation, Enter never cancels: it takes option 1 when no option is labelled
  for i in "${!opts[@]}"; do
    if [[ "${opts[$i],,}" == *"(default)"* || "${opts[$i],,}" == *"(recommended"* ]]; then def=$((i+1)); break; fi
  done
  if [[ $def -eq 0 && "${back,,}" == *cancel* && ${#opts[@]} -gt 0 ]]; then def=1; fi
  echo; printf '  %b%s%b\n' "$u_b" "$title" "$u_0"
  for i in "${!opts[@]}"; do
    mark=""; [[ $((i+1)) -eq $def ]] && mark=" ${u_d}← default${u_0}"
    printf "    %b%d)%b %s%b\n" "$u_k" "$((i+1))" "$u_0" "${opts[$i]}" "$mark"
  done
  printf "    %b0) %s%b\n" "$u_s" "$back" "$u_0"
  printf -v pr '  %b❯%b Select %b[%s]%b: ' "$u_m" "$u_0" "$u_d" "$def" "$u_0"
  [[ "$UI_TTY" == yes ]] || pr="  Select [$def]: "
  while true; do
    read -rp "$pr" ans || ans=""; ans=${ans:-$def}
    [[ "$ans" =~ ^[0-9]+$ && "$ans" -ge 0 && "$ans" -le ${#opts[@]} ]] \
      && { printf -v "$var" '%s' "$ans"; return; }
    echo "    Invalid — enter a number between 0 and ${#opts[@]}."
  done
}
# ask_yn VAR "Question" [yes|no default]  → numeric 1)Yes 2)No
ask_yn() {
  local var=$1 q=$2 def=${3:-yes} defnum ans
  [[ "$def" == "yes" ]] && defnum=1 || defnum=2
  local my="" mn=""; [[ $defnum == 1 ]] && my=" ${u_d}← default${u_0}" || mn=" ${u_d}← default${u_0}"
  echo; printf '  %b%s%b\n' "$u_b" "$q" "$u_0"; echo -e "    ${u_g}1)${u_0} Yes$my"; echo -e "    ${u_r}2)${u_0} No$mn"
  local pr; printf -v pr '  %b❯%b Select %b[%s]%b: ' "$u_m" "$u_0" "$u_d" "$defnum" "$u_0"
  [[ "$UI_TTY" == yes ]] || pr="  Select [$defnum]: "
  while true; do
    read -rp "$pr" ans || ans=""; ans=${ans:-$defnum}
    case $ans in 1) printf -v "$var" 'yes'; return;;
                 2) printf -v "$var" 'no';  return;;
                 *) echo "    Enter 1 or 2.";; esac
  done
}
prompt_str() { local var=$1 prompt=$2 def="${!1:-${3:-}}" ans
  read -rp "  $prompt${def:+ [$def]}: " ans || ans=""; printf -v "$var" '%s' "${ans:-$def}"; }
prompt_fqdn() { local var=$1 prompt=$2
  while true; do prompt_str "$var" "$prompt"
    [[ "${!var}" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]] && return
    echo "    Not a valid domain (e.g. meet.example.com) — try again."; printf -v "$var" ''; done; }
prompt_email() { local var=$1 prompt=$2
  while true; do prompt_str "$var" "$prompt"
    [[ "${!var}" =~ ^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$ ]] && return
    echo "    Not a valid email — try again."; printf -v "$var" ''; done; }
prompt_port() { local var=$1 prompt=$2 def=$3
  while true; do prompt_str "$var" "$prompt" "$def"
    [[ "${!var}" =~ ^[0-9]+$ && "${!var}" -ge 1 && "${!var}" -le 65535 ]] && return
    echo "    Invalid port (1-65535)."; printf -v "$var" '%s' "$def"; done; }
prompt_username() { local var=$1 prompt=$2 def="${3:-}"
  while true; do prompt_str "$var" "$prompt" "$def"
    [[ "${!var}" =~ ^[a-zA-Z0-9._-]{2,32}$ ]] && return
    echo "    2-32 chars: letters, digits, . _ - only."; printf -v "$var" ''; done; }
prompt_password() { # sets PASS_RESULT ("" = auto-generate)
  local p1 p2
  while true; do
    read -srp "  Password (Enter = auto-generate a strong one): " p1 || p1=""; echo
    [[ -z "$p1" ]] && { PASS_RESULT=""; return; }
    (( ${#p1} >= 8 )) || { echo "    Minimum 8 characters."; continue; }
    read -srp "  Confirm password: " p2 || p2=""; echo
    [[ "$p1" == "$p2" ]] && { PASS_RESULT="$p1"; return; }
    echo "    Passwords do not match — try again."
  done; }
valid_ip()   { [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ || "$1" =~ ^[0-9a-fA-F:]{2,39}$ ]]; }
valid_ipnet(){ [[ "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ || "$1" =~ ^[0-9a-fA-F:]{2,39}(/[0-9]{1,3})?$ ]]; }

save_report() { # save_report <name> <content-via-stdin>
  mkdir -p "$REPORT_DIR"
  local f; f="$REPORT_DIR/$1-$(date +%Y%m%d-%H%M%S).txt"
  tee "$f"; chmod 600 "$f"
  log "Report saved: $f"
}

# --- .env editing that keeps line order (compose resolves ${VAR} top-down) ---
env_get() { # env_get FILE KEY -> active (uncommented) value, quotes stripped
  awk -v k="$2" 'index($0, k "=") == 1 { v = substr($0, length(k) + 2) } END { gsub(/^"|"$/, "", v); print v }' "$1" 2>/dev/null
}
env_put() { # env_put FILE KEY VALUE -> replace in place (uncommenting if needed), else append
  local f=$1
  K="$2" V="$3" awk '
    BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"]; done = 0 }
    !done && $0 ~ ("^[[:space:]]*#?[[:space:]]*" k "=") { print k "=" v; done = 1; next }
    { print }
    END { if (!done) print k "=" v }' "$f" > "$f.tmp" && cat "$f.tmp" > "$f" && rm -f "$f.tmp"
}
env_off() { # env_off FILE KEY -> comment out the active line (disables an optional service)
  local f=$1
  K="$2" awk 'BEGIN { k = ENVIRON["K"] } index($0, k "=") == 1 { print "#" $0; next } { print }' \
    "$f" > "$f.tmp" && cat "$f.tmp" > "$f" && rm -f "$f.tmp"
}
typed_confirm() { # typed_confirm WORD "prompt" -> 0 only if WORD typed exactly
  local w=""; read -rp "  $2 (type $1, anything else cancels): " w || true
  [[ "$w" == "$1" ]]
}
compose_at() { # compose_at DIR ARGS... -> docker compose in DIR; on failure: warn and return 1 (never aborts)
  local d=$1; shift
  if (cd "$d" && docker compose "$@"); then return 0; fi
  warn "'docker compose $*' failed in $d (details above)."
  return 1
}

#=== Preflight & detection ======================================================
preflight() {
  [[ $EUID -eq 0 ]] || die "Run as root:  sudo bash $0"
  [[ -t 0 ]] || die "Interactive menu needs a terminal (TTY)."
  mkdir -p "$STATE_DIR" "$REPORT_DIR"; chmod 700 "$REPORT_DIR"
  [[ -f "$LOG" ]] || install -m 600 /dev/null "$LOG"; chmod 600 "$LOG"
  . /etc/os-release; OS_CODENAME="${VERSION_CODENAME:-noble}"
  if [[ "$ID" != "ubuntu" || " $SUPPORTED_UBUNTU " != *" ${VERSION_ID:-} "* ]]; then
    [[ "$FORCE_OS" == "yes" ]] \
      && warn "Unsupported OS ($ID ${VERSION_ID:-?}) — continuing (--force-os)." \
      || die "Designed for Ubuntu 24.04 or 26.04 LTS (found $ID ${VERSION_ID:-?}). Use --force-os to override."
  elif [[ "$VERSION_ID" == "26.04" ]]; then
    note "Ubuntu 26.04 LTS: supported, but tested less than 24.04 — report anything that misbehaves."
  fi
  extract_embedded_vpn
}
is_jitsi_installed()  { [[ -f "$JITSI_BASE_DIR/current/.env" ]]; }
is_jitsi_running()    { is_jitsi_installed && (cd "$JITSI_BASE_DIR/current" && docker compose ps -q 2>/dev/null | grep . >/dev/null); }
is_wg_installed()     { [[ -e "$WG_CONF" ]]; }
is_ovpn_installed()   { [[ -e "$OVPN_CONF" ]]; }
is_vpn_installed()    { is_wg_installed || is_ovpn_installed; }
vpn_kind()   { if is_wg_installed; then echo wireguard; elif is_ovpn_installed; then echo openvpn; else echo none; fi; }
vpn_name()   { case $(vpn_kind) in wireguard) echo WireGuard ;; openvpn) echo OpenVPN ;; *) echo "VPN" ;; esac; }
vpn_subnet() { [[ $(vpn_kind) == openvpn ]] && echo "$OVPN_SUBNET" || echo "$WG_SUBNET"; }
vpn_gw()     { [[ $(vpn_kind) == openvpn ]] && echo 10.8.0.1 || echo 10.7.0.1; }
is_lockdown_active()  { command -v ufw >/dev/null && ufw status 2>/dev/null | grep -E "SSH via (WG|VPN) only" >/dev/null; }
is_os_hardened()      { [[ -f "$STATE_DIR/os_hardened" ]]; }
is_f2b_ready()        { command -v fail2ban-client >/dev/null && systemctl is-active --quiet fail2ban; }
jitsi_env() { grep -m1 "^$1=" "$JITSI_BASE_DIR/current/.env" 2>/dev/null | cut -d= -f2-; }

#=== Embedded VPN installers ====================================================
extract_payload() { # extract_payload MARKER DEST "Label" -> (re)write DEST whenever it differs
  local tmp; tmp=$(mktemp)
  M="#===EMBEDDED_${1}_INSTALL===" awk '$0 == ENVIRON["M"] { f = 1; next }
    /^#===EMBEDDED_[A-Z]+_INSTALL===$/ { f = 0 } f' "$SELF" > "$tmp"
  if [[ ! -s "$tmp" ]] || [[ "$(sed -n 1p "$tmp")" != '#!/bin/bash' ]]; then
    rm -f "$tmp"; die "Embedded $3 installer missing or invalid — file corrupted?"
  fi
  cmp -s "$tmp" "$2" 2>/dev/null || install -m 700 "$tmp" "$2"
  rm -f "$tmp"
}
extract_embedded_vpn() {
  extract_payload WIREGUARD "$WG_SCRIPT"   "WireGuard"
  extract_payload OPENVPN   "$OVPN_SCRIPT" "OpenVPN"
}

#=== State detection ============================================================
jitsi_state() {
  if ! is_jitsi_installed; then echo "not installed"
  elif is_jitsi_running; then echo "running"; else echo "stopped"; fi
}
is_oc_installed() { [[ -f "$OCIS_DIR/.env" ]]; }
is_oc_running()   { is_oc_installed && (cd "$OCIS_DIR" && docker compose ps -q 2>/dev/null | grep . >/dev/null); }
oc_env()          { env_get "$OCIS_DIR/.env" "$1"; }
oc_has_office()   { is_oc_installed && [[ -n "$(oc_env COLLABORA)" ]]; }
oc_state() {
  if ! is_oc_installed; then echo "not installed"
  elif is_oc_running; then echo "running"; else echo "stopped"; fi
}
paint_state() { # colorize a state word for menus (with a status dot on a rich terminal)
  if [[ "$UI_TTY" == yes ]]; then
    case "$1" in
      running|installed*|active|hardened|on|WireGuard*|OpenVPN*) echo -e "$(ui_dot on) ${u_g}$1${u_0}" ;;
      stopped)                               echo -e "$(ui_dot warn) ${u_y}$1${u_0}" ;;
      *)                                     echo -e "$(ui_dot off) ${u_s}$1${u_0}" ;;
    esac
    return 0
  fi
  case "$1" in
    running|installed*|active|hardened|on|WireGuard*|OpenVPN*) echo -e "${c_g}$1${c_0}" ;;
    stopped)                               echo -e "${c_y}$1${c_0}" ;;
    *)                                     echo -e "${c_y}$1${c_0}" ;;
  esac
}

#=== Shared web proxy: every web app on 80/443, each with its own domain + certificate ===
# One manager-owned Traefik ("edge") terminates TLS for Jitsi Meet and ownCloud (+ Collabora).
# It uses the same entrypoint (http/https) and certificate-resolver ("http") names as ownCloud's
# upstream Traefik, so ownCloud's own container labels work unchanged.
is_edge_installed() { [[ -f "$EDGE_DIR/docker-compose.yml" ]]; }
is_edge_running()   { [[ "$(docker inspect -f '{{.State.Running}}' "$EDGE_CTR" 2>/dev/null)" == true ]]; }
web_apps_installed(){ is_jitsi_installed || is_oc_installed; }
web_port_owner() { # prints: none | edge | legacy-jitsi | legacy-owncloud | other:<description>
  local name ports wd re=':(80|443)->' p
  if command -v docker >/dev/null; then   # no 'docker info' probe: a stopped daemon just makes 'docker ps' print nothing
    while IFS='|' read -r name ports wd; do
      [[ "$ports" =~ $re ]] || continue
      case "$wd" in
        "$EDGE_DIR"*)       echo edge; return 0 ;;
        "$JITSI_BASE_DIR"*) echo legacy-jitsi; return 0 ;;
        "$OCIS_BASE_DIR"*)  echo legacy-owncloud; return 0 ;;
        *)                  echo "other:docker container '$name'"; return 0 ;;
      esac
    done < <(docker ps --format '{{.Names}}|{{.Ports}}|{{.Label "com.docker.compose.project.working_dir"}}' 2>/dev/null)
  fi
  p=$(ss -ltnpH 2>/dev/null | awk '$4 ~ /:(80|443)$/' | grep -oP 'users:\(\("\K[^"]+' | sort -u | paste -sd, - || true)
  if [[ -n "$p" ]]; then echo "other:process $p"; else echo none; fi
}
pretty_owner() {
  case "$1" in
    edge) echo "shared web proxy" ;; none) echo "free" ;;
    legacy-jitsi) echo "Jitsi Meet (old single-app mode)" ;; legacy-owncloud) echo "ownCloud (old single-app mode)" ;;
    other:*) echo "${1#other:}" ;; *) echo "$1" ;;
  esac
}
edge_set_email() { # first non-empty address becomes the Let's Encrypt account email
  [[ -n "${1:-}" ]] || return 0
  mkdir -p "$EDGE_DIR"; [[ -f "$EDGE_DIR/.env" ]] || install -m 600 /dev/null "$EDGE_DIR/.env"
  [[ -n "$(env_get "$EDGE_DIR/.env" TRAEFIK_ACME_MAIL)" ]] || env_put "$EDGE_DIR/.env" TRAEFIK_ACME_MAIL "$1"
}
edge_acme_file() { local mp; mp=$(docker volume inspect -f '{{.Mountpoint}}' "$EDGE_CERTS_VOL" 2>/dev/null || true)
  [[ -n "$mp" ]] && echo "$mp/acme.json"; }
edge_import_acme() { # edge_import_acme FILE -> reuse certificates of an older ownCloud Traefik (same resolver name)
  local dst; dst=$(edge_acme_file)
  [[ -s "${1:-}" && -n "$dst" && ! -s "$dst" ]] || return 0
  install -m 600 "$1" "$dst" && log "Reused existing Let's Encrypt certificates (no new request needed)."
}
edge_write() { # edge_write [without-owncloud] -> generate the proxy stack for what is installed/created now
  local oc=no collab="" ocd kc=""
  if [[ "${1:-}" != without-owncloud ]] && is_oc_installed && docker network inspect ocis_full_ocis-net >/dev/null 2>&1; then
    oc=yes; ocd=$(oc_env OCIS_DOMAIN)
    if [[ -n "$(oc_env COLLABORA)" ]] && docker network inspect ocis_full_collabora-net >/dev/null 2>&1; then
      collab=$(oc_env COLLABORA_DOMAIN); fi
    [[ -n "$(oc_env KEYCLOAK)" ]] && kc=$(oc_env KEYCLOAK_DOMAIN)
  fi
  mkdir -p "$EDGE_DIR"; [[ -f "$EDGE_DIR/.env" ]] || install -m 600 /dev/null "$EDGE_DIR/.env"
  [[ -n "$(env_get "$EDGE_DIR/.env" TRAEFIK_DOCKER_TAG)" ]] || env_put "$EDGE_DIR/.env" TRAEFIK_DOCKER_TAG "$EDGE_TRAEFIK_TAG"
  {
    cat <<YML
# Shared web proxy — generated by jitsi-wg-manager on every install/start/uninstall. Do not edit.
services:
  traefik:
    image: traefik:\${TRAEFIK_DOCKER_TAG}
    container_name: $EDGE_CTR
    command:
      - "--log.level=ERROR"
      - "--log.noColor=true"
      - "--certificatesResolvers.http.acme.email=\${TRAEFIK_ACME_MAIL:-}"
      - "--certificatesResolvers.http.acme.storage=/certs/acme.json"
      - "--certificatesResolvers.http.acme.httpChallenge.entryPoint=http"
      - "--certificatesResolvers.http.acme.caserver=\${TRAEFIK_ACME_CASERVER:-https://acme-v02.api.letsencrypt.org/directory}"
      - "--entryPoints.http.address=:80"
      - "--entryPoints.http.http.redirections.entryPoint.to=https"
      - "--entryPoints.http.http.redirections.entryPoint.scheme=https"
      - "--entryPoints.https.address=:443"
      - "--entryPoints.https.transport.respondingTimeouts.readTimeout=12h"
      - "--entryPoints.https.transport.respondingTimeouts.writeTimeout=12h"
      - "--entryPoints.https.transport.respondingTimeouts.idleTimeout=3m"
      - "--entryPoints.https.http.encodedCharacters.allowEncodedSlash=true"
      - "--entryPoints.https.http.encodedCharacters.allowEncodedQuestionMark=true"
      - "--entryPoints.https.http.encodedCharacters.allowEncodedPercent=true"
      - "--providers.docker.endpoint=unix:///var/run/docker.sock"
      - "--providers.docker.exposedByDefault=false"
    ports: ["80:80", "443:443"]
    volumes:
      - "/var/run/docker.sock:/var/run/docker.sock:ro"
      - "certs:/certs"
    networks:
      $EDGE_NET: {}
YML
    if [[ $oc == yes ]]; then   # ownCloud's services reach their own domains through the proxy (as upstream)
      echo "      ocis:"; echo "        aliases: [\"$ocd\"${collab:+, \"$collab\"}${kc:+, \"$kc\"}]"
      [[ -n "$collab" ]] && echo "      collabora: {}"   # internal-only network: Collabora stays offline
    fi
    cat <<YML
    logging:
      driver: local
    restart: always
volumes:
  certs:
    name: $EDGE_CERTS_VOL
    external: true
networks:
  $EDGE_NET:
    name: $EDGE_NET
    external: true
YML
    if [[ $oc == yes ]]; then
      printf '  ocis:\n    name: ocis_full_ocis-net\n    external: true\n'
      [[ -n "$collab" ]] && printf '  collabora:\n    name: ocis_full_collabora-net\n    external: true\n'
    fi
  } > "$EDGE_DIR/docker-compose.yml"
}
edge_migrate_legacy() { # one-time: apps installed by older versions served 80/443 themselves
  if is_jitsi_installed && [[ ":$(jitsi_env COMPOSE_FILE):" != *":$JITSI_EDGE_OVERRIDE:"* ]]; then
    log "Moving Jitsi Meet behind the shared web proxy (one-time change)."
    local d le; d=$(jitsi_domain); le=$([[ "$(jitsi_env ENABLE_LETSENCRYPT)" == 1 ]] && echo yes || echo no)
    edge_set_email "$(jitsi_env LETSENCRYPT_EMAIL)"
    jitsi_edge_config "$d" "$le"
    if is_jitsi_running; then compose_at "$JITSI_BASE_DIR/current" up -d || return 1; fi   # frees 80/443
  fi
  if is_oc_installed && [[ ":$(oc_env COMPOSE_FILE):" != *":$OCIS_EDGE_OVERRIDE:"* ]]; then
    log "Moving ownCloud behind the shared web proxy (one-time change)."
    edge_set_email "$(oc_env TRAEFIK_ACME_MAIL)"
    local mp; mp=$(oc_certs_mountpoint)
    [[ -n "$mp" ]] && edge_import_acme "$mp/acme.json"
    compose_at "$OCIS_DIR" rm -sf traefik >/dev/null 2>&1 || true   # its own proxy frees 80/443
    oc_edge_config
  fi
  return 0
}
edge_apply() { # edge_apply [without-owncloud] -> proxy matches the web apps; 0 when it runs (or none needed)
  local mode=${1:-} owner i
  if ! is_jitsi_installed && { [[ "$mode" == without-owncloud ]] || ! is_oc_installed; }; then
    edge_remove; return 0
  fi
  docker network inspect "$EDGE_NET" >/dev/null 2>&1 || docker network create "$EDGE_NET" >/dev/null \
    || { warn "Could not create the Docker network '$EDGE_NET'."; return 1; }
  docker volume inspect "$EDGE_CERTS_VOL" >/dev/null 2>&1 || docker volume create "$EDGE_CERTS_VOL" >/dev/null
  edge_migrate_legacy || { warn "Could not move an existing app behind the shared web proxy."; return 1; }
  edge_import_acme "$STATE_DIR/ocis-cert-backup/acme.json"
  edge_write "$mode"
  owner=$(web_port_owner)
  case "$owner" in
    none|edge) ;;
    other:*openvpn*) warn "OpenVPN uses TCP port $(ovpn_port) — web apps need TCP 80/443."
      note "Reinstall OpenVPN on another port (VPN menu → Uninstall, then install with UDP or port 1194)."; return 1 ;;
    *) warn "Ports 80/443 are used by $(pretty_owner "$owner"), which this tool does not manage."
       note "Stop or reconfigure that software yourself, then retry."; return 1 ;;
  esac
  compose_at "$EDGE_DIR" up -d --remove-orphans || return 1
  for i in 1 2 3 4 5 6 7 8 9 10; do
    is_edge_running && { gate_pass "Shared web proxy" "running on ports 80/443"; return 0; }; sleep 1; done
  warn "The shared web proxy did not start (docker logs $EDGE_CTR)."; return 1
}
edge_remove() { # no web app left: stop the proxy (certificates are kept for a later reinstall)
  is_edge_installed || return 0
  compose_at "$EDGE_DIR" down --remove-orphans >/dev/null 2>&1 || true
  rm -f "$EDGE_DIR/docker-compose.yml"
  docker network rm "$EDGE_NET" >/dev/null 2>&1 || true
  log "Shared web proxy stopped (no web app installed; certificates kept)."
}
rb_edge() { # full removal, certificates included
  edge_remove
  docker volume rm "$EDGE_CERTS_VOL" >/dev/null 2>&1 || true
  rm -rf "$EDGE_DIR"
}
edge_https_ok() { # edge_https_ok DOMAIN [selfsigned] [PATH] -> the app answers through the proxy
  local k=(); [[ "${2:-}" == selfsigned ]] && k=(-k)
  curl "${k[@]}" -fsS -o /dev/null --noproxy '*' --max-time 10 --resolve "$1:443:127.0.0.1" "https://$1${3:-/}" 2>/dev/null
}
edge_le_failed() { # edge_le_failed DOMAIN SINCE -> 0 when Traefik reported a failed certificate request
  docker logs --since "$2" "$EDGE_CTR" 2>&1 | grep 'Unable to obtain ACME certificate' | grep -qF "$1"
}
edge_le_diagnose() { # edge_le_diagnose DOMAIN SINCE PUBLIC_IPV4
  warn "Let's Encrypt did NOT issue a certificate for $1."
  echo "  ── certificate request error ──"
  docker logs --since "$2" "$EDGE_CTR" 2>&1 | grep 'Unable to obtain ACME certificate' | grep -F "$1" \
    | grep -oE 'acme: error[^"]{0,240}|error="[^"]{0,240}' | tail -n 2 | sed 's/\\n$//; s/^/    /' || true
  note "Usual causes: DNS not pointing here (or a stale AAAA record), TCP port 80 blocked by the"
  note "provider's cloud firewall/security group, or Let's Encrypt's limit of 5 failures per hour."
  gate_dns "$1" "$3" || true
}
edge_retry_cert() { # a proxy restart makes Traefik request missing certificates again
  docker restart "$EDGE_CTR" >/dev/null 2>&1 || true
}
stop_component() { # down (not stop): restart policies would otherwise revive it at boot
  case "$1" in
    jitsi)    compose_at "$JITSI_BASE_DIR/current" down || return 1 ;;
    owncloud) oc_down || return 1 ;;
  esac
  audit "STOP $1"
}

#=== Prerequisites ==============================================================
ensure_base_pkgs() {
  export DEBIAN_FRONTEND=noninteractive
  local need=() p
  for p in curl gnupg ca-certificates tcpdump; do command -v "$p" >/dev/null || need+=("$p"); done
  [[ ${#need[@]} -gt 0 ]] && { log "Installing prerequisites: ${need[*]}"; apt-get update -y; apt-get install -y "${need[@]}"; }
  return 0
}
ensure_docker() {
  command -v docker >/dev/null && { systemctl enable --now docker; return 0; }
  hdr "Prerequisite: installing Docker Engine"
  ensure_base_pkgs
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] \
https://download.docker.com/linux/ubuntu $OS_CODENAME stable" >/etc/apt/sources.list.d/docker.list
  apt-get update -y
  apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  if [[ ! -f /etc/docker/daemon.json ]]; then
    cat >/etc/docker/daemon.json <<'EOF'
{ "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" },
  "live-restore": true }
EOF
    systemctl restart docker
  fi
  systemctl enable --now docker
}

#=== Jitsi Meet — install & meeting settings ====================================
NAME_MODULE_FILE_REL="prosody/prosody-plugins-custom/mod_muc_unique_names.lua"

write_name_module() {
  local f="$JITSI_CFG_DIR/$NAME_MODULE_FILE_REL"
  mkdir -p "$(dirname "$f")"
  cat > "$f" <<'EOF'
-- mod_muc_unique_names.lua  (installed by jitsi-wg-manager)
-- Rejects joining a room with a display name already used by another participant.
local st = require "util.stanza";
local NICK_NS = "http://jabber.org/protocol/nick";

module:hook("muc-occupant-pre-join", function (event)
    local room, stanza = event.room, event.stanza;
    local nick_el = stanza:get_child("nick", NICK_NS);
    local new_name = nick_el and nick_el:get_text();
    if not new_name or new_name == "" then return; end
    new_name = new_name:lower();
    for _, occupant in room:each_occupant() do
        local pres = occupant:get_presence();
        if pres then
            local n = pres:get_child("nick", NICK_NS);
            if n and n:get_text() and n:get_text():lower() == new_name then
                event.origin.send(st.error_reply(stanza, "cancel", "conflict",
                    "This display name is already in use in this meeting - choose another"));
                return true;
            end
        end
    end
end, 10);
EOF
}


# --- shared MUC-module list helpers ---
muc_mods_get() { grep -m1 '^XMPP_MUC_MODULES=' "$JITSI_BASE_DIR/current/.env" 2>/dev/null | cut -d= -f2- || true; }
muc_mod_set() { # muc_mod_set add|del <module>
  local mods; mods=$(muc_mods_get)
  if [[ "$1" == "add" ]]; then
    [[ ",$mods," == *",$2,"* ]] || mods="${mods:+$mods,}$2"
  else
    mods=$(echo "$mods" | tr ',' '\n' | grep -vx "$2" | paste -sd, - || true)
  fi
  set_env_of "$JITSI_BASE_DIR/current/.env" XMPP_MUC_MODULES "$mods"
}

# --- meeting roles: admin (moderator) / user / guest, and the lobby ---
JITSI_PLUGIN_REL="prosody/prosody-plugins-custom"
ROLES_MODULE_FILE_REL="$JITSI_PLUGIN_REL/mod_muc_manager_roles.lua"
JITSI_ADMINS_REL="$JITSI_PLUGIN_REL/jitsi_admins.txt"     # one account per line; read live by Prosody
LOBBY_FLAG_REL="$JITSI_PLUGIN_REL/manager_lobby_on"       # present = lobby on in every room
OLD_LOBBY_MODULE_REL="$JITSI_PLUGIN_REL/mod_muc_lobby_autostart.lua"   # before V11.1: lobby from room creation
write_roles_module() {
  local f="$JITSI_CFG_DIR/$ROLES_MODULE_FILE_REL"
  mkdir -p "$(dirname "$f")"
  cat > "$f" <<'EOF'
-- mod_muc_manager_roles.lua  (installed by jitsi-wg-manager)
-- Who is who in every meeting:
--   admin : an account listed in jitsi_admins.txt -> moderator, never waits in the lobby
--   user  : any other account                     -> joins without the lobby, not a moderator
--   guest : no account                            -> waits in the lobby (when it is on)
-- A browser that logs in keeps joining rooms on its anonymous guest connection; only Jicofo knows
-- who logged in, and it says so in its reply to that connection (identity='name@domain').
-- That reply, sent by the focus component, is the only source trusted here.
-- No jitsi_admins.txt at all = every account is an admin (the behaviour before this module).
local jid = require 'util.jid';
local util = module:require 'util';
local is_healthcheck_room = util.is_healthcheck_room;
local is_admin = util.is_admin;

local main_domain = module:get_option_string('muc_mapper_domain_base') or module.host:match('^[^.]+%.(.+)$');
local guest_domain = 'guest.' .. main_domain;
local focus_bare = 'focus@auth.' .. main_domain;
local focus_component = 'focus.' .. main_domain;
local dir = '/prosody-plugins-custom/';
local admins_file, lobby_flag = dir .. 'jitsi_admins.txt', dir .. 'manager_lobby_on';

local identities = {};   -- guest bare JID -> account bare JID, as told by Jicofo

local function file_exists(p) local f = io.open(p, 'r'); if f then f:close(); return true; end return false; end
local function admins()
    local f = io.open(admins_file, 'r');
    if not f then return nil; end            -- no list: every account counts as admin
    local set = {};
    for line in f:lines() do
        local u = line:match('^%s*([^%s#]+)');
        if u then set[u:lower()] = true; end
    end
    f:close();
    return set;
end
local function account_of(bare)
    local _, host = jid.split(bare);
    if host == main_domain then return bare; end     -- logged in directly on the account domain
    return identities[bare];
end
local function role_of(bare)
    local acct = account_of(bare);
    if not acct then return 'guest'; end
    local node, host = jid.split(acct);
    if host ~= main_domain or not node then return 'guest'; end
    local set = admins();
    if set == nil or set[node:lower()] then return 'admin'; end
    return 'user';
end

-- learn which account a guest connection belongs to, from Jicofo's conference replies
util.process_host_module(guest_domain, function(host_module)
    host_module:hook('iq/full', function(event)
        local st = event.stanza;
        if st.attr.type ~= 'result' then return; end
        local from = st.attr.from;
        if from ~= focus_component and jid.bare(from or '') ~= focus_bare then return; end
        local c = st:get_child('conference', 'http://jitsi.org/protocol/focus');
        local ident = c and c.attr.identity;
        if ident and ident ~= '' then
            identities[jid.bare(st.attr.to)] = jid.bare(ident);
        end
    end, 1000);
    host_module:hook('resource-unbind', function(event)
        local s = event.session;
        if s and s.username then identities[s.username .. '@' .. s.host] = nil; end
    end);
end);

-- admins and users skip the lobby; admins become moderators
module:hook('muc-occupant-pre-join', function(event)
    local room, occupant = event.room, event.occupant;
    if is_healthcheck_room(room.jid) or is_admin(occupant.bare_jid) then return; end
    local r = role_of(occupant.bare_jid);
    if r == 'guest' then return; end
    local want = (r == 'admin') and 'owner' or 'member';
    if room:get_affiliation(occupant.bare_jid) ~= want then
        room:set_affiliation(true, occupant.bare_jid, want);
    end
    -- Prosody chose this occupant's role before this hook ran: give the one matching the new affiliation
    occupant.role = room:get_default_role(want) or 'participant';
end, 1);   -- before the lobby check (-4) and core members-only (-5)

-- Jicofo makes every logged-in account a moderator: allow that only for admins
module:hook('muc-pre-set-affiliation', function(event)
    if event.affiliation ~= 'owner' or event.actor == true then return; end
    if jid.bare(tostring(event.actor or '')) ~= focus_bare then return; end   -- people granting moderator by hand: allowed
    if role_of(event.jid) ~= 'admin' then
        module:log('info', 'Not making %s a moderator: not an admin account', tostring(event.jid));
        event.allowed = false;
    end
end);

-- lobby on (when enabled): switched on once a logged-in person is in the room, never in an empty room
module:hook('muc-occupant-joined', function(event)
    local room, occupant = event.room, event.occupant;
    if is_healthcheck_room(room.jid) or room._data.lobbyroom or not file_exists(lobby_flag) then return; end
    if role_of(occupant.bare_jid) == 'guest' then return; end
    prosody.events.fire_event('create-lobby-room', { room = room });
end);
EOF
  chmod a+r "$f"
}
ensure_roles_module() { # module file + module list; replaces the pre-V11.1 lobby module (it locked hosts out)
  write_roles_module
  muc_mod_set add muc_manager_roles
  if [[ ",$(muc_mods_get)," == *",muc_lobby_autostart,"* ]]; then
    muc_mod_set del muc_lobby_autostart
    rm -f "$JITSI_CFG_DIR/$OLD_LOBBY_MODULE_REL"
  fi
  if [[ "$(jitsi_env ENABLE_LOBBY)" == 1 ]]; then lobby_flag_set yes; else lobby_flag_set no; fi
}
jitsi_roles_upgrade_offer() { # older installs: the old lobby module locked hosts out — offer the fix at start
  is_jitsi_installed || return 0
  [[ ",$(muc_mods_get)," == *",muc_manager_roles,"* ]] && return 0
  hdr "Jitsi Meet update: meeting roles"
  warn "This Jitsi Meet uses an older lobby module that can keep the host in the lobby."
  note "The update lets logged-in admins in as moderators, adds admin / regular-user accounts,"
  note "and switches the lobby on only once a logged-in person is in the room."
  if is_jitsi_running; then
    warn "Applying restarts Jitsi Meet — an ACTIVE meeting will briefly disconnect."
    local ok; ask_yn ok "Apply the update now?" "yes"
    [[ "$ok" == yes ]] || { note "Not applied — it is offered again next time, and applied on any Jitsi start."; pause; return 0; }
    if jitsi_start_verified; then log "Meeting roles updated and Jitsi Meet verified."; audit "JITSI roles-module upgrade"
    else warn "The update is saved, but Jitsi Meet did not come back fully — see the messages above."; fi
  else
    ensure_roles_module; log "Meeting roles update saved — it applies when Jitsi Meet starts."
  fi
  pause
}
lobby_flag_set() { # lobby_flag_set yes|no
  local f="$JITSI_CFG_DIR/$LOBBY_FLAG_REL"
  if [[ "$1" == yes ]]; then mkdir -p "$(dirname "$f")"; : > "$f"; chmod a+r "$f"; else rm -f "$f"; fi
}
jitsi_admins_file() { echo "$JITSI_CFG_DIR/$JITSI_ADMINS_REL"; }
jitsi_admins() { # admin accounts, one per line (no file = every account is an admin)
  local f; f=$(jitsi_admins_file)
  [[ -f "$f" ]] || return 0
  awk '!/^[[:space:]]*#/ && NF { print tolower($1) }' "$f" | sort -u
}
jitsi_is_admin() { [[ ! -f "$(jitsi_admins_file)" ]] || jitsi_admins | grep -qx -- "${1,,}"; }
jitsi_admin_set() { # jitsi_admin_set USER yes|no
  local f tmp u=${1,,}; f=$(jitsi_admins_file)
  mkdir -p "$(dirname "$f")"
  tmp=$(mktemp)
  { echo "# Jitsi Meet admins (moderators), one account per line — managed by jitsi-wg-manager"
    jitsi_admins | grep -vx -- "$u" || true
    [[ "$2" == yes ]] && echo "$u"
  } > "$tmp"
  install -m 644 "$tmp" "$f"; rm -f "$tmp"
}
jitsi_admins_seed() { # first use of admin rights on an older install: keep today's moderators as admins
  local f u; f=$(jitsi_admins_file)
  [[ -f "$f" ]] && return 0
  mapfile -t _seed < <(jitsi_users)
  [[ ${#_seed[@]} -gt 0 ]] || return 1
  for u in "${_seed[@]}"; do jitsi_admin_set "$u" yes; done
  note "Admin rights are new: all ${#_seed[@]} existing account(s) were moderators, so they are listed as admins."
  note "Use 'Admin rights' below to turn any of them into a regular user."
}

apply_lobby() { # $1 = yes|no  (lobby in every room once a logged-in person is in it)
  local env="$JITSI_BASE_DIR/current/.env"
  set_env_of "$env" ENABLE_LOBBY "$([[ "$1" == yes ]] && echo 1 || echo 0)"
  ensure_roles_module
}

set_env_of() { sed -i "/^#\{0,1\}${2}=/d" "$1"; printf '%s=%s\n' "$2" "$3" >> "$1"; }

apply_name_control() { # $1 = yes|no  (requireDisplayName + unique-name module)
  local cc="$JITSI_CFG_DIR/web/custom-config.js"
  mkdir -p "$(dirname "$cc")"; touch "$cc"
  sed -i '/requireDisplayName/d' "$cc"
  if [[ "$1" == "yes" ]]; then
    echo 'config.requireDisplayName = true;   // name control: no anonymous participants' >> "$cc"
    write_name_module
    muc_mod_set add muc_unique_names
  else
    rm -f "$JITSI_CFG_DIR/$NAME_MODULE_FILE_REL"
    muc_mod_set del muc_unique_names
  fi
}

jitsi_meeting_settings() {
  local env="$JITSI_BASE_DIR/current/.env" g l n
  g=$([[ "$(grep -m1 '^ENABLE_GUESTS=' "$env" | cut -d= -f2)" == "1" ]] && echo yes || echo no)
  l=$([[ "$(grep -m1 '^ENABLE_LOBBY='  "$env" | cut -d= -f2)" == "1" ]] && echo yes || echo no)
  n=$(grep -q 'requireDisplayName = true' "$JITSI_CFG_DIR/web/custom-config.js" 2>/dev/null && echo yes || echo no)
  hdr "Meeting settings  (current: guests=$g  lobby=$l  name-control=$n)"
  note "Guests: join rooms a logged-in person opened, without an account."
  ask_yn g "Allow guests to JOIN existing rooms?" "$g"
  note "Lobby: ON in every room once a logged-in person is in it — guests knock and an admin admits them."
  ask_yn l "Enable lobby feature?" "$l"
  note "Name control: everyone (incl. guests) MUST enter a display name, and a name"
  note "already in use in that meeting is REJECTED (no duplicates, no anonymous users)."
  ask_yn n "Enable name control?" "$n"
  echo
  warn "Applying restarts the containers — an ACTIVE meeting will briefly disconnect."
  local ok; ask_yn ok "Apply now (guests=$g lobby=$l name-control=$n)?" "yes"
  [[ "$ok" == "yes" ]] || return 0
  set_env_of "$env" ENABLE_GUESTS "$([[ $g == yes ]] && echo 1 || echo 0)"
  apply_lobby "$l"
  apply_name_control "$n"
  if is_jitsi_running; then   # restart, then the same checks as Start (backend, HTTPS, certificate)
    gate_reset
    if ! compose_at "$JITSI_BASE_DIR/current" down; then
      install_stop "Meeting settings" "stopping Jitsi Meet" "Settings are saved; restart Jitsi Meet from its menu."; return 0
    fi
    if ! jitsi_start_verified; then
      install_stop "Meeting settings" "restarting Jitsi Meet with the new settings" "Settings are saved; fix the cause above, then use Jitsi Meet → Start."; return 0
    fi
    gate_summary "Meeting settings"
  else
    note "Jitsi Meet is stopped — settings are saved and apply on its next start."
  fi
  audit "JITSI meeting-settings guests=$g lobby=$l name_control=$n"
  log "Meeting settings applied."
}

jitsi_prepare_dirs() { # host folders for Jitsi's containers, which run as an unprivileged user (uid 1000)
  local d
  mkdir -p "$JITSI_CFG_DIR"/{web,prosody/config,prosody/prosody-plugins-custom,jicofo,jvb,jigasi,jibri} \
           "$JITSI_CFG_DIR"/storage/{web,prosody,transcripts}
  # written by the containers: TLS keys + Let's Encrypt account (storage/web), accounts (storage/prosody)
  chown -R 1000:1000 "$JITSI_CFG_DIR/storage"
  chmod 700 "$JITSI_CFG_DIR/storage/web" "$JITSI_CFG_DIR/storage/prosody"
  # only read by the containers: the manager's own files must be readable whatever root's umask is
  for d in "" web prosody prosody/config prosody/prosody-plugins-custom jicofo jvb jigasi jibri; do
    chmod a+rx "$JITSI_CFG_DIR/$d"; done
  for d in "$JITSI_CFG_DIR/web/custom-config.js" "$JITSI_CFG_DIR"/prosody/prosody-plugins-custom/*; do
    if [[ -f "$d" ]]; then chmod a+r "$d"; fi; done
}
jitsi_domain() { jitsi_env PUBLIC_URL | sed -E 's|^https://||; s|[:/].*$||'; }
jitsi_tls()    { [[ "$(jitsi_env MANAGER_TLS)" == selfsigned ]] && echo selfsigned || echo letsencrypt; }
jitsi_edge_config() { # jitsi_edge_config DOMAIN yes|no -> web front served by the shared proxy (yes = Let's Encrypt)
  local e="$JITSI_BASE_DIR/current/.env" o="$JITSI_BASE_DIR/current/$JITSI_EDGE_OVERRIDE" resolver=""
  set_env_of "$e" PUBLIC_URL "https://$1"
  set_env_of "$e" HTTP_PORT "127.0.0.1:8000"     # local only: the public reaches Jitsi through the proxy
  set_env_of "$e" HTTPS_PORT "127.0.0.1:8443"
  set_env_of "$e" ENABLE_LETSENCRYPT 0           # the proxy obtains and renews the certificate
  set_env_of "$e" ENABLE_HTTP_REDIRECT 0         # the proxy redirects http -> https
  set_env_of "$e" MANAGER_TLS "$([[ $2 == yes ]] && echo letsencrypt || echo selfsigned)"
  set_env_of "$e" COMPOSE_FILE "docker-compose.yml:$JITSI_EDGE_OVERRIDE"
  [[ $2 == yes ]] && resolver=$'\n      - "traefik.http.routers.jitsi.tls.certresolver=http"'
  cat > "$o" <<YML
# Jitsi Meet behind the shared web proxy — generated by jitsi-wg-manager. Do not edit.
services:
  web:
    networks:
      $EDGE_NET: {}
    labels:
      - "traefik.enable=true"
      - "traefik.docker.network=$EDGE_NET"
      - "traefik.http.routers.jitsi.entrypoints=https"
      - "traefik.http.routers.jitsi.rule=Host(\`$1\`)"
      - "traefik.http.routers.jitsi.tls=true"$resolver
      - "traefik.http.routers.jitsi.service=jitsi"
      - "traefik.http.services.jitsi.loadbalancer.server.port=8000"
networks:
  $EDGE_NET:
    name: $EDGE_NET
    external: true
YML
}
jitsi_up() { jitsi_prepare_dirs; ensure_roles_module; edge_apply || return 1; compose_at "$JITSI_BASE_DIR/current" up -d; }

#=== Install gates: each step is verified before the next one starts ===========
jdc() { (cd "$JITSI_BASE_DIR/current" && docker compose "$@" </dev/null); }   # quiet compose helper
dns_lookup() { # dns_lookup NAME A|AAAA -> one address per line (public resolver when dig exists)
  if command -v dig >/dev/null; then
    dig +short +time=3 +tries=2 "$2" "$1" @1.1.1.1 2>/dev/null | grep -E '^[0-9a-fA-F.:]+$' || true
  elif [[ "$2" == A ]]; then
    getent ahostsv4 "$1" 2>/dev/null | awk '{print $1}' | sort -u || true
  else
    getent ahostsv6 "$1" 2>/dev/null | awk '{print $1}' | grep ':' | grep -v '^::ffff:' | sort -u || true
  fi
}
public_ipv4() { curl -fsSL -4 --max-time 10 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}'; }
gate_dns() { # gate_dns DOMAIN PUBLIC_IPV4 -> 0 when Let's Encrypt can reach this server by name
  local d=$1 ip4=$2 a aaaa ip6 bad=0
  a=$(dns_lookup "$d" A); aaaa=$(dns_lookup "$d" AAAA)
  if [[ -z "$a" ]]; then
    warn "DNS: $d has no A record (IPv4) — Let's Encrypt cannot find this server."; bad=1
  elif ! grep -qx "$ip4" <<<"$a"; then
    warn "DNS: $d points to ${a//$'\n'/ }, but this server is $ip4."; bad=1
  elif [[ $(wc -l <<<"$a") -gt 1 ]]; then
    warn "DNS: $d has several A records (${a//$'\n'/ }) — validation may hit another server."; bad=1
  fi
  if [[ -n "$aaaa" ]]; then   # Let's Encrypt prefers IPv6: a stale AAAA record fails validation
    ip6=$(curl -fsS -6 --max-time 5 https://api64.ipify.org 2>/dev/null || true)
    [[ "$ip6" == *:* ]] || ip6=""   # no usable public IPv6 on this server
    if [[ -z "$ip6" ]] || ! grep -qix "$ip6" <<<"$aaaa"; then
      warn "DNS: $d has an IPv6 (AAAA) record ${aaaa//$'\n'/ } that is not this server${ip6:+ ($ip6)}."
      note "Let's Encrypt tries IPv6 first — delete that AAAA record or point it to this server."; bad=1
    fi
  fi
  if [[ $bad -eq 0 ]]; then gate_pass "DNS $d" "points to this server ($ip4)"
  else gate_fail "DNS $d" "not ready for Let's Encrypt (see above)"; fi
  return $bad
}
gate_dns_interactive() { # gate_dns_interactive PUBLIC_IPV4 ALT_LABEL DOMAIN... -> 0 DNS ready | 1 cancel | 2 ALT chosen
  local ip4=$1 alt=$2 d bad dr; shift 2   # ALT_LABEL "" = no alternative offered
  # no "continue anyway": the install only goes on once DNS really points here
  while true; do
    bad=0; for d in "$@"; do gate_dns "$d" "$ip4" || bad=1; done
    [[ $bad -eq 0 ]] && return 0
    note "Fix the DNS record(s) at your DNS provider (changes can take minutes to propagate), then check again."
    if [[ -n "$alt" ]]; then
      choose dr "DNS is not ready for Let's Encrypt — what now?" "Cancel — nothing was changed" "Check DNS again" "$alt"
    else
      choose dr "DNS is not ready for Let's Encrypt — what now?" "Cancel — nothing was changed" "Check DNS again"
    fi
    case $dr in
      1) continue ;;
      2) for d in "$@"; do [[ "$(gate_status "DNS $d")" == FAIL ]] && gate_warn "DNS $d" "skipped — self-signed certificate chosen"; done
         return 2 ;;
      *) gate_summary "DNS check (cancelled)"; return 1 ;;
    esac
  done
}
gate_docker() { # Docker Engine running + compose plugin present (installs the plugin if missing)
  if ! docker info >/dev/null 2>&1; then
    systemctl enable --now docker >/dev/null 2>&1 || true
    docker info >/dev/null 2>&1 || { warn "Docker Engine is not running (systemctl status docker)."
      gate_fail "Docker Engine" "not running"; return 1; }
  fi
  if ! docker compose version >/dev/null 2>&1; then
    log "Docker Compose plugin missing — installing it."
    DEBIAN_FRONTEND=noninteractive apt-get install -y docker-compose-plugin >/dev/null 2>&1 \
      || DEBIAN_FRONTEND=noninteractive apt-get install -y docker-compose-v2 >/dev/null 2>&1 || true
    docker compose version >/dev/null 2>&1 || { warn "'docker compose' is not available — install docker-compose-plugin."
      gate_fail "Docker Engine" "the compose plugin is missing"; return 1; }
  fi
  gate_pass "Docker Engine" "$(docker --version | cut -d, -f1), compose $(docker compose version --short 2>/dev/null)"
}
domain_in_use() { # domain_in_use DOMAIN -> prints the app already using that domain on this server
  if is_jitsi_installed && [[ "$(jitsi_domain)" == "$1" ]]; then echo "Jitsi Meet"; return 0; fi
  if is_oc_installed && [[ "$(oc_env OCIS_DOMAIN)" == "$1" ]]; then echo "ownCloud"; return 0; fi
  if is_oc_installed && [[ -n "$(oc_env COLLABORA)" && "$(oc_env COLLABORA_DOMAIN)" == "$1" ]]; then echo "Collabora"; return 0; fi
  if is_oc_installed && [[ -n "$(oc_env KEYCLOAK)" && "$(oc_env KEYCLOAK_DOMAIN)" == "$1" ]]; then echo "ownCloud login (Keycloak)"; return 0; fi
  return 1
}
install_stop() { # install_stop "Component" "step" ["hint"] -> clear message; nothing after the failed step runs
  local last="" lst lname ldet
  (( ${#GATE_LOG[@]} )) && last=${GATE_LOG[${#GATE_LOG[@]}-1]}
  if [[ "$last" == FAIL\|* ]]; then   # the failed check is already listed: mark the stop on its own line
    IFS='|' read -r lst lname ldet <<<"$last"
    GATE_LOG[${#GATE_LOG[@]}-1]="FAIL|$lname|$ldet — the job stopped here"
  else gate_fail "$2" "failed — the job stopped here"; fi
  gate_summary "$1 (stopped)"
  warn "$1 stopped at step: $2. Later steps were NOT run."
  [[ -n "${3:-}" ]] && note "$3"
  audit "INSTALL $1 STOPPED at: $2"
  pause
}
jitsi_install_stop() {
  install_stop "Jitsi Meet" "$1" "Configuration is kept in $JITSI_BASE_DIR/current — fix the cause, then use Jitsi Meet → Start, or uninstall and run the wizard again."
}
jitsi_gate_config() { # the .env, proxy routing and privacy file the install just wrote are in place
  local e="$JITSI_BASE_DIR/current/.env" k bad=0
  for k in CONFIG PUBLIC_URL JVB_ADVERTISE_IPS ENABLE_AUTH; do
    [[ -n "$(env_get "$e" "$k")" ]] || { warn "Config: $k is missing in $e"; bad=1; }
  done
  [[ "$(env_get "$e" ENABLE_AUTH)" == 1 ]] || { warn "Config: authentication is not enabled"; bad=1; }
  [[ "$(env_get "$e" HTTP_PORT)" == 127.0.0.1:* ]] || { warn "Config: Jitsi's web port is not local-only"; bad=1; }
  [[ -s "$JITSI_BASE_DIR/current/$JITSI_EDGE_OVERRIDE" ]] || { warn "Config: shared-proxy routing file missing"; bad=1; }
  [[ -s "$JITSI_CFG_DIR/web/custom-config.js" ]] || { warn "Config: privacy preset (custom-config.js) missing"; bad=1; }
  [[ -s "$JITSI_CFG_DIR/$ROLES_MODULE_FILE_REL" && ",$(muc_mods_get)," == *",muc_manager_roles,"* ]] \
    || { warn "Config: meeting-roles module (admins / users / guests) missing"; bad=1; }
  jitsi_admins | grep -q . || { warn "Config: no admin account listed in $(jitsi_admins_file)"; bad=1; }
  if ! jdc config --quiet 2>/dev/null; then warn "Config: 'docker compose config' rejects the Jitsi configuration"; bad=1; fi
  if [[ $bad -eq 0 ]]; then gate_pass "Jitsi configuration" "settings, proxy routing, meeting roles, privacy preset, admin list"
  else gate_fail "Jitsi configuration" "see the messages above"; fi
  return $bad
}
jitsi_backend_ok() { # Prosody, Jicofo and the videobridge are connected (Jicofo sees a working bridge)
  jdc exec -T jicofo curl -fsS --max-time 5 http://localhost:8888/stats 2>/dev/null \
    | grep -q '"operational_bridge_count":[1-9]'
}
jitsi_wait_ready() { # jitsi_wait_ready SINCE [SECONDS] -> 0 ready | 1 not ready in time | 2 certificate failed
  local since=$1 max=${2:-240} t=0 be=no web=no st d tls kind="self-signed certificate"
  d=$(jitsi_domain); tls=$(jitsi_tls)
  [[ $tls == letsencrypt ]] && kind="Let's Encrypt certificate"
  while (( t < max )); do
    if [[ $tls == letsencrypt ]] && edge_le_failed "$d" "$since"; then
      gate_fail "Certificate $d" "Let's Encrypt refused (reason below)"; return 2; fi
    if [[ $be != yes ]] && jitsi_backend_ok; then
      be=yes; gate_pass "Jitsi backend" "Prosody, Jicofo and the videobridge are connected"; fi
    if [[ $web != yes ]] && edge_https_ok "$d" "$tls"; then
      web=yes; gate_pass "Jitsi HTTPS" "https://$d answers through the shared proxy ($kind)"; fi
    if [[ $be == yes && $web == yes ]]; then
      if [[ $tls == letsencrypt ]]; then gate_pass "Certificate $d" "Let's Encrypt, trusted"
      else gate_warn "Certificate $d" "self-signed — browsers show a warning"; fi
      return 0
    fi
    ui_wait 5 "Waiting for Jitsi to be ready (backend=$be https=$web)"; t=$(( t + 5 ))
  done
  st=$(jdc ps -a --format '   {{.Service}}: {{.State}} {{.Status}}' 2>/dev/null || true)
  warn "Jitsi Meet was not ready after ${max}s (backend=$be https=$web)."
  [[ $be == yes ]] || gate_fail "Jitsi backend" "Prosody, Jicofo or the videobridge not connected after ${max}s"
  [[ $web == yes ]] || gate_fail "Jitsi HTTPS" "https://$d did not answer through the proxy after ${max}s"
  [[ -n "$st" ]] && echo "$st"
  note "Logs: cd $JITSI_BASE_DIR/current && docker compose logs --tail=50 web prosody jicofo jvb ; docker logs $EDGE_CTR"
  return 1
}
jitsi_start_verified() { # start (or restart) the stack, then gate on readiness; handles a failed certificate
  local since r rc
  while true; do
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
    jitsi_up || { warn "Jitsi Meet could not be started (details above)."; return 1; }
    jitsi_wait_ready "$since" && return 0
    rc=$?
    [[ $rc -eq 2 ]] || return 1
    edge_le_diagnose "$(jitsi_domain)" "$since" "$(jitsi_env JVB_ADVERTISE_IPS)"
    choose r "Certificate request failed — what now?" "Stop here (Jitsi keeps running; browsers warn until a certificate exists)" \
      "Retry the certificate request (after fixing the cause above)" \
      "Use a self-signed certificate instead (browser warning, testing only)"
    case $r in
      1) edge_retry_cert; continue ;;
      2) jitsi_edge_config "$(jitsi_domain)" no; log "Switched to a self-signed certificate."; continue ;;
      *) return 1 ;;
    esac
  done
}

jitsi_install() {
  local JITSI_DOMAIN="" LE_EMAIL="" ENABLE_LETSENCRYPT="yes" TZONE="UTC"
  local ADMIN_USER="admin" ADMIN_PASS="" ENABLE_GUESTS="yes" ENABLE_LOBBY="yes"
  local NAMECTL="yes" ERASE="yes"
  while true; do
    hdr "Jitsi Meet installation wizard"
    note "Q1 — Public web address. DNS must already point to this server for Let's Encrypt."
    while true; do
      prompt_fqdn JITSI_DOMAIN "Jitsi domain (FQDN)"
      local used; used=$(domain_in_use "$JITSI_DOMAIN" || true)
      [[ -z "$used" || "$used" == "Jitsi Meet" ]] && break
      echo "    $JITSI_DOMAIN is already used by $used on this server — each web app needs its own domain."
      JITSI_DOMAIN=""
    done
    note "Q2 — Let's Encrypt = trusted HTTPS. 'No' = self-signed certificate (browser warning, testing only)."
    note "     Either way Jitsi is served on 443 by the shared web proxy, next to ownCloud if installed."
    ask_yn ENABLE_LETSENCRYPT "Use Let's Encrypt TLS?" "$ENABLE_LETSENCRYPT"
    [[ "$ENABLE_LETSENCRYPT" == "yes" ]] && prompt_email LE_EMAIL "Email for certificate notices"
    note "Q3 — Timezone for logs/timestamps (e.g. Europe/London, America/New_York, UTC)."
    prompt_str TZONE "Timezone" "$TZONE"
    note "Q4 — Meeting admin account (secure domain: only registered users can CREATE rooms)."
    prompt_username ADMIN_USER "Admin username" "$ADMIN_USER"
    prompt_password; ADMIN_PASS="$PASS_RESULT"
    note "Q5 — Guests join rooms already opened by an admin, without an account."
    ask_yn ENABLE_GUESTS "Allow guests to JOIN existing rooms?" "$ENABLE_GUESTS"
    note "Q6 — Lobby: automatically ON in EVERY room — guests knock and wait until admitted."
    ask_yn ENABLE_LOBBY "Enable lobby?" "$ENABLE_LOBBY"
    note "Q7 — Name control: every participant MUST enter a display name; duplicate names"
    note "     in the same meeting are rejected. Recommended with guests enabled."
    ask_yn NAMECTL "Enable name control (required + unique names)?" "$NAMECTL"
    note "Q8 — Session-erase: every 30 min, if NO meeting is active, session logs & metadata"
    note "     (room names, attendee IPs/names) are wiped. Meetings never disturbed."
    ask_yn ERASE "Enable 30-min idle session-erase?" "$ERASE"

    echo
    cat <<EOF
  ┌─ Review ─────────────────────────────────────────────────────────
  │ Domain        : $JITSI_DOMAIN  (Let's Encrypt: $ENABLE_LETSENCRYPT)
  │ Timezone      : $TZONE
  │ Admin user    : $ADMIN_USER (password: $([[ -n "$ADMIN_PASS" ]] && echo user-set || echo auto-generate))
  │ Guests / Lobby: $ENABLE_GUESTS / $ENABLE_LOBBY
  │ Name control  : $NAMECTL (required + unique display names)
  │ Session-erase : $ERASE (every 30 min when idle)
  │ Privacy preset: 3rd-party requests OFF, recording OFF, transcription OFF,
  │                 pre-join page ON, HTTPS redirect + HSTS ON
  └──────────────────────────────────────────────────────────────────
EOF
    local r; choose r "Confirm:" "Cancel — back to menu" "Proceed with installation" "Edit answers"
    case $r in 1) break;; 2) continue;; 0) return 0;; esac
  done
  local pub_ip; pub_ip=$(public_ipv4)
  gate_reset
  ui_step 1 6 "Pre-checks (DNS for Let's Encrypt, ports 80/443)"
  if [[ "$ENABLE_LETSENCRYPT" == "yes" ]]; then
    local gd=0; gate_dns_interactive "$pub_ip" "Use a self-signed certificate instead (testing only)" "$JITSI_DOMAIN" || gd=$?
    case $gd in
      1) log "Cancelled — nothing changed."; pause; return 0 ;;
      2) ENABLE_LETSENCRYPT="no" ;;
    esac
  fi
  local owner; owner=$(web_port_owner)
  if [[ "$owner" == other:* ]]; then
    warn "Ports 80/443 are used by $(pretty_owner "$owner"), which this tool does not manage."
    note "Stop or reconfigure that software, then run the wizard again. Nothing was changed."; pause; return 0
  fi
  ui_step 2 6 "Docker Engine"
  ensure_docker || warn "Docker setup reported an error — verifying..."
  gate_docker || { jitsi_install_stop "Docker Engine"; return 0; }
  hdr "Deploying Jitsi Meet"
  ui_step 3 6 "Downloading the latest Jitsi Meet release"
  local tag
  tag=$(curl -fsSL https://api.github.com/repos/jitsi/docker-jitsi-meet/releases/latest \
        2>/dev/null | grep -oP '"tag_name":\s*"\K[^"]+' || true)
  tag=${tag:-$JITSI_FALLBACK_TAG}
  log "Jitsi release: $tag"
  mkdir -p "$JITSI_BASE_DIR"; cd "$JITSI_BASE_DIR"
  if [[ ! -f "docker-jitsi-meet-$tag/env.example" ]]; then   # missing or left incomplete by an earlier failure
    local tgz; tgz=$(mktemp); rm -rf "docker-jitsi-meet-$tag"
    if ! curl -fsSL "https://github.com/jitsi/docker-jitsi-meet/archive/refs/tags/${tag}.tar.gz" -o "$tgz" \
       || ! tar xzf "$tgz" || [[ ! -f "docker-jitsi-meet-$tag/env.example" ]]; then
      rm -rf "$tgz" "docker-jitsi-meet-$tag"
      warn "Download of Jitsi $tag failed — check internet access to github.com. Nothing installed."
      pause; return 0
    fi
    rm -f "$tgz"
  fi
  ln -sfn "docker-jitsi-meet-$tag" current
  cd current
  cp env.example .env; ./gen-passwords.sh

  set_env() { set_env_of .env "$1" "$2"; }
  set_env CONFIG "$JITSI_CFG_DIR"
  set_env TZ "$TZONE"
  set_env JVB_ADVERTISE_IPS "$pub_ip"
  set_env JVB_PORT "10000"
  jitsi_edge_config "$JITSI_DOMAIN" "$ENABLE_LETSENCRYPT"   # PUBLIC_URL, local-only ports, proxy routing
  [[ "$ENABLE_LETSENCRYPT" == "yes" ]] && edge_set_email "$LE_EMAIL"
  set_env ENABLE_AUTH 1; set_env AUTH_TYPE internal
  set_env ENABLE_GUESTS "$([[ $ENABLE_GUESTS == yes ]] && echo 1 || echo 0)"
  set_env ENABLE_RECORDING 0
  set_env ENABLE_TRANSCRIPTIONS 0
  set_env ENABLE_HSTS 1

  ui_step 4 6 "Applying privacy preset, lobby and name control"
  jitsi_prepare_dirs
  # Privacy/security overrides appended to web config
  cat > "$JITSI_CFG_DIR/web/custom-config.js" <<'EOF'
// Added by jitsi-wg-manager — privacy hardening
config.disableThirdPartyRequests = true;      // no gravatar/external requests
config.analytics = config.analytics || {};
config.analytics.disabled = true;             // no analytics
config.prejoinConfig = { enabled: true };     // pre-join device check page
config.enableInsecureRoomNameWarning = true;  // warn on guessable room names
config.localRecording = { disable: true };    // block local recording
EOF
  apply_name_control "$NAMECTL"
  apply_lobby "$ENABLE_LOBBY"
  ADMIN_USER=${ADMIN_USER,,}   # Prosody stores accounts lowercased
  jitsi_admin_set "$ADMIN_USER" yes   # the wizard's account is the first admin (moderator)

  jitsi_gate_config || { jitsi_install_stop "configuration"; return 0; }
  fw_sync || { jitsi_install_stop "firewall rules"; return 0; }

  ui_step 5 6 "Starting the containers and verifying TLS certificate + backend"
  [[ "$ENABLE_LETSENCRYPT" == "yes" ]] && note "Let's Encrypt is requested now — this usually takes under a minute."
  jitsi_start_verified || { jitsi_install_stop "starting Jitsi / TLS certificate"; return 0; }
  # the certificate step may have switched to self-signed: report what is really configured
  [[ "$(jitsi_tls)" == letsencrypt ]] && ENABLE_LETSENCRYPT="yes" || ENABLE_LETSENCRYPT="no"

  ui_step 6 6 "Creating the admin account"
  [[ -n "$ADMIN_PASS" ]] || ADMIN_PASS=$(randpw)
  ADMIN_USER=${ADMIN_USER,,}   # Prosody stores accounts lowercased
  local i created="no"
  for i in $(seq 1 12); do
    if prosody_user create "$ADMIN_USER" "$ADMIN_PASS"; then created="yes"; break; fi
    ui_wait 5 "Waiting for Prosody (XMPP server) to accept accounts"
  done
  if [[ "$created" != yes ]] || ! jitsi_users | grep -qxE -- "${ADMIN_USER}[[:space:]]*"; then
    warn "The admin account '$ADMIN_USER' could not be created/verified in Prosody."
    note "Check: cd $JITSI_BASE_DIR/current && docker compose logs --tail=50 prosody"
    jitsi_install_stop "creating the admin account"; return 0
  fi
  gate_pass "Jitsi admin account" "'$ADMIN_USER' exists in Prosody and is a moderator"
  audit "JITSI installed tag=$tag domain=$JITSI_DOMAIN admin=$ADMIN_USER"

  # Session-erase engine (1d)
  if [[ "$ERASE" == "yes" ]]; then
    cat > "$WIPE_SCRIPT" <<'EOF'
#!/bin/bash
# jitsi-privacy-wipe: erase session logs/metadata when no conference is active
set -u
JITSI_DIR="/opt/jitsi/current"
[ -f "$JITSI_DIR/.env" ] || exit 0
PORT=$(grep -m1 '^JVB_PORT=' "$JITSI_DIR/.env" | cut -d= -f2); PORT=${PORT:-10000}
# Live media check: any packet on the JVB port within 3s = active meeting -> skip
if timeout 3 tcpdump -ni any -c 1 "udp port $PORT" >/dev/null 2>&1; then exit 0; fi
cd "$JITSI_DIR" || exit 0
for id in $(docker compose ps -q 2>/dev/null); do
  lp=$(docker inspect --format '{{.LogPath}}' "$id" 2>/dev/null)
  [ -n "$lp" ] && [ -f "$lp" ] && truncate -s 0 "$lp"
done
rm -rf /opt/jitsi/.jitsi-meet-cfg/storage/transcripts/* /opt/jitsi/.jitsi-meet-cfg/transcripts/* 2>/dev/null
logger -t jitsi-privacy-wipe "Idle wipe completed (accounts preserved)"
EOF
    chmod 700 "$WIPE_SCRIPT"
    cat >/etc/systemd/system/jitsi-privacy-wipe.service <<EOF
[Unit]
Description=Erase Jitsi session logs & metadata when idle
[Service]
Type=oneshot
ExecStart=$WIPE_SCRIPT
EOF
    cat >/etc/systemd/system/jitsi-privacy-wipe.timer <<'EOF'
[Unit]
Description=Run Jitsi privacy wipe every 30 minutes
[Timer]
OnBootSec=5min
OnUnitActiveSec=30min
[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now jitsi-privacy-wipe.timer || true
    if ! systemctl is-active --quiet jitsi-privacy-wipe.timer; then
      warn "The session-erase timer did not start (systemctl status jitsi-privacy-wipe.timer)."
      jitsi_install_stop "session-erase timer"; return 0
    fi
    gate_pass "Session-erase timer" "active (every 30 min when idle; accounts kept)"
  fi

  local url="https://$JITSI_DOMAIN"
  [[ "$ENABLE_LETSENCRYPT" == "no" ]] && url="https://$JITSI_DOMAIN (self-signed certificate — browser warning)"
  gate_summary "Jitsi Meet install"
  save_report "jitsi-install" <<EOF
=========================================================
 JITSI MEET — INSTALLATION REPORT   $(date '+%F %H:%M %Z')
=========================================================
 URL             : $url
 Version         : $tag
 Install dir     : $JITSI_BASE_DIR/current   (.env inside)
 Runtime config  : $JITSI_CFG_DIR
 Admin account   : $ADMIN_USER / $ADMIN_PASS   <-- SAVE NOW
 Account created : yes (verified in Prosody) — admin: moderator in every meeting
 More accounts   : Jitsi Meet → Users & admins (each one admin or regular user)
 Verified        : $([[ $ENABLE_LETSENCRYPT == yes ]] && echo "Let's Encrypt certificate · ")HTTPS answers · Prosody/Jicofo/videobridge connected
 Guests / Lobby  : $ENABLE_GUESTS / $ENABLE_LOBBY
 Name control   : $NAMECTL (required + unique display names)
 Privacy         : 3rd-party OFF, recording OFF, transcription OFF, prejoin ON
 Session-erase   : $ERASE (timer: jitsi-privacy-wipe, 30 min when idle)
 Containers      :
$(cd "$JITSI_BASE_DIR/current" && docker compose ps --format '   {{.Service}}: {{.Status}}' 2>/dev/null)
 Manage users    : Jitsi Meet → Users & admins
 Upgrade         : cd $JITSI_BASE_DIR/current && docker compose pull && docker compose up -d
 Validation      :
$(gate_summary_plain)
=========================================================
EOF
  pause
}

#=== Jitsi users & admins =======================================================
prosody_exec() { (cd "$JITSI_BASE_DIR/current" && docker compose exec -T prosody "$@" </dev/null); }  # </dev/null: never swallow the menu's stdin
prosody_cfg() { # live Prosody config inside the container (current releases generate it under /run)
  prosody_exec sh -c 'for f in /run/prosody/config/prosody.cfg.lua /config/prosody.cfg.lua; do
    if [ -f "$f" ]; then echo "$f"; exit 0; fi; done; exit 1' 2>/dev/null | tr -d '\r'
}
prosody_user() { # prosody_user create|password|delete USER [PASSWORD] -> 0 on success
  local cfg; cfg=$(prosody_cfg)
  [[ -n "$cfg" ]] || return 1
  case "$1" in
    create)   prosody_exec prosodyctl --config "$cfg" shell user create "$2@meet.jitsi" "$3" ;;
    password) prosody_exec prosodyctl --config "$cfg" shell user password "$2@meet.jitsi" "$3" ;;
    delete)   prosody_exec prosodyctl --config "$cfg" shell user delete "$2@meet.jitsi" ;;
    *)        return 1 ;;
  esac >/dev/null 2>&1
}
jitsi_users() { # accounts of meet.jitsi (data dir moved from /config/data to /var/lib/prosody/data)
  # Prosody stores each account as a percent-encoded file name ("john.doe" -> john%2edoe.dat): decode it
  local f
  while IFS= read -r f; do
    if [[ -n "$f" ]]; then printf '%b\n' "${f//%/\\x}"; fi
  done < <(prosody_exec sh -c 'ls /var/lib/prosody/data/meet%2ejitsi/accounts 2>/dev/null \
    || ls /config/data/meet%2ejitsi/accounts 2>/dev/null' | tr -d '\r' | sed 's/\.dat$//' || true) | sort
}

opt_jitsi_users() {
  if ! is_jitsi_running; then
    hdr "Jitsi users & admins"
    warn "Jitsi is not installed/running — install or start it from the Jitsi Meet menu first."
    pause; return 0
  fi
  jitsi_admins_seed || true
  while true; do
    hdr "Jitsi users & admins"
    note "Admin: moderator in every meeting (admits guests from the lobby, mutes, removes)."
    note "User : logs in and skips the lobby, but is not a moderator. Both can start meetings."
    local r; choose r "Users & admins:" "Back" \
      "Add user or admin" "List users" "Change password" "Remove user" "Admin rights (make admin / regular user)"
    case $r in
      1)
        local u="" ; prompt_username u "New username"; u=${u,,}   # Prosody stores accounts lowercased
        if jitsi_users | grep -x -- "$u" >/dev/null; then warn "User '$u' already exists."; continue; fi
        local mk="no"; ask_yn mk "Make '$u' an admin (moderator in every meeting)?" "no"
        prompt_password; local p="${PASS_RESULT:-$(randpw)}"
        if prosody_user create "$u" "$p"; then
          jitsi_admin_set "$u" "$mk"
          if [[ "$mk" == yes ]]; then log "Admin '$u' created — logs in as moderator."
          else log "User '$u' created — can log in and start meetings, without moderator rights."; fi
          [[ -z "$PASS_RESULT" ]] && log "Auto-generated password for '$u': $p   <-- SAVE NOW"
          audit "JITSI-USER add $u admin=$mk"
        else warn "Failed to create '$u' — is prosody healthy?"; fi
        ;;
      2)
        echo; echo "  Registered accounts:"
        local n=0 na=0 usr
        while IFS= read -r usr; do
          [[ -n "$usr" ]] || continue
          n=$((n+1))
          if jitsi_is_admin "$usr"; then na=$((na+1)); printf "    %d) %-24s admin\n" "$n" "$usr"
          else printf "    %d) %-24s user\n" "$n" "$usr"; fi
        done < <(jitsi_users)
        [[ $n -eq 0 ]] && echo "    (none)"
        echo "  Total: $n account(s), $na admin(s)"
        [[ $n -gt 0 && $na -eq 0 ]] && warn "No admin: nobody can admit guests or moderate meetings."
        ;;
      3|4|5)
        mapfile -t ulist < <(jitsi_users)
        [[ ${#ulist[@]} -eq 0 ]] && { warn "No users exist."; continue; }
        local action="reset password for" labels=() x
        [[ $r -eq 4 ]] && action="remove"
        [[ $r -eq 5 ]] && action="change admin rights of"
        for x in "${ulist[@]}"; do
          if jitsi_is_admin "$x"; then labels+=("$x  (admin)"); else labels+=("$x  (user)"); fi
        done
        local sel; choose sel "Select the account to $action:" "Back" "${labels[@]}"
        [[ $sel -eq 0 ]] && continue
        local u="${ulist[$((sel-1))]}"
        if [[ $r -eq 3 ]]; then
          prompt_password; local p="${PASS_RESULT:-$(randpw)}"
          if prosody_user password "$u" "$p"; then   # in place: the account is never deleted
            log "Password changed for '$u'."
            [[ -z "$PASS_RESULT" ]] && log "New auto-generated password: $p   <-- SAVE NOW"
            audit "JITSI-USER passwd $u"
          else warn "Password change failed for '$u'."; fi
        elif [[ $r -eq 5 ]]; then
          if jitsi_is_admin "$u"; then
            [[ $(jitsi_admins | grep -c .) -le 1 ]] && warn "'$u' is the LAST admin — afterwards nobody can admit guests or moderate."
            local ok; ask_yn ok "Make '$u' a regular user (no moderator rights)?" "no"
            [[ "$ok" == yes ]] || continue
            jitsi_admin_set "$u" no; log "'$u' is now a regular user (applies from the next meeting they join)."
            audit "JITSI-USER admin-off $u"
          else
            local ok; ask_yn ok "Make '$u' an admin (moderator in every meeting)?" "yes"
            [[ "$ok" == yes ]] || continue
            jitsi_admin_set "$u" yes; log "'$u' is now an admin (applies from the next meeting they join)."
            audit "JITSI-USER admin-on $u"
          fi
        else
          [[ ${#ulist[@]} -eq 1 ]] && warn "'$u' is the LAST account — removing it means nobody can start meetings!"
          if jitsi_is_admin "$u" && [[ $(jitsi_admins | grep -c .) -le 1 ]]; then
            warn "'$u' is the LAST admin — afterwards nobody can admit guests or moderate."; fi
          local ok; ask_yn ok "Really remove user '$u'?" "no"
          [[ "$ok" == "yes" ]] || continue
          if prosody_user delete "$u"; then
            jitsi_admin_set "$u" no
            log "User '$u' removed."; audit "JITSI-USER remove $u"
          else warn "Removal failed for '$u'."; fi
        fi
        ;;
      0) return 0;;
    esac
  done
}

#=== WireGuard VPN (embedded hwdsl2 installer) ==================================
wg_clients() { grep '^# BEGIN_PEER' "$WG_CONF" 2>/dev/null | awk '{print $3}' || true; }
wg_port()    { grep -m1 '^ListenPort' "$WG_CONF" 2>/dev/null | awk '{print $3}' || true; }
wg_client_dir() {
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then getent passwd "$SUDO_USER" | cut -d: -f6
  else echo /root; fi
}

vpn_gate() { # vpn_gate wireguard|openvpn -> service up, port listening, interface up, forwarding on, firewall rule
  local kind=$1 bad=0 unit port proto name gw f
  case $kind in
    wireguard) unit=wg-quick@wg0; port=$(wg_port); proto=udp; name=WireGuard; gw=10.7.0.1 ;;
    openvpn)   unit=openvpn-server@server; port=$(ovpn_port); proto=$(ovpn_proto); name=OpenVPN; gw=10.8.0.1 ;;
    *) return 1 ;;
  esac
  systemctl is-active --quiet "$unit" || { warn "$name: service $unit is not running (systemctl status $unit)."; bad=1; }
  if [[ $kind == wireguard ]]; then
    [[ "$(wg show wg0 listen-port 2>/dev/null)" == "$port" ]] || { warn "$name: not listening on udp/$port."; bad=1; }
  else
    [[ $proto == udp ]] && f=-lunH || f=-ltnH
    ss "$f" "sport = :$port" 2>/dev/null | grep -q . || { warn "$name: nothing listens on $proto/$port."; bad=1; }
  fi
  ip -4 addr show 2>/dev/null | grep -q "inet $gw/" || { warn "$name: VPN interface ($gw) is not up."; bad=1; }
  [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" == 1 ]] \
    || { warn "$name: IPv4 forwarding is OFF — VPN clients would get no internet."; bad=1; }
  fw_sync >/dev/null || { warn "$name: firewall rule for $proto/$port is missing."; bad=1; }
  if [[ $bad -eq 0 ]]; then gate_pass "$name" "service running, $proto/$port listening, interface up, forwarding on, firewall rule"
  else gate_fail "$name" "not fully working (see the messages above)"; fi
  return $bad
}

wg_install() {
  gate_reset
  title "WireGuard VPN — installation (hwdsl2/wireguard-install, embedded)"
  if is_ovpn_installed; then warn "OpenVPN is installed — only one VPN can be installed. Uninstall it first."; pause; return 0; fi
  note "The guided installer asks: server address, VPN port, FIRST CLIENT NAME, client DNS."
  note "The first client's QR code is shown after the installation report."
  local allow c2c=off
  note "Client-to-client: OFF = each device reaches only this server and the internet (recommended)."
  ask_yn allow "Let VPN devices reach each other (client-to-client traffic)?" "no"
  [[ "$allow" == yes ]] && c2c=on
  local go; ask_yn go "Start WireGuard installation now?" "yes"
  [[ "$go" == "yes" ]] || return 0
  ensure_base_pkgs
  bash "$WG_SCRIPT" || { warn "WireGuard setup failed or was cancelled."; pause; return 0; }
  [[ -e "$WG_CONF" ]] || { warn "wg0.conf not found — setup did NOT complete."; pause; return 0; }
  local port first cdir
  port=$(wg_port)
  first=$(wg_clients | sed -n 1p); cdir=$(wg_client_dir)
  vpn_gate wireguard || { install_stop "WireGuard" "verification" "Fix the cause above (or uninstall WireGuard and install again)."; return 0; }
  wg_c2c_set "$c2c" || { install_stop "WireGuard" "client-to-client = ${c2c^^}" "Set it from VPN → client-to-client, which checks the live firewall."; return 0; }
  [[ "$(wg_c2c_state)" == "$c2c" ]] || { install_stop "WireGuard" "client-to-client = ${c2c^^} (live firewall check)"; return 0; }
  gate_pass "Client-to-client" "${c2c^^} — $(c2c_label "$c2c")"
  c2c=$(wg_c2c_state)
  audit "WG installed port=$port first_client=$first c2c=$c2c"

  gate_summary "WireGuard install"
  save_report "wireguard-install" <<EOF
=========================================================
 WIREGUARD — INSTALLATION REPORT   $(date '+%F %H:%M %Z')
=========================================================
 Status         : $(systemctl is-active wg-quick@wg0 2>/dev/null || true)
 Listen port    : udp/$port
 VPN subnet     : $WG_SUBNET (server: 10.7.0.1)
 Client-to-client: ${c2c^^} — $(c2c_label "$c2c")
 First client   : $first
 Client config  : $cdir/$first.conf
 Server config  : $WG_CONF
 Manage         : main menu 3 (add / list / QR / remove clients, client-to-client, uninstall)
 Validation      :
$(gate_summary_plain)
=========================================================
EOF
  title "First VPN client '$first' — scan this QR with the WireGuard app"
  bash "$WG_SCRIPT" --showclientqr "$first" || warn "QR display failed — import $cdir/$first.conf instead."
  read -rp $'\n  Press Enter AFTER you have scanned the QR / saved the client config... ' || true
}

wg_add_client() {
  local name="" r d1="" d2=""
  local -a args
  while true; do
    prompt_str name "New client name (letters, digits, - _ ; max 15; Enter = cancel)" ""
    [[ -z "$name" ]] && return 0
    if [[ ! "$name" =~ ^[A-Za-z0-9_-]{1,15}$ ]]; then echo "    Invalid name."; name=""; continue; fi
    if wg_clients | grep -x -- "$name" >/dev/null; then echo "    '$name' already exists."; name=""; continue; fi
    break
  done
  choose r "DNS servers for '$name':" "Cancel" \
    "Quad9 — privacy-focused, blocks malicious domains (9.9.9.9)" \
    "Cloudflare (1.1.1.1)" "AdGuard — also blocks ads (94.140.14.14)" "Google (8.8.8.8)" "Custom"
  case $r in
    0) return 0 ;;
    1) d1=9.9.9.9;       d2=149.112.112.112 ;;
    2) d1=1.1.1.1;       d2=1.0.0.1 ;;
    3) d1=94.140.14.14;  d2=94.140.15.15 ;;
    4) d1=8.8.8.8;       d2=8.8.4.4 ;;
    5) while true; do prompt_str d1 "Primary DNS (IPv4)"; valid_ipv4 "$d1" && break; echo "    Invalid IPv4."; d1=""; done
       while true; do prompt_str d2 "Secondary DNS (IPv4, Enter = none)" ""; [[ -z "$d2" ]] && break
         valid_ipv4 "$d2" && break; echo "    Invalid IPv4."; d2=""; done ;;
  esac
  args=(--addclient "$name" --dns1 "$d1")
  [[ -n "$d2" ]] && args+=(--dns2 "$d2")
  if bash "$WG_SCRIPT" "${args[@]}"; then audit "WG client add $name"
  else warn "Adding '$name' failed."; fi
}

wg_list_clients() {
  local -a clients; mapfile -t clients < <(wg_clients)
  echo; echo "  VPN clients:"
  if [[ ${#clients[@]} -eq 0 ]]; then echo "    (none)"
  else local i; for i in "${!clients[@]}"; do printf "    %d) %s\n" "$((i + 1))" "${clients[$i]}"; done; fi
  echo "  Total: ${#clients[@]} — client configs are in $(wg_client_dir)/"
}

wg_pick_client() { # wg_pick_client VAR "action" -> 0 with VAR set, 1 on back/empty
  local -a clients; local sel
  mapfile -t clients < <(wg_clients)
  [[ ${#clients[@]} -gt 0 ]] || { warn "No VPN clients exist."; return 1; }
  choose sel "Select the client to $2:" "Back" "${clients[@]}"
  [[ "$sel" -eq 0 ]] && return 1
  printf -v "$1" '%s' "${clients[$((sel - 1))]}"
}

wg_remove_client() {
  local n ok
  wg_pick_client n "remove" || return 0
  if [[ "$(wg_clients | wc -l)" -eq 1 ]] && is_lockdown_active; then
    warn "'$n' is the LAST VPN client and SSH is locked to the VPN — removing it can lock you out."
  fi
  ask_yn ok "Really remove '$n'? Its devices lose VPN access immediately." "no"
  [[ "$ok" == "yes" ]] || return 0
  if bash "$WG_SCRIPT" --removeclient "$n" -y; then audit "WG client remove $n"
  else warn "Removing '$n' failed."; fi
}

#=== OpenVPN (embedded angristan installer) =====================================
ovpn_port()  { awk '$1 == "port" { print $2; exit }' "$OVPN_CONF" 2>/dev/null || true; }
ovpn_proto() { awk '$1 == "proto" { sub(/6$/, "", $2); print $2; exit }' "$OVPN_CONF" 2>/dev/null || true; }
ovpn_tls()   { awk '$1 == "tls-version-min" { print $2; exit }' "$OVPN_CONF" 2>/dev/null || true; }
ovpn_state_get() { [[ -f "$STATE_DIR/openvpn.state" ]] && env_get "$STATE_DIR/openvpn.state" "$1" || true; }
ovpn_client_days() { local d; d=$(ovpn_state_get CLIENT_DAYS); echo "${d:-3650}"; }
ovpn_clients() { # valid (not revoked) client names, in issue order
  local idx=/etc/openvpn/server/easy-rsa/pki/index.txt
  [[ -f "$idx" ]] || return 0
  awk -F'\t' '$1 == "V" { n = $NF; sub(/.*\/CN=/, "", n); if (n !~ /^server_/) print n }' "$idx"
}
ovpn_client_dir() { if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then echo "/home/$SUDO_USER"; else echo /root; fi; }
ovpn_client_file() { # where the installer writes NAME.ovpn (same rule as its getHomeDir)
  local n=$1 h=/root
  if [[ -d "/home/$n" ]]; then h="/home/$n"
  elif [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then h="/home/$SUDO_USER"; fi
  echo "$h/$n.ovpn"
}
ovpn_cmd() { # ovpn_cmd [VAR=value ...] ARGS... -> run the installer with a clean environment
  ( # secrets travel as environment variables, never on the command line (visible in 'ps')
    for v in $(compgen -e); do
      case $v in PATH|HOME|TERM|LANG|LC_ALL|SUDO_USER) ;; *) unset "$v" 2>/dev/null || true ;; esac
    done
    while [[ $# -gt 0 && "$1" == [A-Z_]*=* ]]; do export "${1%%=*}=${1#*=}"; shift; done
    export LOG_FILE="$OVPN_LOG" DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a \
      PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    exec bash "$OVPN_SCRIPT" "$@"
  )
}
ovpn_mgmt() { # ovpn_mgmt "command" -> management-interface reply (live data, no 60 s delay)
  [[ -S "$OVPN_SOCK" ]] || return 1
  # OpenVPN ignores input sent before its greeting line, so wait briefly before each command
  { sleep 0.5; printf '%s\n' "$1"; sleep 1; printf 'quit\n'; } \
    | socat -t3 - UNIX-CONNECT:"$OVPN_SOCK" 2>/dev/null | tr -d '\r'
}
ovpn_connected() { ovpn_mgmt "status 2" | awk -F, '$1 == "CLIENT_LIST" { print $2 "|" $3 "|" $4 "|" $6 "|" $7 "|" $8 }' || true; }
ovpn_public_ip() { # public IPv4 of this server (HTTPS lookup, validated; local route as fallback)
  local ip
  ip=$(curl -4 -fsS --max-time 8 https://api.ipify.org 2>/dev/null || true)
  valid_ipv4 "$ip" || ip=$(ip -4 route get 1.1.1.1 2>/dev/null | grep -oP 'src \K[0-9.]+' || true)
  if valid_ipv4 "$ip"; then echo "$ip"; fi
}
port_listening() { # port_listening tcp|udp PORT -> 0 if something already listens there
  local f=-ltnH; [[ $1 == udp ]] && f=-lunH
  ss $f 2>/dev/null | awk -v p=":$2" '$4 ~ (p "$") { hit = 1 } END { exit !hit }'
}
ovpn_port_problem() { # prints why PROTO/PORT cannot be used (nothing = usable)
  local proto=$1 port=$2 ssh; ssh=$(ssh_port_now); ssh=${ssh:-22}
  if [[ $proto == tcp && $port == "$ssh" ]]; then echo "SSH uses tcp/$port"; return; fi
  if [[ $proto == tcp && ( $port == 80 || $port == 443 ) ]] && { is_jitsi_installed || is_oc_installed; }; then
    echo "Jitsi Meet / ownCloud need tcp/80 and tcp/443"; return; fi
  if [[ $proto == udp && $port == 10000 ]] && is_jitsi_installed; then echo "Jitsi media uses udp/10000"; return; fi
  if port_listening "$proto" "$port"; then echo "another program already listens on $proto/$port"; fi
}
ovpn_default_port() { # 443 passes most restrictive networks; 1194 (OpenVPN's port) otherwise
  [[ -z "$(ovpn_port_problem "$1" 443)" ]] && echo 443 || echo 1194
}
prompt_days() { local var=$1 prompt=$2 def=$3
  while true; do prompt_str "$var" "$prompt" "$def"
    [[ "${!var}" =~ ^[0-9]+$ && "${!var}" -ge 30 && "${!var}" -le 3650 ]] && return
    echo "    Enter a number of days between 30 and 3650."; printf -v "$var" '%s' "$def"; done; }
prompt_ovpn_name() { # prompt_ovpn_name VAR [default] -> "" = cancelled
  local var=$1 def="${2:-}"
  while true; do
    printf -v "$var" '%s' ""
    prompt_str "$var" "Client name (letters, digits, - _ ; max 15${def:-; Enter = cancel})" "$def"
    [[ -z "${!var}" ]] && return 0
    if [[ ! "${!var}" =~ ^[A-Za-z0-9_-]{1,15}$ ]]; then echo "    Invalid name."; def=""; continue; fi
    if ovpn_clients | grep -x -- "${!var}" >/dev/null; then echo "    '${!var}' already exists."; def=""; continue; fi
    return 0
  done
}
prompt_ovpn_password() { # sets OVPN_PW and OVPN_PW_AUTO (yes when generated)
  OVPN_PW=""; OVPN_PW_AUTO="no"
  prompt_password
  if [[ -z "$PASS_RESULT" ]]; then OVPN_PW=$(randpw); OVPN_PW_AUTO="yes"; else OVPN_PW=$PASS_RESULT; fi
}
ovpn_show_password_once() { # $1 = client
  [[ "$OVPN_PW_AUTO" == yes ]] || return 0
  echo
  echo -e "  ${c_w}Password for '$1': $OVPN_PW${c_0}"
  warn "Shown ONCE — it is not saved anywhere. The device asks for it when connecting."
}

ovpn_show_file() { # path + copy command + optional on-screen view
  local n=$1 f u host p
  f=$(ovpn_client_file "$n")
  if [[ ! -f "$f" ]]; then
    warn "The file for '$n' is missing ($f) — use 'Renew a client certificate' to issue a new one."
    return 0
  fi
  u="${SUDO_USER:-root}"; p=$(ssh_port_now); p=${p:-22}
  host=$(awk '$1 == "remote" { print $2; exit }' "$f")
  echo
  echo "  Client file : $f"
  echo "  Copy it to your computer (run this ON your computer):"
  if is_lockdown_active; then
    note "SSH is VPN-only — connect another VPN device first, then:"
    host=$(vpn_gw)
  fi
  echo "    scp -P $p $u@$host:$f ."
  note "Import it in the OpenVPN Connect app. It holds this device's private key — keep it private."
  local s; ask_yn s "Show the file on screen (to copy and paste)?" "no"
  if [[ "$s" == yes ]]; then
    echo "  ----- BEGIN $n.ovpn -----"; cat "$f"; echo "  ----- END $n.ovpn -----"
  fi
}

ovpn_install() {
  gate_reset
  title "OpenVPN — installation (angristan/openvpn-install, embedded)"
  if is_wg_installed; then warn "WireGuard is installed — only one VPN can be installed. Uninstall it first."; pause; return 0; fi
  ensure_base_pkgs
  local pubip ep="" proto=udp port="" dns=unbound d1="" d2="" tls=1.2 sdays=3650 cdays=3650 \
        client="client" usepw=no c2c=no r why
  OVPN_PW=""; OVPN_PW_AUTO="no"
  pubip=$(ovpn_public_ip)
  while true; do
    note "Q1 — The address your devices connect to."
    if [[ -n "$pubip" ]]; then
      choose r "Address clients connect to:" "Back — cancel installation" \
        "This server's public IP ($pubip)" "A DNS name (e.g. vpn.example.com)"
    else
      warn "The public IP could not be detected automatically."
      choose r "Address clients connect to:" "Back — cancel installation" \
        "Enter this server's public IPv4 address" "A DNS name (e.g. vpn.example.com)"
    fi
    case $r in
      0) return 0 ;;
      1) if [[ -n "$pubip" ]]; then ep=$pubip
         else ep=""; while true; do prompt_str ep "Public IPv4 address"; valid_ipv4 "$ep" && break
           echo "    Invalid IPv4."; ep=""; done; fi ;;
      2) ep=""; prompt_fqdn ep "VPN DNS name (must point to this server)" ;;
    esac

    note "Q2 — UDP is faster; TCP gets through networks that block UDP."
    choose r "Protocol:" "Back — cancel installation" "UDP (Recommended)" "TCP (for networks that block UDP)"
    case $r in 0) return 0 ;; 1) proto=udp ;; 2) proto=tcp ;; esac

    note "Q3 — Port 443 passes most restrictive networks (UDP 443 looks like HTTP/3 web traffic)."
    port=$(ovpn_default_port "$proto")
    while true; do
      prompt_port port "OpenVPN port ($proto)" "$port"
      why=$(ovpn_port_problem "$proto" "$port")
      [[ -z "$why" ]] && break
      echo "    $proto/$port refused: $why."; port=$(ovpn_default_port "$proto")
    done
    if [[ $proto == tcp && $port == 443 ]]; then
      warn "Jitsi Meet and ownCloud need tcp/443 — they cannot be installed while OpenVPN uses it."
    fi

    note "Q4 — DNS your devices use while connected."
    choose r "DNS for VPN clients:" "Back — cancel installation" \
      "Private resolver on THIS server — Unbound (Recommended: no third-party DNS)" \
      "Quad9 — privacy-focused, blocks malicious domains" "Cloudflare" "AdGuard — also blocks ads" \
      "Google" "Custom"
    case $r in
      0) return 0 ;; 1) dns=unbound ;; 2) dns=quad9 ;; 3) dns=cloudflare ;; 4) dns=adguard ;; 5) dns=google ;;
      6) dns=custom; d1=""; d2=""
         while true; do prompt_str d1 "Primary DNS (IPv4)"; valid_ipv4 "$d1" && break; echo "    Invalid IPv4."; d1=""; done
         while true; do prompt_str d2 "Secondary DNS (IPv4, Enter = none)" ""; [[ -z "$d2" ]] && break
           valid_ipv4 "$d2" && break; echo "    Invalid IPv4."; d2=""; done ;;
    esac

    note "Q5 — TLS 1.3 only is strictest; older OpenVPN apps cannot connect."
    choose r "TLS security:" "Back — cancel installation" \
      "TLS 1.2 minimum — works with all current OpenVPN apps (Recommended)" \
      "TLS 1.3 only — strictest; older apps are refused"
    case $r in 0) return 0 ;; 1) tls=1.2 ;; 2) tls=1.3 ;; esac

    note "Q6/Q7 — Certificate validity (30-3650 days). Shorter = expired keys stop working sooner."
    prompt_days sdays "Server certificate validity in days" "$sdays"
    prompt_days cdays "Client certificate validity in days (default for new clients)" "$cdays"

    note "Q8 — First device (client)."
    local nm=""; prompt_ovpn_name nm "$client"; [[ -n "$nm" ]] || return 0; client=$nm

    note "Q9 — A password encrypts the client's private key inside its file."
    ask_yn usepw "Protect '$client' file with a password?" "no"
    if [[ "$usepw" == yes ]]; then prompt_ovpn_password; fi

    note "Q10 — Client-to-client: OFF = each device reaches only this server and the internet."
    ask_yn c2c "Let VPN devices reach each other (client-to-client traffic)?" "$c2c"

    echo
    cat <<EOF
  ┌─ Review ─────────────────────────────────────────────────────────
  │ Address        : $ep
  │ Protocol/port  : $proto/$port
  │ Client DNS     : $dns${d1:+ ($d1${d2:+, $d2})}
  │ TLS            : $([[ $tls == 1.3 ]] && echo "TLS 1.3 only" || echo "TLS 1.2 minimum")
  │ Certificates   : server $sdays days, clients $cdays days
  │ First client   : $client$([[ $usepw == yes ]] && echo " (password-protected)")
  │ Client-to-client: $([[ $c2c == yes ]] && echo "ON — devices can reach each other" || echo "OFF — devices isolated from each other")
  │ Fixed          : ECDSA P-256 · tls-crypt-v2 (key per client) · AES-128-GCM
  │                  VPN subnet $OVPN_SUBNET
  └──────────────────────────────────────────────────────────────────
EOF
    choose r "Confirm:" "Cancel — back to menu" "Install OpenVPN" "Edit answers"
    case $r in 1) break ;; 2) continue ;; 0) return 0 ;; esac
  done

  local had_unbound=no; dpkg -s unbound >/dev/null 2>&1 && had_unbound=yes
  local -a envs=() args=(install --endpoint "$ep" --protocol "$proto" --port "$port" --dns "$dns"
    --cipher AES-128-GCM --cert-type ecdsa --cert-curve prime256v1 --tls-sig crypt-v2
    --tls-version-min "$tls" --server-cert-days "$sdays"
    "$([[ $c2c == yes ]] && echo --client-to-client || echo --no-client-to-client)"
    --client "$client" --client-cert-days "$cdays")
  if [[ $dns == custom ]]; then args+=(--dns-primary "$d1"); [[ -n "$d2" ]] && args+=(--dns-secondary "$d2"); fi
  if [[ $usepw == yes ]]; then envs=("PASSPHRASE=$OVPN_PW"); args+=(--client-password); fi
  log "Installing OpenVPN — this takes a few minutes (installer log: $OVPN_LOG)..."
  if ! ovpn_cmd "${envs[@]}" "${args[@]}"; then
    warn "OpenVPN setup failed — see $OVPN_LOG"; pause; return 0
  fi
  is_ovpn_installed || { warn "server.conf not found — setup did NOT complete. See $OVPN_LOG"; pause; return 0; }
  vpn_gate openvpn || { install_stop "OpenVPN" "verification" "Fix the cause above (or uninstall OpenVPN and install again). Installer log: $OVPN_LOG"; return 0; }
  [[ -s "$(ovpn_client_file "$client")" ]] || { install_stop "OpenVPN" "first client file" "Expected $(ovpn_client_file "$client")"; return 0; }
  if is_f2b_ready && [[ " $(f2b_setting ignoreip) " != *" $OVPN_SUBNET "* ]]; then
    f2b_set_key ignoreip "$(f2b_setting ignoreip) $OVPN_SUBNET"; f2b_reload
  fi
  install -m 600 /dev/null "$STATE_DIR/openvpn.state"
  printf 'CLIENT_DAYS=%s\nHAD_UNBOUND=%s\n' "$cdays" "$had_unbound" > "$STATE_DIR/openvpn.state"
  audit "OVPN installed $proto/$port dns=$dns tls=$tls first_client=$client pw=$usepw c2c=$(ovpn_c2c_state)"

  gate_summary "OpenVPN install"
  save_report "openvpn-install" <<EOF
=========================================================
 OPENVPN — INSTALLATION REPORT   $(date '+%F %H:%M %Z')
=========================================================
 Status         : $(systemctl is-active openvpn-server@server 2>/dev/null || true)
 Address        : $ep  ($proto/$port)
 VPN subnet     : $OVPN_SUBNET (server: 10.8.0.1)
 Client DNS     : $dns
 Security       : ECDSA P-256 · tls-crypt-v2 · AES-128-GCM · TLS $([[ $tls == 1.3 ]] && echo "1.3 only" || echo "1.2+")
 Certificates   : server $sdays days · clients $cdays days
 Client-to-client: $(ovpn_c2c_state | tr '[:lower:]' '[:upper:]') — $(c2c_label "$(ovpn_c2c_state)")
 First client   : $client$([[ $usepw == yes ]] && echo " (password-protected)")
 Client file    : $(ovpn_client_file "$client")
 Server config  : $OVPN_CONF
 Installer log  : $OVPN_LOG
 Manage         : main menu 3 (clients, connections, renew, revoke, client-to-client, uninstall)
 Validation      :
$(gate_summary_plain)
=========================================================
EOF
  title "First VPN client '$client'"
  ovpn_show_file "$client"
  ovpn_show_password_once "$client"
  read -rp $'\n  Press Enter AFTER you have saved the client file... ' || true
}

ovpn_add_client() {
  local name="" days usepw
  OVPN_PW=""; OVPN_PW_AUTO="no"
  prompt_ovpn_name name; [[ -n "$name" ]] || return 0
  days=$(ovpn_client_days); prompt_days days "Certificate validity in days" "$days"
  ask_yn usepw "Protect '$name' file with a password?" "no"
  local -a envs=() args=(client add "$name" --cert-days "$days")
  if [[ "$usepw" == yes ]]; then prompt_ovpn_password; envs=("PASSPHRASE=$OVPN_PW"); args+=(--password); fi
  if ovpn_cmd "${envs[@]}" "${args[@]}"; then
    audit "OVPN client add $name days=$days pw=$usepw"
    ovpn_show_file "$name"
    ovpn_show_password_once "$name"
  else warn "Adding '$name' failed — see $OVPN_LOG"; fi
}

ovpn_pick_client() { # ovpn_pick_client VAR "action" -> 0 with VAR set, 1 on back/empty
  local -a clients; local sel
  mapfile -t clients < <(ovpn_clients)
  [[ ${#clients[@]} -gt 0 ]] || { warn "No VPN clients exist."; return 1; }
  choose sel "Select the client to $2:" "Back" "${clients[@]}"
  [[ "$sel" -eq 0 ]] && return 1
  printf -v "$1" '%s' "${clients[$((sel - 1))]}"
}

ovpn_list_connected() {
  local -a rows; local n a v rx tx since
  mapfile -t rows < <(ovpn_connected)
  echo; echo "  Connected now (live):"
  if [[ ${#rows[@]} -eq 0 ]]; then echo "    (nobody)"; return 0; fi
  printf "    %-16s %-22s %-11s %-20s %s\n" "Client" "From" "VPN IP" "Since" "Data in/out"
  local r; for r in "${rows[@]}"; do
    IFS='|' read -r n a v rx tx since <<< "$r"
    printf "    %-16s %-22s %-11s %-20s %s / %s\n" "$n" "$a" "$v" "$since" \
      "$(numfmt --to=iec "${rx:-0}" 2>/dev/null || echo "$rx")" "$(numfmt --to=iec "${tx:-0}" 2>/dev/null || echo "$tx")"
  done
  echo "  Total: ${#rows[@]}"
}

ovpn_disconnect() {
  local -a names; local sel ok n
  mapfile -t names < <(ovpn_connected | cut -d'|' -f1 | sort -u)
  [[ ${#names[@]} -gt 0 ]] || { log "Nobody is connected right now."; return 0; }
  choose sel "Select the client to disconnect:" "Back" "${names[@]}"
  [[ "$sel" -eq 0 ]] && return 0
  n="${names[$((sel - 1))]}"
  note "The device is dropped now but its app can reconnect — use 'Revoke' to block it for good."
  ask_yn ok "Disconnect '$n' now?" "no"; [[ "$ok" == yes ]] || return 0
  if ovpn_mgmt "kill $n" | grep '^SUCCESS' >/dev/null; then log "'$n' disconnected."; audit "OVPN disconnect $n"
  else warn "Could not disconnect '$n' (already gone?)."; fi
}

ovpn_renew_client() {
  local n days
  ovpn_pick_client n "renew" || return 0
  days=$(ovpn_client_days); prompt_days days "New certificate validity in days" "$days"
  warn "'$n' gets a NEW file; the old file stops working immediately."
  local ok; ask_yn ok "Renew '$n' now?" "no"; [[ "$ok" == yes ]] || return 0
  if ovpn_cmd client renew "$n" --cert-days "$days"; then
    audit "OVPN client renew $n days=$days"; ovpn_show_file "$n"
  else warn "Renewing '$n' failed — see $OVPN_LOG"; fi
}

ovpn_revoke_client() {
  local n ok
  ovpn_pick_client n "revoke" || return 0
  if [[ "$(ovpn_clients | wc -l)" -eq 1 ]] && is_lockdown_active; then
    warn "'$n' is the LAST VPN client and SSH is locked to the VPN — revoking it can lock you out."
  fi
  ask_yn ok "Really revoke '$n'? Its devices lose VPN access immediately." "no"
  [[ "$ok" == "yes" ]] || return 0
  if ovpn_cmd client revoke "$n" --force; then audit "OVPN client revoke $n"
  else warn "Revoking '$n' failed — see $OVPN_LOG"; fi
}

rb_openvpn() { local force="${1:-}"
  is_ovpn_installed || { log "OpenVPN is not installed."; return 0; }
  if is_lockdown_active; then
    warn "SSH lockdown is ACTIVE — removing the VPN now would LOCK YOU OUT."
    warn "Remove the lockdown first (Server security → Remove SSH VPN-only lockdown)."
    return 0
  fi
  if [[ "$force" != "force" ]]; then
    warn "Removes the VPN server, its packages, firewall rules, certificates and ALL client files"
    warn "(the installer deletes every *.ovpn file in /root and in /home/<user>/)."
    local ok; ask_yn ok "Really uninstall OpenVPN?" "no"; [[ "$ok" == yes ]] || return 0
  fi
  local port proto rmub=y
  port=$(ovpn_port); proto=$(ovpn_proto)
  [[ "$(ovpn_state_get HAD_UNBOUND)" == yes ]] && rmub=n     # keep an Unbound that existed before
  ovpn_cmd REMOVE_UNBOUND="$rmub" uninstall --force || warn "OpenVPN uninstall reported an issue — see $OVPN_LOG"
  [[ -n "$port" ]] && command -v ufw >/dev/null && { ufw delete allow "$port/$proto" >/dev/null 2>&1 || true; }
  rm -f "$STATE_DIR/openvpn.state"
  if is_ovpn_installed; then warn "OpenVPN config still present — verify manually."; return 0; fi
  docker_forwarding_restore
  log "OpenVPN fully removed (server, packages, firewall rules, certificates, client files)."
  audit "ROLLBACK openvpn"
}

#=== VPN client-to-client traffic (on/off) ======================================
# ON  = devices on the VPN can reach each other (VPN IP to VPN IP).
# OFF = each device reaches only the server / internet; device-to-device traffic is rejected.
# WireGuard : hwdsl2 forwards everything from 10.7.0.0/24, so devices can reach each other by default.
#             OFF adds a REJECT for wg0 -> wg0 (own systemd unit tied to wg-iptables, or firewalld direct rule).
# OpenVPN   : angristan's choice is fixed at install time; switching it edits server.conf
#             ('client-to-client'), the installer's own firewall rules and its policy manifest.
vpn_c2c_state() { # -> on | off   (for the installed VPN)
  case $(vpn_kind) in
    wireguard) wg_c2c_state ;;
    openvpn)   ovpn_c2c_state ;;
    *)         echo off ;;
  esac
}
c2c_label() { [[ "$1" == on ]] && echo "devices can reach each other" || echo "devices isolated from each other"; }

#--- WireGuard -------------------------------------------------------------------
wg_firewalld() { systemctl is-active --quiet firewalld 2>/dev/null; }
wg_c2c_fwd_rule() { # wg_c2c_fwd_rule ipv4|ipv6 -> firewalld direct-rule arguments
  echo "$1 filter FORWARD 0 -i $WG_IFACE -o $WG_IFACE -j REJECT"
}
wg_ipt_path() { # iptables binary used by hwdsl2's wg-iptables.service (iptables-legacy on OpenVZ)
  local p; p=$(awk -F'[= ]' '/^ExecStart=/ { print $2; exit }' /etc/systemd/system/wg-iptables.service 2>/dev/null || true)
  [[ -n "$p" && -x "$p" ]] || p=$(command -v iptables || echo /usr/sbin/iptables)
  echo "$p"
}
wg_c2c_state() {
  if wg_firewalld; then
    # shellcheck disable=SC2046  # word-split on purpose: direct-rule arguments
    firewall-cmd -q --permanent --direct --query-rule $(wg_c2c_fwd_rule ipv4) 2>/dev/null && { echo off; return; }
    echo on; return
  fi
  [[ -f "$WG_C2C_UNIT" ]] && echo off || echo on
}
wg_c2c_live_blocked() { # 0 when the REJECT rule is really in the running firewall
  if wg_firewalld; then
    # shellcheck disable=SC2046
    firewall-cmd -q --direct --query-rule $(wg_c2c_fwd_rule ipv4) 2>/dev/null; return
  fi
  "$(wg_ipt_path)" -w 5 -C FORWARD -i "$WG_IFACE" -o "$WG_IFACE" -j REJECT 2>/dev/null
}
wg_c2c_write_unit() {
  local ipt ip6t; ipt=$(wg_ipt_path); ip6t="${ipt%/*}/$(basename "$ipt" | sed 's/^iptables/ip6tables/')"
  [[ -x "$ip6t" ]] || ip6t=$(command -v ip6tables || echo /usr/sbin/ip6tables)
  cat > "$WG_C2C_UNIT" <<EOF
# Written by the server manager (Allin1) — VPN client-to-client = OFF.
# Rejects WireGuard device-to-device traffic. PartOf/After wg-iptables.service keeps this
# rule ABOVE hwdsl2's "FORWARD -s $WG_SUBNET -j ACCEPT" whenever that service (re)starts.
[Unit]
Description=Block WireGuard client-to-client traffic (server manager)
After=network-online.target wg-iptables.service wg-quick@$WG_IFACE.service
Wants=network-online.target
PartOf=wg-iptables.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=-$ipt -w 5 -D FORWARD -i $WG_IFACE -o $WG_IFACE -j REJECT
ExecStartPre=-$ip6t -w 5 -D FORWARD -i $WG_IFACE -o $WG_IFACE -j REJECT
ExecStart=$ipt -w 5 -I FORWARD 1 -i $WG_IFACE -o $WG_IFACE -j REJECT
ExecStart=-$ip6t -w 5 -I FORWARD 1 -i $WG_IFACE -o $WG_IFACE -j REJECT
ExecStop=-$ipt -w 5 -D FORWARD -i $WG_IFACE -o $WG_IFACE -j REJECT
ExecStop=-$ip6t -w 5 -D FORWARD -i $WG_IFACE -o $WG_IFACE -j REJECT
[Install]
WantedBy=multi-user.target wg-iptables.service
EOF
  chmod 644 "$WG_C2C_UNIT"
}
wg_c2c_flush_live() { # remove every copy of the REJECT rule from the running firewall
  local ipt ip6t i; ipt=$(wg_ipt_path); ip6t="${ipt%/*}/$(basename "$ipt" | sed 's/^iptables/ip6tables/')"
  [[ -x "$ip6t" ]] || ip6t=$(command -v ip6tables || true)
  for i in 1 2 3 4 5; do "$ipt" -w 5 -D FORWARD -i "$WG_IFACE" -o "$WG_IFACE" -j REJECT 2>/dev/null || break; done
  [[ -n "$ip6t" ]] || return 0
  for i in 1 2 3 4 5; do "$ip6t" -w 5 -D FORWARD -i "$WG_IFACE" -o "$WG_IFACE" -j REJECT 2>/dev/null || break; done
  return 0
}
wg_c2c_set() { # wg_c2c_set on|off -> 0 when applied and verified
  local want=$1 fam
  if wg_firewalld; then
    for fam in ipv4 ipv6; do
      # shellcheck disable=SC2046
      if [[ "$want" == off ]]; then
        firewall-cmd -q --direct --query-rule $(wg_c2c_fwd_rule $fam) 2>/dev/null \
          || firewall-cmd -q --direct --add-rule $(wg_c2c_fwd_rule $fam) || return 1
        firewall-cmd -q --permanent --direct --query-rule $(wg_c2c_fwd_rule $fam) 2>/dev/null \
          || firewall-cmd -q --permanent --direct --add-rule $(wg_c2c_fwd_rule $fam) || return 1
      else
        firewall-cmd -q --direct --remove-rule $(wg_c2c_fwd_rule $fam) 2>/dev/null || true
        firewall-cmd -q --permanent --direct --remove-rule $(wg_c2c_fwd_rule $fam) 2>/dev/null || true
      fi
    done
  elif [[ "$want" == off ]]; then
    wg_c2c_write_unit
    systemctl daemon-reload
    systemctl enable "$(basename "$WG_C2C_UNIT")" >/dev/null 2>&1 || true
    systemctl restart "$(basename "$WG_C2C_UNIT")" || return 1
  else
    if [[ -f "$WG_C2C_UNIT" ]]; then
      systemctl disable --now "$(basename "$WG_C2C_UNIT")" >/dev/null 2>&1 || true
      rm -f "$WG_C2C_UNIT"; systemctl daemon-reload
    fi
    wg_c2c_flush_live
  fi
  # verify against the running firewall, not just the saved config
  if [[ "$want" == off ]]; then wg_c2c_live_blocked; return; fi
  if wg_c2c_live_blocked; then return 1; fi
  return 0
}
wg_c2c_cleanup() { # used when WireGuard is removed: leave no rule or unit behind
  wg_c2c_set on >/dev/null 2>&1 || true
}

#--- OpenVPN ---------------------------------------------------------------------
ovpn_c2c_state() { grep -Eq '^[[:space:]]*client-to-client[[:space:]]*$' "$OVPN_CONF" 2>/dev/null && echo on || echo off; }
ovpn_manifest_get() { grep -m1 "^$1=" "$OVPN_MANIFEST" 2>/dev/null | cut -d= -f2- || true; }
ovpn_fw_backend() { # as recorded by the installer; detected the same way when the manifest is missing
  local b; b=$(ovpn_manifest_get FIREWALL_BACKEND)
  if [[ -z "$b" ]]; then
    if systemctl is-active --quiet firewalld 2>/dev/null; then b=firewalld
    elif [[ -f "$OVPN_NFT" ]]; then b=nftables
    else b=iptables; fi
  fi
  echo "$b"
}
ovpn_subnet4() { awk '$1 == "server" { print $2; exit }' "$OVPN_CONF" 2>/dev/null || true; }
ovpn_subnet6() { awk '$1 == "server-ipv6" { sub(/\/.*/, "", $2); print $2; exit }' "$OVPN_CONF" 2>/dev/null || true; }

# c2c_edit_rules FILE on|off LINE START_RE TAIL_RE
#   on : insert LINE once, before the first line matching TAIL_RE that comes after a START_RE
#        line (the installer's own order: local networks -> client-to-client -> protected/final rule)
#   off: delete every copy of LINE
c2c_edit_rules() {
  local f=$1 want=$2 line=$3 start=$4 tail=$5 tmp
  [[ -f "$f" ]] || return 0
  tmp="$f.c2c"
  if [[ "$want" == off ]]; then
    L="$line" awk '$0 != ENVIRON["L"]' "$f" > "$tmp" && cat "$tmp" > "$f"; rm -f "$tmp"; return 0
  fi
  grep -Fxq -- "$line" "$f" && return 0
  grep -Eq -- "$start" "$f" || return 0           # family not configured by the installer: nothing to add
  L="$line" S="$start" T="$tail" awk '
    BEGIN { l = ENVIRON["L"]; s = ENVIRON["S"]; t = ENVIRON["T"] }
    !done && seen && $0 ~ t { print l; done = 1 }
    $0 ~ s { seen = 1 }
    { print }
    END { if (!done) exit 3 }' "$f" > "$tmp" \
    || { rm -f "$tmp"; warn "Could not find where to add the rule in $f."; return 1; }
  cat "$tmp" > "$f"; rm -f "$tmp"
}
ovpn_c2c_firewall() { # ovpn_c2c_firewall on|off -> rewrite + reload the installer's own rules
  local want=$1 s4 s6 be; s4=$(ovpn_subnet4); s6=$(ovpn_subnet6); be=$(ovpn_fw_backend)
  # same conditions as the installer: no IPv4 rule in IPv6-only mode, no IPv6 rule without IPv6 clients
  [[ "$(ovpn_manifest_get CLIENT_IPV4)" == n ]] && s4=""
  [[ "$(ovpn_manifest_get CLIENT_IPV6)" == n ]] && s6=""
  case $be in
    iptables)
      [[ -f "$OVPN_IPT_ADD" ]] || { warn "$OVPN_IPT_ADD not found — firewall left unchanged."; return 1; }
      if [[ -n "$s4" ]]; then
        c2c_edit_rules "$OVPN_IPT_ADD" "$want" "iptables -A OPENVPN_INSTALL_FORWARD -d $s4/24 -j ACCEPT" \
          '^iptables -N OPENVPN_INSTALL_FORWARD$' \
          '^iptables -A OPENVPN_INSTALL_FORWARD (-d [^ ]+ )?-j REJECT$|^iptables -A OPENVPN_INSTALL_FORWARD -j ACCEPT$' || return 1
      fi
      if [[ -n "$s6" ]]; then
        c2c_edit_rules "$OVPN_IPT_ADD" "$want" "ip6tables -A OPENVPN_INSTALL_FORWARD -d $s6/112 -j ACCEPT" \
          '^ip6tables -N OPENVPN_INSTALL_FORWARD$' \
          '^ip6tables -A OPENVPN_INSTALL_FORWARD (-d [^ ]+ )?-j REJECT$|^ip6tables -A OPENVPN_INSTALL_FORWARD -j ACCEPT$' || return 1
      fi
      systemctl restart iptables-openvpn || { warn "iptables-openvpn did not restart — check: systemctl status iptables-openvpn"; return 1; }
      ;;
    nftables)
      [[ -f "$OVPN_NFT" ]] || { warn "$OVPN_NFT not found — firewall left unchanged."; return 1; }
      local tb=$'\t\t' sq='"tun*"'
      if [[ -n "$s4" ]]; then
        c2c_edit_rules "$OVPN_NFT" "$want" "${tb}iifname $sq ip saddr $s4/24 ip daddr $s4/24 accept" \
          '^[[:space:]]*chain forward \{' \
          "^[[:space:]]*iifname \"tun\\*\" ip saddr ${s4//./\\.}/24 (ip daddr [^ ]+ drop|accept|drop)\$" || return 1
      fi
      if [[ -n "$s6" ]]; then
        c2c_edit_rules "$OVPN_NFT" "$want" "${tb}iifname $sq ip6 saddr ${s6}/112 ip6 daddr ${s6}/112 accept" \
          '^[[:space:]]*chain forward \{' \
          "^[[:space:]]*iifname \"tun\\*\" ip6 saddr ${s6}/112 (ip6 daddr [^ ]+ drop|accept|drop)\$" || return 1
      fi
      nft -c -f "$OVPN_NFT" >/dev/null 2>&1 || { warn "nftables rejected the edited $OVPN_NFT."; return 1; }
      # reload ONLY the installer's tables (a full nftables reload would also flush UFW/Docker rules)
      local t; for t in "inet openvpn" "ip openvpn-nat" "ip6 openvpn-nat"; do
        # shellcheck disable=SC2086  # word-split on purpose: "<family> <table>"
        nft delete table $t 2>/dev/null || true; done
      nft -f "$OVPN_NFT" || { warn "Loading $OVPN_NFT failed."; return 1; }
      ;;
    firewalld)
      firewall-cmd -q --permanent --zone=openvpn-install "--$([[ $want == on ]] && echo add || echo remove)-forward" 2>/dev/null || true
      firewall-cmd -q --reload || { warn "firewalld reload failed."; return 1; }
      ;;
    *) warn "Unknown firewall backend '$be' — firewall left unchanged."; return 1 ;;
  esac
}
ovpn_c2c_set() { # ovpn_c2c_set on|off -> 0 when applied and OpenVPN is running again
  local want=$1 bk f
  bk="$STATE_DIR/c2c-backup-$(date +%Y%m%d-%H%M%S)"; mkdir -p "$bk"; chmod 700 "$bk"
  for f in "$OVPN_CONF" "$OVPN_MANIFEST" "$OVPN_IPT_ADD" "$OVPN_NFT" "$OVPN_SYSCTL"; do
    if [[ -f "$f" ]]; then cp -p "$f" "$bk/${f##*/}"; fi
  done
  # 1. server.conf
  if [[ "$want" == on ]]; then
    grep -Eq '^[[:space:]]*client-to-client[[:space:]]*$' "$OVPN_CONF" || echo "client-to-client" >> "$OVPN_CONF"
  else
    sed -i -E '/^[[:space:]]*client-to-client[[:space:]]*$/d' "$OVPN_CONF"
  fi
  # 2. the installer's policy manifest (its uninstaller reads it)
  [[ -f "$OVPN_MANIFEST" ]] && env_put "$OVPN_MANIFEST" CLIENT_TO_CLIENT "$([[ $want == on ]] && echo y || echo n)"
  # 3. kernel forwarding is needed for device-to-device traffic (kept on when switching OFF: other traffic may need it)
  if [[ "$want" == on ]]; then
    if [[ -n "$(ovpn_subnet4)" ]] && ! grep -q '^net.ipv4.ip_forward=1' "$OVPN_SYSCTL" 2>/dev/null; then
      echo 'net.ipv4.ip_forward=1' >> "$OVPN_SYSCTL"; sysctl -q -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    fi
    if [[ -n "$(ovpn_subnet6)" ]] && ! grep -q '^net.ipv6.conf.all.forwarding=1' "$OVPN_SYSCTL" 2>/dev/null; then
      echo 'net.ipv6.conf.all.forwarding=1' >> "$OVPN_SYSCTL"; sysctl -q -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1 || true
    fi
  fi
  # 4. firewall + restart; any failure restores the previous files
  if ovpn_c2c_firewall "$want" && systemctl restart openvpn-server@server \
     && systemctl is-active --quiet openvpn-server@server; then
    rm -rf "$bk"; return 0
  fi
  warn "Switching failed — restoring the previous configuration (backup: $bk)."
  local saved
  for f in "$OVPN_CONF" "$OVPN_MANIFEST" "$OVPN_IPT_ADD" "$OVPN_NFT" "$OVPN_SYSCTL"; do
    saved="$bk/${f##*/}"
    if [[ -f "$saved" ]]; then cat "$saved" > "$f"; fi
  done
  ovpn_c2c_firewall "$([[ $want == on ]] && echo off || echo on)" >/dev/null 2>&1 || true
  systemctl restart openvpn-server@server || true
  return 1
}

#--- Menu entry (both VPNs) ------------------------------------------------------
vpn_c2c_toggle() {
  local kind cur new ok
  kind=$(vpn_kind); [[ "$kind" != none ]] || { warn "No VPN is installed."; return 0; }
  cur=$(vpn_c2c_state); [[ "$cur" == on ]] && new=off || new=on
  title "$(vpn_name) — client-to-client traffic"
  echo -e "  Now: ${c_w}$([[ $cur == on ]] && echo ON || echo OFF)${c_0} — $(c2c_label "$cur")"
  note "ON : VPN devices can reach each other by VPN IP (file shares, RDP/SSH between devices, games)."
  note "OFF: each device reaches only this server and the internet — a lost or infected device"
  note "     cannot touch the others (recommended unless you need device-to-device access)."
  note "Either way, every device can still reach this server (e.g. SSH on $(vpn_gw))."
  [[ "$kind" == openvpn ]] && warn "OpenVPN restarts to apply this: connected devices drop for a few seconds and reconnect by themselves."
  if [[ "$kind" == wireguard && "$cur" == off ]] && ! wg_c2c_live_blocked; then
    warn "Saved as OFF, but the blocking rule is missing from the running firewall right now."
    local r; choose r "Client-to-client traffic:" "Back" "Re-apply OFF (repair the firewall rule)" "Turn ON"
    case $r in 1) new=off ;; 2) new=on ;; *) return 0 ;; esac
  else
    ask_yn ok "Turn client-to-client traffic $([[ $new == on ]] && echo ON || echo OFF) now?" "no"
    [[ "$ok" == yes ]] || return 0
  fi
  if [[ "$kind" == wireguard ]]; then wg_c2c_set "$new" && ok=yes || ok=no
  else ovpn_c2c_set "$new" && ok=yes || ok=no; fi
  if [[ "$ok" == yes ]]; then
    log "Client-to-client traffic is now $([[ $new == on ]] && echo ON || echo OFF) — $(c2c_label "$new")."
    audit "VPN c2c $kind $cur->$new"
  else
    warn "Could not switch client-to-client traffic — it is still $([[ $(vpn_c2c_state) == on ]] && echo ON || echo OFF)."
    audit "VPN c2c $kind $cur->$new FAILED"
  fi
}

#=== Firewall (UFW): the ports every installed component needs ================
# Rules are added even while UFW is off, so enabling it later (OS hardening, or by hand) breaks nothing.
# Note: ports published by Docker (80/443 proxy, Jitsi 10000/udp) bypass UFW anyway; the rules keep the
# rule set complete and correct. SSH rules are owned by OS hardening / lockdown and never touched here.
fw_rules_wanted() { # one "port/proto|comment" line per needed rule
  if is_jitsi_installed || is_oc_installed; then
    echo "80/tcp|Web HTTP (ACME + redirect)"; echo "443/tcp|Web HTTPS (shared proxy)"; fi
  if is_jitsi_installed; then echo "$(jitsi_env JVB_PORT | grep . || echo 10000)/udp|Jitsi JVB media"; fi
  if is_wg_installed;   then echo "$(wg_port)/udp|WireGuard"; fi
  if is_ovpn_installed; then echo "$(ovpn_port)/$(ovpn_proto)|OpenVPN"; fi
  return 0
}
fw_rule_present() { # fw_rule_present PORT/PROTO -> rule is in UFW's rule set (active or not)
  ufw show added 2>/dev/null | grep -qE "^ufw allow ${1//\//\\/}( |$)"
}
fw_sync() { # add every needed rule; drop web/Jitsi rules this tool created that nothing needs any more
  command -v ufw >/dev/null || { note "UFW is not installed — no firewall rules to manage."; return 0; }
  local want rule c
  want=$(fw_rules_wanted)
  while IFS='|' read -r rule c; do
    [[ -n "$rule" ]] || continue
    fw_rule_present "$rule" || ufw allow "$rule" comment "$c" >/dev/null || true
  done <<<"$want"
  for rule in 80/tcp 443/tcp 8443/tcp 10000/udp; do   # only rules carrying this tool's comments
    grep -q "^$rule|" <<<"$want" && continue
    if ufw show added 2>/dev/null | grep -E "^ufw allow ${rule//\//\\/} " | grep -qE "comment '(Web|Jitsi)"; then
      ufw delete allow "$rule" >/dev/null 2>&1 || true
    fi
  done
  fw_verify
}
fw_verify() { # gate: every needed rule is present
  command -v ufw >/dev/null || return 0
  local rule c bad=0
  while IFS='|' read -r rule c; do
    [[ -n "$rule" ]] || continue
    fw_rule_present "$rule" || { warn "Firewall: rule for $rule ($c) is missing."; bad=1; }
  done < <(fw_rules_wanted)
  if [[ $bad -eq 0 ]]; then
    if ufw_active; then gate_pass "Firewall rules" "every needed port allowed (UFW active)"
    else gate_pass "Firewall rules" "every needed port allowed (UFW off — ready when enabled)"; fi
  else gate_fail "Firewall rules" "some needed rules are missing (see above)"; fi
  return $bad
}
opt_firewall() {
  hdr "Firewall — check & repair rules for installed components"
  fw_rules_wanted | awk -F'|' 'NF { printf "   %-12s %s\n", $1, $2 }'
  [[ -n "$(fw_rules_wanted)" ]] || note "No component needs extra ports (SSH is managed by OS hardening)."
  fw_sync || warn "Some rules could not be added — see above."
  ufw_active || note "UFW is off: apply Server security → OS hardening to enable it."
  pause
}

#=== SSH → VPN-only lockdown ====================================================
opt_lockdown() {
  gate_reset
  hdr "Restrict SSH to VPN clients only"
  if is_lockdown_active; then
    log "Lockdown is already active."
    note "Rollback (from console/VPN): ufw allow <ssh-port>/tcp && ufw reload"
    pause; return 0
  fi
  is_vpn_installed || { warn "No VPN is installed — install WireGuard or OpenVPN from the VPN menu first."; pause; return 0; }
  local vname vnet vgw; vname=$(vpn_name); vnet=$(vpn_subnet); vgw=$(vpn_gw)
  ufw_active || { warn "UFW is not active — apply Server security → OS hardening first."; pause; return 0; }
  vpn_gate "$(vpn_kind)" || { warn "$vname is not fully working — lockdown refused (it would lock you out)."; pause; return 0; }

  local ssh_port; ssh_port=$(ssh_port_now); ssh_port=${ssh_port:-22}
  warn "If the VPN fails, SSH becomes unreachable (recovery = provider console)."
  local tested; ask_yn tested "Have you TESTED a $vname connection from at least one device?" "no"
  [[ "$tested" == "yes" ]] || { warn "Test the VPN first, then return here."; pause; return 0; }
  local c=""; read -rp "  Type LOCKDOWN to apply (anything else cancels): " c || true
  [[ "$c" == "LOCKDOWN" ]] || { warn "Cancelled — no changes made."; pause; return 0; }
  ufw allow from "$vnet" to any port "$ssh_port" proto tcp comment 'SSH via VPN only'
  ufw delete allow "$ssh_port/tcp" 2>/dev/null || true
  local spec; for spec in "limit $ssh_port/tcp" "allow OpenSSH" "limit OpenSSH"; do
    # shellcheck disable=SC2086  # word-split on purpose: "<action> <rule>"
    ufw delete $spec >/dev/null 2>&1 || true
  done
  local act; for act in allow limit; do   # an any-protocol rule also opens UDP: drop it, keep its UDP half
    if ufw status 2>/dev/null | awk -F'  +' -v p="$ssh_port" -v a="${act^^}" \
         '($1 == p || $1 == p " (v6)") && $2 ~ ("^" a) && $3 ~ /^Anywhere/ { f = 1 } END { exit !f }'; then
      ufw delete "$act" "$ssh_port" >/dev/null 2>&1 || true
      ufw "$act" "$ssh_port/udp" >/dev/null 2>&1 || true
      note "Port $ssh_port had a tcp+udp rule: replaced by '$act $ssh_port/udp', so only SSH (tcp) is closed."
    fi
  done
  ufw reload
  if ! ufw status 2>/dev/null | grep -q "SSH via VPN only"; then
    warn "The 'SSH via VPN only' rule is NOT active — restoring public SSH so you are not locked out."
    ufw allow "$ssh_port/tcp" comment 'SSH' >/dev/null 2>&1 || true; ufw reload >/dev/null 2>&1 || true
    install_stop "SSH lockdown" "verifying the VPN-only rule"; return 0
  fi
  gate_pass "SSH VPN-only rule" "SSH $ssh_port/tcp allowed only from $vnet"
  local still; still=$(ssh_public_rules "$ssh_port")
  if [[ -n "$still" ]]; then
    warn "These firewall rules STILL allow SSH from anywhere — remove them by hand (ufw status numbered):"
    printf '      %s\n' "${still//$'\n'/$'\n      '}"
  fi
  audit "LOCKDOWN applied ssh_port=$ssh_port vpn=$vname subnet=$vnet"
  gate_summary "SSH lockdown"
  save_report "ssh-lockdown" <<EOF
=========================================================
 SSH VPN-ONLY LOCKDOWN — APPLIED   $(date '+%F %H:%M %Z')
=========================================================
 SSH port       : $ssh_port  — reachable ONLY from $vnet ($vname)
 Connect        : start $vname, then: ssh <user>@$vgw -p $ssh_port
 Rollback       : ufw allow $ssh_port/tcp && ufw reload  (via provider console)
 Validation      :
$(gate_summary_plain)
=========================================================
EOF
  pause
}

#=== Harden Ubuntu (24.04 / 26.04) ==============================================
opt_os_harden() {
  gate_reset
  hdr "Harden Ubuntu $(. /etc/os-release; echo "${VERSION_ID:-}") OS"
  if is_os_hardened; then
    log "Already hardened on: $(cat "$STATE_DIR/os_hardened")"
    local re; ask_yn re "Re-apply / refresh hardening settings?" "no"
    [[ "$re" == "yes" ]] || { pause; return 0; }
  fi
  local SSH_PORT="22" DISABLE_ROOT_SSH="yes" DISABLE_SSH_PASSWORDS="no"
  while true; do
    note "Q1 — SSH port (non-standard reduces bot noise; 22 is fine)."
    prompt_port SSH_PORT "SSH port" "$SSH_PORT"
    note "Q2 — Direct root login is a common attack target."
    ask_yn DISABLE_ROOT_SSH "Disable root SSH login?" "$DISABLE_ROOT_SSH"
    local keyfile
    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
      keyfile="$(getent passwd "$SUDO_USER" | cut -d: -f6)/.ssh/authorized_keys"
    else keyfile="/root/.ssh/authorized_keys"; fi
    if [[ -s "$keyfile" ]]; then
      note "Q3 — SSH keys detected for your login user; key-only login is safer."
      ask_yn DISABLE_SSH_PASSWORDS "Disable SSH password authentication?" "yes"
    else
      warn "No SSH keys found for your login user — password auth stays ON (no lockout)."
      note "Enable later: run 'ssh-copy-id' from your PC, then re-run this option."
      DISABLE_SSH_PASSWORDS="no"
    fi
    echo
    cat <<EOF
  ┌─ Review ─────────────────────────────────────────────────────────
  │ SSH port        : $SSH_PORT
  │ Root SSH login  : $([[ $DISABLE_ROOT_SSH == yes ]] && echo disabled || echo enabled)
  │ Password auth   : $([[ $DISABLE_SSH_PASSWORDS == yes ]] && echo disabled || echo enabled)
  │ Also applied    : system update, unattended security upgrades,
  │                   UFW firewall baseline, fail2ban (sshd jail)
  └──────────────────────────────────────────────────────────────────
EOF
    local r; choose r "Confirm:" "Cancel — back to menu" "Apply hardening" "Edit answers"
    case $r in 1) break;; 2) continue;; 0) return 0;; esac
  done

  ui_step 1 4 "System update, auto-updates and security packages"
  export DEBIAN_FRONTEND=noninteractive
  if ! { apt-get update -y && apt-get upgrade -y; }; then
    install_stop "OS hardening" "system update (apt-get update / upgrade)" "Check internet access and apt sources, then run OS hardening again."; return 0
  fi
  if ! apt-get install -y unattended-upgrades ufw fail2ban curl ca-certificates gnupg tcpdump; then
    install_stop "OS hardening" "installing security packages" "Run: apt-get install -y ufw fail2ban unattended-upgrades"; return 0
  fi
  cat >/etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  if command -v ufw >/dev/null && command -v fail2ban-client >/dev/null && [[ -s /etc/apt/apt.conf.d/20auto-upgrades ]]; then
    gate_pass "Security packages" "system updated; ufw, fail2ban and automatic updates installed"
  else install_stop "OS hardening" "security packages check" "ufw or fail2ban is missing after installation."; return 0; fi
  ui_step 2 4 "SSH hardening (port $SSH_PORT)"
  local old_ssh_port prev_dropin=""; old_ssh_port=$(ssh_port_now); old_ssh_port=${old_ssh_port:-22}
  if [[ -f "$SSHD_DROPIN" ]]; then prev_dropin=$(mktemp); cp -a "$SSHD_DROPIN" "$prev_dropin"; fi
  install -m 600 /dev/null "$SSHD_DROPIN"
  {
    echo "Port $SSH_PORT"
    [[ "$DISABLE_ROOT_SSH"      == "yes" ]] && echo "PermitRootLogin no"
    [[ "$DISABLE_SSH_PASSWORDS" == "yes" ]] && echo "PasswordAuthentication no"
    cat <<'EOF'
MaxAuthTries 3
LoginGraceTime 30
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
PermitEmptyPasswords no
EOF
  } >>"$SSHD_DROPIN"
  local restore_ssh_settings='if [[ -n "$prev_dropin" ]]; then cat "$prev_dropin" > "$SSHD_DROPIN"; else rm -f "$SSHD_DROPIN"; fi'
  if ! sshd -t; then   # never leave a drop-in behind that would stop sshd on its next restart
    eval "$restore_ssh_settings"; [[ -n "$prev_dropin" ]] && rm -f "$prev_dropin"
    install_stop "OS hardening" "SSH settings test (sshd -t)" "The new SSH settings were discarded; SSH was left untouched."; return 0
  fi
  if is_lockdown_active && [[ "$SSH_PORT" != "$old_ssh_port" ]]; then
    # lockdown: the new port must be reachable from the VPN BEFORE sshd moves to it
    ufw allow from "$(vpn_subnet)" to any port "$SSH_PORT" proto tcp comment 'SSH via VPN only'
    ufw delete allow from "$(vpn_subnet)" to any port "$old_ssh_port" proto tcp >/dev/null 2>&1 || true
    ufw reload >/dev/null
    log "SSH VPN-only lockdown moved from port $old_ssh_port to $SSH_PORT."
  fi
  systemctl daemon-reload
  systemctl restart ssh.socket 2>/dev/null || true
  local sshok=no i
  if systemctl restart ssh; then
    for i in 1 2 3 4 5; do ss -ltnH "sport = :$SSH_PORT" 2>/dev/null | grep -q . && { sshok=yes; break; }; sleep 1; done
  fi
  if [[ $sshok != yes ]]; then   # put the previous settings back so SSH keeps working, then stop
    eval "$restore_ssh_settings"; [[ -n "$prev_dropin" ]] && rm -f "$prev_dropin"
    systemctl daemon-reload; systemctl restart ssh.socket 2>/dev/null || true; systemctl restart ssh || true
    install_stop "OS hardening" "SSH restart on port $SSH_PORT" "The previous SSH settings were restored. Check: systemctl status ssh"; return 0
  fi
  [[ -n "$prev_dropin" ]] && rm -f "$prev_dropin"
  gate_pass "SSH settings" "listening on $SSH_PORT$([[ $DISABLE_ROOT_SSH == yes ]] && echo ", root login off")$([[ $DISABLE_SSH_PASSWORDS == yes ]] && echo ", passwords off")"
  ui_step 3 4 "fail2ban brute-force protection"
  # re-apply keeps what was tuned in the Fail2ban menu (ban settings + whitelist); VPN subnets always stay
  local bt="1h" ft="10m" mr="5" ign="127.0.0.1/8 ::1 $WG_SUBNET $OVPN_SUBNET" e
  if [[ -f "$F2B_JAIL" ]]; then
    e=$(f2b_setting bantime || true);  bt=${e:-$bt}
    e=$(f2b_setting findtime || true); ft=${e:-$ft}
    e=$(f2b_setting maxretry || true); mr=${e:-$mr}
    for e in $(f2b_setting ignoreip || true); do [[ " $ign " == *" $e "* ]] || ign+=" $e"; done
  fi
  cat >"$F2B_JAIL" <<EOF
[DEFAULT]
bantime  = $bt
findtime = $ft
maxretry = $mr
ignoreip = $ign
[sshd]
enabled = true
port    = $SSH_PORT
EOF
  local f2bok=no
  if systemctl enable --now fail2ban && systemctl restart fail2ban; then
    for i in 1 2 3 4 5 6 7 8 9 10; do fail2ban-client status sshd >/dev/null 2>&1 && { f2bok=yes; break; }; sleep 1; done
  fi
  [[ $f2bok == yes ]] || { install_stop "OS hardening" "fail2ban sshd jail" "Check: systemctl status fail2ban ; fail2ban-client status"; return 0; }
  gate_pass "fail2ban" "sshd jail active (ban $bt after $mr failures in $ft; VPN subnets never banned)"
  ui_step 4 4 "Firewall (UFW) baseline"
  ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
  if is_lockdown_active; then
    log "SSH VPN-only lockdown detected — preserved (SSH not re-opened publicly)."
  else
    ufw allow "$SSH_PORT/tcp" comment 'SSH'
    if [[ "$old_ssh_port" != "$SSH_PORT" ]]; then   # SSH moved: don't leave the old port open to everyone
      ufw delete allow "$old_ssh_port/tcp" >/dev/null 2>&1 || true
    fi
  fi
  fw_sync || { install_stop "OS hardening" "firewall rules for installed components" "UFW was NOT enabled. Fix the rules (Server security → Firewall), then run OS hardening again."; return 0; }
  # gate: never switch on 'deny incoming' unless SSH is listening AND allowed on its port
  if ! ss -ltnH "sport = :$SSH_PORT" 2>/dev/null | grep -q .; then
    warn "SSH is NOT listening on port $SSH_PORT — UFW was NOT enabled (it would lock you out)."
    note "Check: systemctl status ssh ; sshd -T | grep -i '^port'"
    install_stop "OS hardening" "SSH port check" "Fix SSH, then run OS hardening again."; return 0
  fi
  if ! is_lockdown_active && ! fw_rule_present "$SSH_PORT/tcp"; then
    warn "No firewall rule allows SSH on $SSH_PORT/tcp — UFW was NOT enabled (it would lock you out)."
    install_stop "OS hardening" "SSH firewall rule" "Run OS hardening again."; return 0
  fi
  ufw status | grep "Status: active" >/dev/null || ufw --force enable
  ufw_active || { install_stop "OS hardening" "enabling UFW" "Check: ufw status verbose"; return 0; }
  gate_pass "UFW firewall" "active — incoming denied except SSH and the installed components"
  date '+%F %H:%M' > "$STATE_DIR/os_hardened"
  audit "OS hardened ssh_port=$SSH_PORT root=$DISABLE_ROOT_SSH passwords=$DISABLE_SSH_PASSWORDS"
  gate_summary "OS hardening"
  save_report "os-hardening" <<EOF
=========================================================
 OS HARDENING — REPORT   $(date '+%F %H:%M %Z')
=========================================================
 SSH            : port $SSH_PORT | root login: $([[ $DISABLE_ROOT_SSH == yes ]] && echo disabled || echo enabled) | password auth: $([[ $DISABLE_SSH_PASSWORDS == yes ]] && echo disabled || echo enabled)
 SSH drop-in    : $SSHD_DROPIN
 Auto-updates   : unattended-upgrades enabled (security)
 fail2ban       : sshd jail | bantime $bt | findtime $ft | maxretry $mr | jail file: $F2B_JAIL
 Firewall (UFW) :
$(ufw status | sed 's/^/   /')
 Manage fail2ban: Server security → Fail2ban
 Validation      :
$(gate_summary_plain)
=========================================================
EOF
  pause
}

#=== Fail2ban management ========================================================
f2b_setting() { grep -m1 -E "^\s*$1\s*=" "$F2B_JAIL" 2>/dev/null | sed 's/.*=\s*//'; }
f2b_banned()  { fail2ban-client status sshd 2>/dev/null | grep -oP 'Banned IP list:\s*\K.*' | tr ' ' '\n' | grep -v '^$' || true; }
f2b_reload()  { fail2ban-client reload >/dev/null 2>&1 || systemctl restart fail2ban; }
my_ssh_ip()   { who am i 2>/dev/null | grep -oP '\(\K[^)]+' | head -1 || true; }

f2b_set_key() { # f2b_set_key key value  (first occurrence, else added under [DEFAULT]); value may contain '/'
  K="$1" V="$2" awk '
    BEGIN { k = ENVIRON["K"]; v = ENVIRON["V"]; done = 0 }
    FNR == NR { if ($0 ~ ("^[[:space:]]*" k "[[:space:]]*=")) have = 1; next }
    !done && have && $0 ~ ("^[[:space:]]*" k "[[:space:]]*=") { print k " = " v; done = 1; next }
    { print }
    !done && !have && /^\[DEFAULT\]/ { print k " = " v; done = 1 }' "$F2B_JAIL" "$F2B_JAIL" > "$F2B_JAIL.tmp" \
    && cat "$F2B_JAIL.tmp" > "$F2B_JAIL" && rm -f "$F2B_JAIL.tmp"
}

opt_fail2ban() {
  hdr "Fail2ban management"
  if ! is_f2b_ready; then
    warn "fail2ban is not installed/running — apply Server security → OS hardening first."
    pause; return 0
  fi
  while true; do
    local r; choose r "Fail2ban:" "Back" \
      "Status overview" "List banned IPs" "Unban an IP" "Ban an IP manually" \
      "Whitelist management (ignoreip)" "Adjust ban settings" \
      "View recent fail2ban log" "Restart fail2ban service"
    case $r in
      1)
        echo
        echo "  Service : $(systemctl is-active fail2ban)"
        fail2ban-client status 2>/dev/null | sed 's/^/  /'
        fail2ban-client status sshd 2>/dev/null | sed 's/^/  /'
        echo "  Settings: bantime=$(f2b_setting bantime) findtime=$(f2b_setting findtime) maxretry=$(f2b_setting maxretry)"
        echo "  Whitelist: $(f2b_setting ignoreip)"
        ;;
      2)
        mapfile -t blist < <(f2b_banned)
        echo; echo "  Currently banned (jail: sshd):"
        [[ ${#blist[@]} -eq 0 ]] && echo "    (none)" || { local i; for i in "${!blist[@]}"; do printf "    %d) %s\n" "$((i+1))" "${blist[$i]}"; done; }
        ;;
      3)
        mapfile -t blist < <(f2b_banned)
        [[ ${#blist[@]} -eq 0 ]] && { log "No banned IPs."; continue; }
        local sel; choose sel "Select IP to unban:" "Back" "${blist[@]}"
        [[ $sel -eq 0 ]] && continue
        local ip="${blist[$((sel-1))]}"
        fail2ban-client set sshd unbanip "$ip" >/dev/null && { log "Unbanned: $ip"; audit "F2B unban $ip"; }
        ;;
      4)
        local ip=""; while true; do prompt_str ip "IP address to ban"
          valid_ip "$ip" && break; echo "    Invalid IP format."; ip=""; done
        local me; me=$(my_ssh_ip)
        if [[ -n "$me" && "$ip" == "$me" ]]; then warn "That is YOUR current SSH client IP — refused (self-lockout)."; continue; fi
        if [[ "$ip" == 10.7.0.* || "$ip" == 10.8.0.* ]]; then warn "That is inside a VPN subnet — refused (self-lockout)."; continue; fi
        fail2ban-client set sshd banip "$ip" >/dev/null && { log "Banned: $ip (bantime: $(f2b_setting bantime))"; audit "F2B ban $ip"; }
        ;;
      5)
        echo; echo "  Current whitelist: $(f2b_setting ignoreip)"
        local w; choose w "Whitelist:" "Back" "Add IP/subnet" "Remove an entry"
        case $w in
          1)
            local net=""; while true; do prompt_str net "IP or subnet to whitelist (e.g. 203.0.113.5 or 10.7.0.0/24)"
              valid_ipnet "$net" && break; echo "    Invalid format."; net=""; done
            f2b_set_key ignoreip "$(f2b_setting ignoreip) $net"; f2b_reload
            log "Whitelisted: $net"; audit "F2B whitelist-add $net"
            ;;
          2)
            read -ra wl <<< "$(f2b_setting ignoreip)"
            [[ ${#wl[@]} -eq 0 ]] && { log "Whitelist is empty."; continue; }
            local sel; choose sel "Select entry to remove:" "Back" "${wl[@]}"
            [[ $sel -eq 0 ]] && continue
            local rmv="${wl[$((sel-1))]}" newl=""
            local e; for e in "${wl[@]}"; do [[ "$e" != "$rmv" ]] && newl+="$e "; done
            f2b_set_key ignoreip "${newl% }"; f2b_reload
            log "Removed from whitelist: $rmv"; audit "F2B whitelist-del $rmv"
            ;;
        esac
        ;;
      6)
        local bt ft mr
        echo; note "bantime examples: 1h, 24h, 10m, -1 (permanent). findtime = failure counting window."
        while true; do bt="$(f2b_setting bantime)"; prompt_str bt "bantime" "$bt"
          [[ "$bt" =~ ^-?[0-9]+[smhdw]?$ ]] && break; echo "    Invalid (e.g. 1h, 600, -1)."; done
        while true; do ft="$(f2b_setting findtime)"; prompt_str ft "findtime" "$ft"
          [[ "$ft" =~ ^[0-9]+[smhdw]?$ ]] && break; echo "    Invalid (e.g. 10m, 600)."; done
        while true; do mr="$(f2b_setting maxretry)"; prompt_str mr "maxretry (1-20)" "$mr"
          [[ "$mr" =~ ^[0-9]+$ && $mr -ge 1 && $mr -le 20 ]] && break; echo "    Enter 1-20."; done
        local ok; ask_yn ok "Apply: bantime=$bt findtime=$ft maxretry=$mr ?" "yes"
        [[ "$ok" == "yes" ]] || continue
        f2b_set_key bantime "$bt"; f2b_set_key findtime "$ft"; f2b_set_key maxretry "$mr"
        f2b_reload; log "Settings applied."; audit "F2B settings bantime=$bt findtime=$ft maxretry=$mr"
        ;;
      7) echo; tail -30 /var/log/fail2ban.log 2>/dev/null | sed 's/^/  /' || echo "  (log unavailable)";;
      8)
        local ok; ask_yn ok "Restart the fail2ban service?" "no"
        [[ "$ok" == "yes" ]] && { systemctl restart fail2ban; log "fail2ban: $(systemctl is-active fail2ban)"; audit "F2B restart"; }
        ;;
      0) return 0;;
    esac
  done
}

#=== ownCloud Infinite Scale (ocis_full from GitHub) ============================
ensure_git() {
  command -v git >/dev/null && return 0
  log "Installing prerequisite: git"
  DEBIAN_FRONTEND=noninteractive apt-get update -y && DEBIAN_FRONTEND=noninteractive apt-get install -y git
}
valid_ipv4() { local IFS=. o; local -a oct
  [[ "$1" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
  read -ra oct <<< "$1"; for o in "${oct[@]}"; do (( 10#$o <= 255 )) || return 1; done
}
oc_latest_tag() { # oc_latest_tag [X.Y] -> highest FINAL release tag (release candidates excluded)
  local within=${1:-} t
  t=$(git ls-remote --tags --refs "$OCIS_REPO" 'refs/tags/v*' 2>/dev/null | sed 's#.*refs/tags/v##' \
      | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | grep -E "^${within//./\\.}" | sort -V | tail -1 || true)
  echo "$t"
}
oc_branch() { cat "$OCIS_DIR/.manager-branch" 2>/dev/null || echo "stable-$(oc_env OCIS_DOCKER_TAG | cut -d. -f1,2)"; }
oc_certs_mountpoint() { docker volume inspect -f '{{.Mountpoint}}' ocis_full_certs 2>/dev/null || true; }
oc_backup_certs() { # keep Traefik's acme.json across uninstall/reinstall (Let's Encrypt rate limits)
  local mp dom bak="$STATE_DIR/ocis-cert-backup"
  mp=$(oc_certs_mountpoint); dom=$(oc_env OCIS_DOMAIN)
  [[ -n "$mp" && -s "$mp/acme.json" && -n "$dom" ]] || return 0
  rm -rf "$bak"; mkdir -p "$bak"
  cp -a "$mp/acme.json" "$bak/acme.json"; echo "$dom" > "$bak/domain"; chmod -R go-rwx "$bak"
  log "TLS certificates backed up to $bak — reused automatically on reinstall of $dom."
}
oc_restore_certs() { # oc_restore_certs DOMAIN  (run after 'compose create', before 'up')
  local bak="$STATE_DIR/ocis-cert-backup" mp
  [[ -s "$bak/acme.json" && "$(cat "$bak/domain" 2>/dev/null)" == "$1" ]] || return 0
  mp=$(oc_certs_mountpoint); [[ -n "$mp" ]] || return 0
  install -m 600 "$bak/acme.json" "$mp/acme.json"
  log "Restored previous TLS certificates for $1 (no new Let's Encrypt request needed)."
}
oc_kept_volumes() { docker volume ls -q 2>/dev/null | grep -E '^ocis_full_(ocis-data|ocis-config)$' || true; }
ufw_active() { command -v ufw >/dev/null && ufw status 2>/dev/null | grep "Status: active" >/dev/null; }
oc_url_code() { # HTTP status of https://DOMAIN served locally (TLS validity not required)
  curl -s -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 5 -k --resolve "$1:443:127.0.0.1" "https://$1/" 2>/dev/null || true
}
oc_cert_trusted() { curl -s -o /dev/null --noproxy '*' --max-time 5 --resolve "$1:443:127.0.0.1" "https://$1/" 2>/dev/null; }
oc_edge_config() { # ownCloud's own Traefik is switched off: the shared web proxy serves its domains
  cat > "$OCIS_DIR/$OCIS_EDGE_OVERRIDE" <<'YML'
---
# Added by jitsi-wg-manager: the shared web proxy (/opt/edge) replaces this deployment's Traefik,
# so Jitsi Meet and ownCloud can both use ports 80/443 with their own domains and certificates.
services:
  traefik:
    profiles: ["manager-disabled"]
YML
  local cf; cf=$(env_get "$OCIS_DIR/.env" COMPOSE_FILE)
  [[ ":$cf:" == *":$OCIS_EDGE_OVERRIDE:"* ]] || env_put "$OCIS_DIR/.env" COMPOSE_FILE "$cf:$OCIS_EDGE_OVERRIDE"
}
oc_down() { # the proxy leaves ownCloud's networks first, or 'down' could not remove them
  edge_apply without-owncloud || true
  compose_at "$OCIS_DIR" down
}
OCIS_COLLAB_OVERRIDE="manager-collabora.yml"
oc_collab_config() { # the collaboration service must advertise its ownCloud-network address
  # It joins two networks (ocis-net and Collabora's internal one) and, listening on 0.0.0.0, registers
  # with ownCloud using the address of whichever interface Docker made first (not guaranteed). When
  # that is the internal network, ownCloud cannot reach it and opening any document fails with
  # "Error contacting the requested application". Listening on a name that exists only on ocis-net
  # makes the registered address always the reachable one.
  local env="$OCIS_DIR/.env" cf; cf=$(env_get "$env" COMPOSE_FILE)
  if [[ -n "$(oc_env COLLABORA)" ]]; then
    cat > "$OCIS_DIR/$OCIS_COLLAB_OVERRIDE" <<'YML'
---
# Added by jitsi-wg-manager: the collaboration service registers with ownCloud under a name that
# exists only on ocis-net, so ownCloud can always reach it (documents open).
services:
  collaboration:
    networks:
      ocis-net:
        aliases: [collaboration-ocis]
    environment:
      COLLABORATION_GRPC_ADDR: collaboration-ocis:9301
YML
    [[ ":$cf:" == *":$OCIS_COLLAB_OVERRIDE:"* ]] || env_put "$env" COMPOSE_FILE "$cf:$OCIS_COLLAB_OVERRIDE"
  else
    [[ ":$cf:" == *":$OCIS_COLLAB_OVERRIDE:"* ]] && env_put "$env" COMPOSE_FILE "${cf//:$OCIS_COLLAB_OVERRIDE/}"
    rm -f "$OCIS_DIR/$OCIS_COLLAB_OVERRIDE"
  fi
  return 0
}
oc_collab_ok() { # the collaboration service listens on its ocis-net name, so ownCloud can reach it
  local addr; addr=$(cd "$OCIS_DIR" && docker compose exec -T collaboration printenv COLLABORATION_GRPC_ADDR </dev/null 2>/dev/null || true)
  [[ "${addr//$'\r'/}" == collaboration-ocis:9301 ]]
}
oc_idm_listening() { # ownCloud's user directory answers on its network port (needed by Keycloak and ownCloud)
  local o; o=$(cd "$OCIS_DIR" && docker compose exec -T ocis sh -c 'netstat -tln 2>/dev/null' </dev/null 2>/dev/null || true)
  grep -q ':9235 ' <<<"$o"
}
oc_idm_prepare() { # the directory's data folder must exist before its first start
  # (it is normally created as a side effect of generating its own certificate, which the
  #  manager now supplies) — created as ownCloud's own user, in its data volume or folder
  compose_at "$OCIS_DIR" run --rm --no-deps -T --entrypoint mkdir ocis -p /var/lib/ocis/idm </dev/null >/dev/null 2>&1
}
oc_up() { # create ownCloud's networks, attach the shared proxy to them, then start
  oc_collab_config
  if [[ -n "$(oc_env KEYCLOAK)" ]]; then oc_kc_override || return 1; fi
  compose_at "$OCIS_DIR" create || return 1
  if [[ -n "$(oc_env KEYCLOAK)" ]]; then
    oc_idm_prepare || { warn "Could not prepare the user directory's data folder."; gate_fail "User directory" "data folder could not be created"; return 1; }
  fi
  edge_apply || return 1
  compose_at "$OCIS_DIR" up -d || return 1
  if [[ -n "$(oc_env KEYCLOAK)" ]]; then   # wait for the directory; an earlier failed start needs one restart
    local i ok=no
    for i in $(seq 1 24); do oc_idm_listening && { ok=yes; break; }; ui_wait 5 "Waiting for ownCloud's user directory"; done
    if [[ $ok == no ]]; then
      log "Restarting ownCloud once so its user directory starts."
      compose_at "$OCIS_DIR" restart ocis || return 1
      for i in $(seq 1 24); do oc_idm_listening && { ok=yes; break; }; ui_wait 5 "Waiting for ownCloud's user directory"; done
    fi
    if [[ $ok == yes ]]; then gate_pass "User directory" "ownCloud's directory is running and reachable by Keycloak (LDAPS)"
    else gate_fail "User directory" "not running — see: docker compose logs ocis | grep idm"; return 1; fi
  fi
  if [[ -n "$(oc_env COLLABORA)" ]] && ! oc_collab_ok; then
    log "Restarting the collaboration service with its ownCloud-network address."
    compose_at "$OCIS_DIR" up -d --force-recreate --no-deps collaboration || return 1
  fi
  if [[ -n "$(oc_env COLLABORA)" ]]; then
    if oc_collab_ok; then gate_pass "Collaboration service" "reachable by ownCloud (documents open)"
    else gate_fail "Collaboration service" "not reachable by ownCloud — documents would not open"; fi
  fi
}
edge_wait_cert() { # edge_wait_cert DOMAIN SINCE -> 0 trusted | 1 not in time | 2 Let's Encrypt refused
  local i
  for i in $(seq 1 36); do
    oc_cert_trusted "$1" && return 0
    edge_le_failed "$1" "$2" && return 2
    ui_wait 5 "Waiting for the Let's Encrypt certificate of $1"
  done
  return 1
}
edge_cert_gate() { # edge_cert_gate DOMAIN [SINCE] -> 0 trusted certificate | 1 stop (user choice or timeout)
  local d=$1 since=${2:-} rc r ip4
  [[ -n "$since" ]] || since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  ip4=$(public_ipv4)
  while true; do
    rc=0; edge_wait_cert "$d" "$since" || rc=$?
    case $rc in
      0) gate_pass "Certificate $d" "Let's Encrypt, trusted"; return 0 ;;
      1) warn "No trusted certificate for $d after 3 minutes."; note "Check: docker logs $EDGE_CTR"
         gate_fail "Certificate $d" "no trusted certificate after 3 minutes"; return 1 ;;
    esac
    edge_le_diagnose "$d" "$since" "$ip4"
    gate_fail "Certificate $d" "Let's Encrypt refused (reason above)"
    choose r "Certificate request for $d failed — what now?" "Stop here" \
      "Retry the certificate request (after fixing the cause above)"
    [[ $r -eq 1 ]] || return 1
    since=$(date -u +%Y-%m-%dT%H:%M:%SZ); edge_retry_cert
  done
}
oc_install_stop() {
  install_stop "ownCloud" "$1" "Configuration is kept in $OCIS_DIR — fix the cause, then use ownCloud → Start, or uninstall and run the wizard again."
}

# Office isolation: 0 = verified isolated, 1 = NOT isolated, 2 = cannot check (not running)
OC_ISO_DETAIL=""
oc_verify_isolation() {
  local cid nets n rc
  cid=$(cd "$OCIS_DIR" 2>/dev/null && docker compose ps -q collabora 2>/dev/null || true)
  [[ -n "$cid" ]] || { OC_ISO_DETAIL="Collabora is not running"; return 2; }
  nets=$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$cid" 2>/dev/null || true)
  [[ -n "$nets" ]] || { OC_ISO_DETAIL="could not read container networks"; return 2; }
  for n in $nets; do
    [[ "$(docker network inspect -f '{{.Internal}}' "$n" 2>/dev/null)" == "true" ]] \
      || { OC_ISO_DETAIL="network '$n' has a route to the internet"; return 1; }
  done
  rc=0
  docker exec "$cid" bash -c 'command -v timeout >/dev/null || exit 99
    timeout 5 bash -c "exec 3<>/dev/tcp/1.1.1.1/443"' >/dev/null 2>&1 || rc=$?
  case $rc in
    0)  OC_ISO_DETAIL="outbound test connection SUCCEEDED"; return 1 ;;
    99) OC_ISO_DETAIL="networks internal-only (${nets% }); live probe unavailable in image" ;;
    *)  OC_ISO_DETAIL="networks internal-only (${nets% }); outbound test connection blocked" ;;
  esac
  return 0
}
oc_isolation_line() {
  oc_has_office || { echo "no office suite installed"; return 0; }
  local rc=0; oc_verify_isolation || rc=$?
  case $rc in
    0) echo "ISOLATED (verified) — $OC_ISO_DETAIL" ;;
    1) echo "NOT ISOLATED — $OC_ISO_DETAIL" ;;
    *) echo "not checked — $OC_ISO_DETAIL" ;;
  esac
}
oc_wait_ready() { # oc_wait_ready DOMAIN -> waits up to ~3 min for the web UI
  local i code
  for i in $(seq 1 36); do
    code=$(oc_url_code "$1")
    [[ "$code" =~ ^(200|301|302|303|401)$ ]] && { gate_pass "ownCloud web UI" "https://$1 answers"; return 0; }
    (( i % 6 == 0 )) && log "Waiting for ownCloud to come up ($((i * 5))s)..."
    ui_wait 5 "Waiting for ownCloud to answer on https://$1"
  done
  gate_fail "ownCloud web UI" "no answer on https://$1 after 3 minutes (last HTTP code: ${code:-none})"
  return 1
}
prompt_oc_password() { # sets PASS_RESULT; single quotes are refused (they would break .env quoting)
  while true; do
    prompt_password
    [[ "$PASS_RESULT" == *"'"* ]] && { echo "    Single quotes (') are not allowed here — try again."; continue; }
    return 0
  done
}

#=== ownCloud two-factor login: Keycloak (login server) + one-time codes =========
# ownCloud Infinite Scale's own login has no second factor. Its official deployment ships Keycloak
# as an optional login server (keycloak.yml); this manager switches it on, removes the upstream demo
# accounts, and makes every account set up an authenticator app (TOTP) at its first login.
OCIS_KC_OVERRIDE="manager-keycloak.yml"
OC_KC_KEEP="$STATE_DIR/owncloud-keycloak.keep"   # secrets of a kept (uninstalled) Keycloak database
oc_kc_enabled() { is_oc_installed && [[ -n "$(oc_env KEYCLOAK)" ]]; }
oc_kc_domain()  { oc_env KEYCLOAK_DOMAIN; }
oc_kc_sanitize_realm() { # FILE: upstream realm -> no demo accounts, password + one-time code for everyone
  command -v python3 >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y python3-minimal >/dev/null 2>&1 || true
  command -v python3 >/dev/null || { warn "python3 is needed to prepare the Keycloak settings."; return 1; }
  python3 - "$1" <<'PY'
import json, sys
p = sys.argv[1]
r = json.load(open(p))
r['users'] = []                 # upstream demo accounts (admin, einstein, marie, ...) have published passwords
r['browserFlow'] = 'browser'    # password, then the one-time code (the upstream step-up flow asked it only on demand)
r['bruteForceProtected'] = True
r['registrationAllowed'] = False
found = False
for a in r.get('requiredActions', []):
    if a.get('alias') == 'CONFIGURE_TOTP':
        a['enabled'] = True; a['defaultAction'] = True; found = True
if not found:
    sys.exit('CONFIGURE_TOTP required action missing in the realm file')
json.dump(r, open(p, 'w'), indent=1)
PY
}
oc_kc_config() { # oc_kc_config LOGIN_DOMAIN -> settings, cleaned realm, hardening (before the first start)
  local env="$OCIS_DIR/.env" cf dbpw="" adpw=""
  env_put "$env" KEYCLOAK ":keycloak.yml"
  env_put "$env" KEYCLOAK_DOMAIN "$1"
  env_put "$env" KEYCLOAK_REALM "oCIS"
  env_put "$env" KEYCLOAK_ADMIN_USER "kcadmin"
  if [[ -f "$OC_KC_KEEP" ]] && docker volume inspect ocis_full_keycloak_postgres_data >/dev/null 2>&1; then
    dbpw=$(env_get "$OC_KC_KEEP" KEYCLOAK_DB_PASSWORD); adpw=$(env_get "$OC_KC_KEEP" KEYCLOAK_ADMIN_PASSWORD)
  fi
  env_put "$env" KEYCLOAK_ADMIN_PASSWORD "${adpw:-$(randpw)}"
  env_put "$env" KEYCLOAK_DB_PASSWORD "${dbpw:-$(randpw)}"
  oc_kc_sanitize_realm "$OCIS_DIR/config/keycloak/ocis-realm.dist.json" || return 1
  oc_kc_override
}
OC_IDM_CERT_DIR_REL="config/manager-idm"
oc_kc_idm_cert() { # certificate for ownCloud's user directory, valid for its network name "ocis"
  local d="$OCIS_DIR/$OC_IDM_CERT_DIR_REL"
  if [[ -s "$d/idm.crt" && -s "$d/idm.key" ]] && openssl x509 -in "$d/idm.crt" -noout -checkend 2592000 >/dev/null 2>&1; then return 0; fi
  mkdir -p "$d"; chmod 755 "$d"
  openssl req -x509 -newkey rsa:3072 -nodes -days 3650 -subj "/CN=ocis" \
    -addext "subjectAltName=DNS:ocis,DNS:localhost,IP:127.0.0.1" \
    -keyout "$d/idm.key" -out "$d/idm.crt" >/dev/null 2>&1 || { warn "Could not create the user-directory certificate."; return 1; }
  chmod 644 "$d/idm.crt"; chown 1000:1000 "$d/idm.key" 2>/dev/null || true; chmod 600 "$d/idm.key"   # ownCloud runs as uid 1000
}
oc_kc_override() { # (re)written on every start: older two-factor installs get new fixes too
  oc_kc_idm_cert || return 1
  cat > "$OCIS_DIR/$OCIS_KC_OVERRIDE" <<'YML'
---
# Added by jitsi-wg-manager:
# - a random database password (upstream uses "keycloak");
# - Keycloak's admin console reachable only from the VPN subnets (WireGuard 10.7.0.x, OpenVPN 10.8.0.x);
# - ownCloud's user directory (LDAPS) reachable on ocis-net with a certificate for the name "ocis", so
#   Keycloak can sign in accounts created in ownCloud's admin screen (read-only, still with a one-time code).
services:
  ocis:
    environment:
      IDM_LDAPS_ADDR: "0.0.0.0:9235"
      IDM_LDAPS_CERT: /etc/ocis-manager/idm.crt
      IDM_LDAPS_KEY: /etc/ocis-manager/idm.key
      OCIS_LDAP_CACERT: /etc/ocis-manager/idm.crt
    volumes:
      - ./config/manager-idm:/etc/ocis-manager:ro
  postgres:
    environment:
      POSTGRES_PASSWORD: "${KEYCLOAK_DB_PASSWORD}"
  keycloak:
    environment:
      KC_DB_PASSWORD: "${KEYCLOAK_DB_PASSWORD}"
    volumes:
      - ./config/manager-idm/idm.crt:/opt/keycloak/conf/truststores/ocis-idm.crt:ro
    labels:
      - "traefik.http.routers.keycloak-admin.entrypoints=https"
      - "traefik.http.routers.keycloak-admin.rule=Host(`${KEYCLOAK_DOMAIN}`) && (PathPrefix(`/admin`) || PathPrefix(`/realms/master`))"
      - "traefik.http.routers.keycloak-admin.priority=1000"
      - "traefik.http.routers.keycloak-admin.tls.certresolver=http"
      - "traefik.http.routers.keycloak-admin.service=keycloak"
      - "traefik.http.routers.keycloak-admin.middlewares=keycloak-vpn-only"
      - "traefik.http.middlewares.keycloak-vpn-only.ipallowlist.sourcerange=10.7.0.0/24,10.8.0.0/24"
YML
  local env="$OCIS_DIR/.env" cf; cf=$(env_get "$env" COMPOSE_FILE)
  [[ ":$cf:" == *":$OCIS_KC_OVERRIDE:"* ]] || env_put "$env" COMPOSE_FILE "$cf:$OCIS_KC_OVERRIDE"
}
kc_adm() { # Keycloak's admin CLI inside its container (signs in as the bootstrap admin first)
  local cfg=/tmp/manager-kcadm.config
  (cd "$OCIS_DIR" && docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh config credentials \
      --server http://localhost:8080 --realm master --user "$(oc_env KEYCLOAK_ADMIN_USER)" \
      --password "$(oc_env KEYCLOAK_ADMIN_PASSWORD)" --config "$cfg" </dev/null >/dev/null 2>&1) || return 1
  (cd "$OCIS_DIR" && docker compose exec -T keycloak /opt/keycloak/bin/kcadm.sh "$@" --config "$cfg" </dev/null)
}
kc_directory_ok() { # Keycloak can search ownCloud's user directory (a user search goes through the LDAP link)
  local o; o=$(kc_adm get users -r oCIS -q search=admin -q max=5 --fields username 2>&1) || return 1
  grep -q '"username"' <<<"$o"
}
kc_user_table() { # "username<TAB>here|owncloud" — owncloud = account created in ownCloud's admin screen
  kc_adm get users -r oCIS -q max=2000 --fields username,federationLink 2>/dev/null \
    | python3 -c 'import json,sys
for u in json.load(sys.stdin): print(u["username"] + "\t" + ("owncloud" if u.get("federationLink") else "here"))' 2>/dev/null | sort || true
}
kc_user_source() { local t; t=$(kc_user_table); awk -F'\t' -v u="$1" '$1==u {print $2}' <<<"$t"; }
kc_link_directory() { # Keycloak signs in accounts created in ownCloud's admin screen (read-only), always with a code
  local t pw rid comps fl ex
  comps=$(kc_adm get components -r oCIS -q name=owncloud-users --fields id 2>/dev/null || true)
  if ! grep -q '"id"' <<<"$comps"; then
    pw=$(cd "$OCIS_DIR" && docker compose exec -T ocis sh -c "awk '/idp_password:/ {print \$2}' /etc/ocis/ocis.yaml" </dev/null 2>/dev/null | tr -d '\r"' || true)
    [[ -n "$pw" ]] || { warn "Could not read ownCloud's directory service password."; return 1; }
    rid=$(kc_adm get realms/oCIS --fields id 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' 2>/dev/null || true)
    [[ -n "$rid" ]] || { warn "Could not read the Keycloak realm."; return 1; }
    kc_adm create components -r oCIS -s name=owncloud-users -s providerId=ldap \
      -s providerType=org.keycloak.storage.UserStorageProvider -s "parentId=$rid" \
      -s 'config.enabled=["true"]' -s 'config.vendor=["other"]' -s 'config.connectionUrl=["ldaps://ocis:9235"]' \
      -s 'config.useTruststoreSpi=["always"]' -s 'config.authType=["simple"]' \
      -s 'config.bindDn=["uid=idp,ou=sysusers,o=libregraph-idm"]' -s "config.bindCredential=[\"$pw\"]" \
      -s 'config.usersDn=["ou=users,o=libregraph-idm"]' -s 'config.searchScope=["1"]' \
      -s 'config.userObjectClasses=["inetOrgPerson"]' -s 'config.usernameLDAPAttribute=["uid"]' \
      -s 'config.rdnLDAPAttribute=["uid"]' -s 'config.uuidLDAPAttribute=["ownCloudUUID"]' \
      -s 'config.editMode=["READ_ONLY"]' -s 'config.importEnabled=["true"]' -s 'config.syncRegistrations=["false"]' \
      -s 'config.trustEmail=["true"]' -s 'config.pagination=["false"]' >/dev/null 2>&1 \
      || { warn "Could not connect Keycloak to ownCloud's user directory."; return 1; }
    log "Keycloak now signs in accounts created in ownCloud's admin screen (with a one-time code)."
  fi
  # every account gets regular ownCloud access (admins get ocisAdmin on top); without a role ownCloud refuses the login
  kc_adm add-roles -r oCIS --rname default-roles-ocis --rolename ocisUser >/dev/null 2>&1 || true
  # the built-in 'admin' account stays an ownCloud administrator whichever side Keycloak finds it on
  kc_is_admin admin || kc_adm add-roles -r oCIS --uusername admin --rolename ocisAdmin >/dev/null 2>&1 || true
  # the one-time code is required for everyone, not only for accounts that already set one up
  fl=$(kc_adm get authentication/flows/browser/executions -r oCIS 2>/dev/null || true)
  # (Keycloak's built-in flow can't be reordered, but an update may set "priority": the code step goes
  #  right after the password step, which it needs to know who is signing in)
  ex=$(python3 -c 'import json,sys
l = [e for e in json.load(sys.stdin) if e.get("level") == 1]
o = [e for e in l if "OTP" in (e.get("displayName") or "")]
pw = [e for e in l if e.get("providerId") == "auth-username-password-form"]
if o and pw:
    e, want = o[0], (pw[0].get("priority") or 10) + 10
    if e.get("requirement") != "REQUIRED" or (e.get("priority") or 0) <= (pw[0].get("priority") or 0):
        e["requirement"] = "REQUIRED"; e["priority"] = want; print(json.dumps(e))' <<<"$fl" 2>/dev/null || true)
  if [[ -n "$ex" ]]; then
    kc_adm update authentication/flows/browser/executions -r oCIS -b "$ex" >/dev/null 2>&1 || true
  fi
  return 0
}
kc_user_id() { kc_adm get users -r oCIS -q "username=$1" -q exact=true --fields id --format csv --noquotes 2>/dev/null | head -1 | tr -d '\r'; }
kc_users() { kc_user_table | cut -f1; }
# (outputs are captured before matching: 'grep -q' in a pipe would end it early, which pipefail reports as failure)
kc_user_exists() { local l; l=$(kc_users); grep -qx -- "$1" <<<"$l"; }
kc_is_admin() { local o; o=$(kc_adm get-roles -r oCIS --uusername "$1" 2>/dev/null || true); grep -q '"name" *: *"ocisAdmin"' <<<"$o"; }
kc_has_otp() { local id o; id=$(kc_user_id "$1"); [[ -n "$id" ]] || return 1
  o=$(kc_adm get "users/$id/credentials" -r oCIS 2>/dev/null || true); grep -q '"type" *: *"otp"' <<<"$o"; }
kc_user_add() { # kc_user_add USER PASSWORD EMAIL "First Last" admin|user
  local first=${4%% *} last=${4#* }
  [[ "$last" == "$4" ]] && last="$first"
  kc_adm create users -r oCIS -s "username=$1" -s enabled=true -s "email=$3" -s emailVerified=true \
    -s "firstName=$first" -s "lastName=$last" -s 'requiredActions=["CONFIGURE_TOTP"]' >/dev/null 2>&1 || return 1
  kc_adm set-password -r oCIS --username "$1" --new-password "$2" >/dev/null 2>&1 || return 1
  kc_adm add-roles -r oCIS --uusername "$1" --rolename "$([[ $5 == admin ]] && echo ocisAdmin || echo ocisUser)" >/dev/null 2>&1
}
kc_set_admin() { # kc_set_admin USER yes|no
  if [[ $2 == yes ]]; then kc_adm add-roles -r oCIS --uusername "$1" --rolename ocisAdmin >/dev/null 2>&1 \
      && kc_adm remove-roles -r oCIS --uusername "$1" --rolename ocisUser >/dev/null 2>&1 || true
  else kc_adm add-roles -r oCIS --uusername "$1" --rolename ocisUser >/dev/null 2>&1 \
      && kc_adm remove-roles -r oCIS --uusername "$1" --rolename ocisAdmin >/dev/null 2>&1; fi
}
kc_reset_otp() { # removes the user's authenticator; the next login asks to set one up again
  local id c; id=$(kc_user_id "$1"); [[ -n "$id" ]] || return 1
  while IFS= read -r c; do
    [[ -n "$c" ]] && kc_adm delete "users/$id/credentials/$c" -r oCIS >/dev/null 2>&1
  done < <(kc_adm get "users/$id/credentials" -r oCIS 2>/dev/null | python3 -c 'import json,sys; [print(c["id"]) for c in json.load(sys.stdin) if c.get("type")=="otp"]' 2>/dev/null || true)
  kc_adm update "users/$id" -r oCIS -s 'requiredActions=["CONFIGURE_TOTP"]' >/dev/null 2>&1
}
oc_kc_wait_ready() { # Keycloak answers its login discovery document through the proxy (first start imports the realm)
  local i kc; kc=$(oc_kc_domain)
  local o
  for i in $(seq 1 48); do
    o=$(curl -fsk --noproxy '*' --max-time 5 --resolve "$kc:443:127.0.0.1" \
      "https://$kc/realms/oCIS/.well-known/openid-configuration" 2>/dev/null || true)
    grep -q "\"issuer\":\"https://$kc/realms/oCIS\"" <<<"$o" && { gate_pass "Login server" "Keycloak answers on https://$kc"; return 0; }
    ui_wait 5 "Waiting for the Keycloak login server on https://$kc"
  done
  gate_fail "Login server" "Keycloak did not answer on https://$kc within 4 minutes"
  return 1
}
oc_kc_verify() { # gates after the first start: no demo accounts, ownCloud uses Keycloak, admin console not public
  local kc oc n code wk bad=0; kc=$(oc_kc_domain); oc=$(oc_env OCIS_DOMAIN)
  n=$(kc_user_table | awk -F'\t' '$2=="here" && $1!="admin"' | grep -c . || true)
  [[ "$n" -eq 0 ]] || { warn "Keycloak has $n unexpected account(s) — demo accounts must not exist."; bad=1; }
  wk=$(curl -fsk --noproxy '*' --max-time 5 --resolve "$oc:443:127.0.0.1" "https://$oc/.well-known/openid-configuration" 2>/dev/null || true)
  grep -q "https://$kc/realms/oCIS" <<<"$wk" || { warn "ownCloud does not send logins to Keycloak yet."; bad=1; }
  code=$(curl -sk -o /dev/null -w '%{http_code}' --noproxy '*' --max-time 5 --resolve "$kc:443:127.0.0.1" "https://$kc/admin/" 2>/dev/null || true)
  [[ "$code" == 403 ]] || { warn "Keycloak's admin console answered $code from outside the VPN (expected 403)."; bad=1; }
  local comps; comps=$(kc_adm get components -r oCIS -q name=owncloud-users --fields id 2>/dev/null || true)
  grep -q '"id"' <<<"$comps" || { warn "Keycloak is not connected to ownCloud's user directory (admin-screen accounts could not sign in)."; bad=1; }
  kc_directory_ok || { warn "Keycloak cannot read ownCloud's user directory (no account could be found)."; bad=1; }
  if [[ $bad -eq 0 ]]; then gate_pass "Two-factor login" "ownCloud signs in via https://$kc; code required; no demo accounts; console VPN-only"
  else gate_fail "Two-factor login" "see the messages above"; fi
  return $bad
}
oc_kc_users_menu() {
  is_oc_running || { warn "ownCloud is not running — start it first."; return 0; }
  kc_adm get realms/oCIS --fields realm >/dev/null 2>&1 || { warn "Cannot reach Keycloak's admin interface (is the keycloak container up?)."; return 0; }
  kc_link_directory || true
  while true; do
    hdr "ownCloud accounts & two-factor login (Keycloak)"
    note "Every account sets up an authenticator app (one-time codes) at its first login."
    note "Accounts can be made here, or in ownCloud's admin screen (Users) — both sign in with a code."
    note "Admin rights are set HERE (the role picked in ownCloud's admin screen is replaced at each login)."
    local r; choose r "Accounts:" "Back" "Add account" "List accounts (signed in at least once)" "Reset password" \
      "Reset two-factor (lost phone)" "Admin rights (make admin / regular user)" "Remove account"
    case $r in
      0) return 0 ;;
      1) local u="" em="" nm="" mk="no"
         prompt_username u "New username"; u=${u,,}
         if kc_user_exists "$u"; then warn "'$u' already exists."; continue; fi
         prompt_email em "Email address"
         prompt_str nm "Full name" "$u"
         ask_yn mk "Make '$u' an ownCloud administrator?" "no"
         prompt_oc_password; local p="${PASS_RESULT:-$(randpw)}"
         if kc_user_add "$u" "$p" "$em" "$nm" "$([[ $mk == yes ]] && echo admin || echo user)"; then
           log "Account '$u' created — at first login it scans a QR code with an authenticator app."
           [[ -z "$PASS_RESULT" ]] && log "Auto-generated password for '$u': $p   <-- SAVE NOW"
           audit "OWNCLOUD-KC add $u admin=$mk"
         else warn "Could not create '$u' — see: docker logs of the keycloak container."; fi ;;
      2) echo; echo "  Accounts (Keycloak realm oCIS):"
         local x n=0
         local src
         while IFS=$'\t' read -r x src; do
           [[ -n "$x" ]] || continue; n=$((n+1))
           printf "    %d) %-20s %-6s %-21s two-factor: %s\n" "$n" "$x" "$(kc_is_admin "$x" && echo admin || echo user)" \
             "$([[ $src == owncloud ]] && echo "(from ownCloud)" || echo "(made here)")" \
             "$(kc_has_otp "$x" && echo "set up" || echo "not yet (asked at next login)")"
         done < <(kc_user_table)
         [[ $n -eq 0 ]] && echo "    (none)"
         note "Accounts made in ownCloud's admin screen appear here after their first sign-in." ;;
      3|4|5|6)
         mapfile -t ul < <(kc_users)
         [[ ${#ul[@]} -gt 0 ]] || { warn "No accounts."; continue; }
         local sel; choose sel "Select the account:" "Back" "${ul[@]}"
         [[ $sel -eq 0 ]] && continue
         local u="${ul[$((sel-1))]}" ok
         if [[ ( $r -eq 3 || $r -eq 6 ) && "$(kc_user_source "$u")" == owncloud ]]; then
           warn "'$u' was created in ownCloud's admin screen: $([[ $r -eq 3 ]] && echo "change its password" || echo "remove it") there (Users)."
           pause; continue
         fi
         case $r in
           3) prompt_oc_password; local p="${PASS_RESULT:-$(randpw)}"
              if kc_adm set-password -r oCIS --username "$u" --new-password "$p" >/dev/null 2>&1; then
                log "Password changed for '$u'."; [[ -z "$PASS_RESULT" ]] && log "New password: $p   <-- SAVE NOW"
                audit "OWNCLOUD-KC passwd $u"
              else warn "Password change failed for '$u'."; fi ;;
           4) ask_yn ok "Remove '$u''s authenticator? The next login asks to scan a new QR code." "yes"
              [[ "$ok" == yes ]] || continue
              if kc_reset_otp "$u"; then log "Two-factor reset for '$u'."; audit "OWNCLOUD-KC otp-reset $u"
              else warn "Two-factor reset failed for '$u'."; fi ;;
           5) if kc_is_admin "$u"; then ask_yn ok "Make '$u' a regular user?" "no"; [[ "$ok" == yes ]] && kc_set_admin "$u" no
              else ask_yn ok "Make '$u' an ownCloud administrator?" "yes"; [[ "$ok" == yes ]] && kc_set_admin "$u" yes; fi
              [[ "$ok" == yes ]] && { log "Rights changed for '$u' (applies at their next login)."; audit "OWNCLOUD-KC role $u"; } ;;
           6) warn "Removes the login. The user's files stay in ownCloud until an admin deletes the account there."
              ask_yn ok "Really remove '$u'?" "no"; [[ "$ok" == yes ]] || continue
              local id; id=$(kc_user_id "$u")
              if [[ -n "$id" ]] && kc_adm delete "users/$id" -r oCIS >/dev/null 2>&1; then log "Account '$u' removed."; audit "OWNCLOUD-KC remove $u"
              else warn "Removal failed for '$u'."; fi ;;
         esac ;;
    esac
    pause
  done
}

oc_install() {
  local OC_DOMAIN="" OC_EMAIL="" OC_ADMIN_PASS="" OC_OFFICE="collabora" OC_OFFICE_DOMAIN=""
  local OC_OFFICE_PASS="" OC_TIKA="yes" OC_CLAMAV="no" OC_DATA_MODE="volumes" OC_DATA_PATH=""
  local OC_SMTP="off" OC_SMTP_HOST="" OC_SMTP_PORT="587" OC_SMTP_SENDER="" OC_SMTP_USER=""
  local OC_SMTP_PASS="" OC_SMTP_AUTH="auto" OC_SMTP_ENC="starttls" OC_REUSE="fresh"
  local OC_MFA="no" OC_KC_DOMAIN=""
  local r mem_mb

  mem_mb=$(awk '/MemTotal/ {print int($2 / 1024)}' /proc/meminfo)
  if (( mem_mb < 2000 )); then
    warn "Only ${mem_mb} MB RAM — ownCloud needs at least 4 GB (ownCloud recommends 4-6 GB)."; pause; return 0
  elif (( mem_mb < 4000 )); then
    warn "Only ${mem_mb} MB RAM — ownCloud recommends 4-6 GB; expect slowness, especially with Collabora."
    local go; ask_yn go "Continue anyway?" "no"; [[ "$go" == "yes" ]] || return 0
  fi
  if command -v docker >/dev/null && [[ -n "$(oc_kept_volumes)" ]]; then
    warn "Data kept from a previous ownCloud install was found (user files and accounts)."
    choose r "What should happen to it?" "Cancel" \
      "Reuse it — previous accounts AND previous admin password stay valid" \
      "Delete it and start completely fresh"
    case $r in 0) return 0 ;; 1) OC_REUSE="reuse" ;; 2) OC_REUSE="wipe" ;; esac
  fi

  while true; do
    title "ownCloud Infinite Scale — installation wizard"
    note "Q1 — Public address of your ownCloud. DNS must already point to this server."
    while true; do
      prompt_fqdn OC_DOMAIN "ownCloud domain (FQDN)"
      local used; used=$(domain_in_use "$OC_DOMAIN" || true)
      [[ -z "$used" || "$used" == ownCloud ]] && break
      echo "    $OC_DOMAIN is already used by $used on this server — each web app needs its own domain."
      OC_DOMAIN=""
    done
    note "Q2 — Let's Encrypt sends certificate expiry notices here."
    prompt_email OC_EMAIL "Email for certificate notices"
    note "Q2b — Two-factor login: password + a 6-digit code from an authenticator app."
    note "      Uses Keycloak as login server: one more domain, about 1 GB more RAM, and"
    note "      accounts are then managed in this menu (ownCloud → Accounts & two-factor login)."
    ask_yn OC_MFA "Require two-factor login (Keycloak + one-time codes)?" "$OC_MFA"
    if [[ "$OC_MFA" == yes ]]; then
      (( mem_mb < 5000 )) && warn "Only ${mem_mb} MB RAM — with Keycloak about 5 GB or more is recommended."
      while true; do
        prompt_fqdn OC_KC_DOMAIN "Login domain (FQDN, e.g. login.example.com)"
        if [[ "$OC_KC_DOMAIN" == "$OC_DOMAIN" ]]; then echo "    Must differ from the ownCloud domain."
        elif [[ -n "$(domain_in_use "$OC_KC_DOMAIN" || true)" && "$(domain_in_use "$OC_KC_DOMAIN")" != *Keycloak* ]]; then
          echo "    Already used by $(domain_in_use "$OC_KC_DOMAIN")."
        else break; fi
        OC_KC_DOMAIN=""
      done
    fi
    if [[ "$OC_REUSE" == "reuse" ]]; then
      note "Q3 — Skipped: the reused data keeps its existing admin password."
    else
      note "Q3 — Password of the 'admin' account$([[ "$OC_MFA" == yes ]] && echo " (signs in on the Keycloak login page, then sets up its code)")."
      prompt_oc_password; OC_ADMIN_PASS="$PASS_RESULT"
    fi
    note "Q4 — Web office for editing documents in the browser. Collabora runs on an"
    note "     internal-only network: it cannot reach the internet, so documents never leave."
    choose r "Web office suite:" "Back — cancel installation" \
      "Collabora Online — isolated, no internet access (Recommended)" \
      "None — files only (lightest)"
    case $r in 0) return 0 ;; 1) OC_OFFICE="collabora" ;; 2) OC_OFFICE="none" ;; esac
    if [[ "$OC_OFFICE" == "collabora" ]]; then
      while true; do
        prompt_fqdn OC_OFFICE_DOMAIN "Collabora domain (FQDN, e.g. office.example.com)"
        if [[ "$OC_OFFICE_DOMAIN" == "$OC_DOMAIN" || "$OC_OFFICE_DOMAIN" == "$OC_KC_DOMAIN" ]]; then echo "    Must differ from the ownCloud and login domains."
        elif [[ "$(domain_in_use "$OC_OFFICE_DOMAIN" || true)" == "Jitsi Meet" ]]; then echo "    Already used by Jitsi Meet."
        else break; fi
        OC_OFFICE_DOMAIN=""
      done
      note "Password for Collabora's admin console (user: admin)."
      prompt_oc_password; OC_OFFICE_PASS="$PASS_RESULT"
    fi
    note "Q5 — Full-text search inside documents (Apache Tika, runs locally)."
    ask_yn OC_TIKA "Enable full-text search?" "$OC_TIKA"
    note "Q6 — Antivirus scanning of uploads (ClamAV, local). Adds about 1-2 GB RAM."
    ask_yn OC_CLAMAV "Enable antivirus scanning?" "$OC_CLAMAV"
    note "Q7 — Where user files are stored."
    choose r "Data location:" "Back — cancel installation" \
      "Docker-managed volumes (recommended)" "A custom folder (e.g. a mounted data disk)"
    case $r in
      0) return 0 ;; 1) OC_DATA_MODE="volumes" ;;
      2) OC_DATA_MODE="path"
         while true; do
           prompt_str OC_DATA_PATH "Absolute folder path (data/ and config/ are created inside)" "${OC_DATA_PATH:-/srv/owncloud}"
           [[ "$OC_DATA_PATH" =~ ^/[A-Za-z0-9._/-]+$ && "$OC_DATA_PATH" != "/" ]] && break
           echo "    Use an absolute path of letters, digits, . _ - / only."; OC_DATA_PATH=""
         done ;;
    esac
    note "Q8 — Email notifications (shares, invitations). Off = nothing is sent."
    choose r "Notifications:" "Back — cancel installation" "Off (no email server)" "Configure an SMTP server"
    case $r in
      0) return 0 ;; 1) OC_SMTP="off" ;;
      2) OC_SMTP="on"
         while true; do
           prompt_str OC_SMTP_HOST "SMTP host (name or IPv4)"
           [[ "$OC_SMTP_HOST" =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]] && break
           valid_ipv4 "$OC_SMTP_HOST" && break
           echo "    Not a valid host name or IPv4 address."; OC_SMTP_HOST=""
         done
         choose r "Connection security:" "Back — cancel installation" \
           "STARTTLS (usually port 587)" "SSL/TLS (usually port 465)" "None (not recommended)"
         case $r in 0) return 0 ;; 1) OC_SMTP_ENC="starttls"; OC_SMTP_PORT=587 ;;
                    2) OC_SMTP_ENC="ssltls"; OC_SMTP_PORT=465 ;; 3) OC_SMTP_ENC="none"; OC_SMTP_PORT=25 ;; esac
         prompt_port OC_SMTP_PORT "SMTP port" "$OC_SMTP_PORT"
         prompt_email OC_SMTP_SENDER "Sender address"
         prompt_str OC_SMTP_USER "SMTP username (Enter = none)" ""
         if [[ -n "$OC_SMTP_USER" ]]; then
           while true; do
             read -srp "  SMTP password: " OC_SMTP_PASS || OC_SMTP_PASS=""; echo
             [[ -n "$OC_SMTP_PASS" && "$OC_SMTP_PASS" != *"'"* ]] && break
             echo "    Required, and single quotes (') are not allowed."
           done
         fi
         choose r "SMTP authentication:" "Back — cancel installation" \
           "Auto (negotiate)" "LOGIN" "PLAIN" "CRAM-MD5" "None"
         case $r in 0) return 0 ;; 1) OC_SMTP_AUTH=auto ;; 2) OC_SMTP_AUTH=login ;;
                    3) OC_SMTP_AUTH=plain ;; 4) OC_SMTP_AUTH=crammd5 ;; 5) OC_SMTP_AUTH=none ;; esac ;;
    esac

    echo
    cat <<EOF
  ┌─ Review ─────────────────────────────────────────────────────────
  │ ownCloud       : https://$OC_DOMAIN
  │ Two-factor     : $([[ "$OC_MFA" == yes ]] && echo "ON — Keycloak at https://$OC_KC_DOMAIN, code required for every account" || echo off)
  │ Admin password : $([[ "$OC_REUSE" == reuse ]] && echo "kept from previous install" || { [[ -n "$OC_ADMIN_PASS" ]] && echo user-set || echo auto-generate; })
  │ Web office     : $([[ "$OC_OFFICE" == collabora ]] && echo "Collabora at https://$OC_OFFICE_DOMAIN (isolated)" || echo none)
  │ Search / AV    : $OC_TIKA / $OC_CLAMAV
  │ Data           : $([[ "$OC_DATA_MODE" == path ]] && echo "$OC_DATA_PATH" || echo "Docker volumes")$([[ "$OC_REUSE" == wipe ]] && echo "  (previous data DELETED)")
  │ Notifications  : $([[ "$OC_SMTP" == on ]] && echo "$OC_SMTP_HOST:$OC_SMTP_PORT ($OC_SMTP_ENC)" || echo off)
  │ Privacy        : demo users OFF, Traefik dashboard OFF, certificate checks ON
  └──────────────────────────────────────────────────────────────────
EOF
    choose r "Confirm:" "Cancel — back to menu" "Install ownCloud" "Edit answers"
    case $r in 1) break ;; 2) continue ;; 0) return 0 ;; esac
  done

  gate_reset
  ui_step 1 5 "Pre-checks (DNS for Let's Encrypt, ports 80/443)"
  local doms=("$OC_DOMAIN"); [[ "$OC_OFFICE" == collabora ]] && doms+=("$OC_OFFICE_DOMAIN")
  [[ "$OC_MFA" == yes ]] && doms+=("$OC_KC_DOMAIN")
  local gd=0; gate_dns_interactive "$(public_ipv4)" "" "${doms[@]}" || gd=$?
  [[ $gd -eq 0 ]] || { log "Cancelled — nothing changed."; pause; return 0; }
  local owner; owner=$(web_port_owner)
  if [[ "$owner" == other:* ]]; then
    warn "Ports 80/443 are used by $(pretty_owner "$owner"), which this tool does not manage."
    note "Stop or reconfigure that software, then run the wizard again. Nothing was changed."; pause; return 0
  fi
  ui_step 2 5 "Docker Engine and git"
  ensure_docker || warn "Docker setup reported an error — verifying..."
  gate_docker || { oc_install_stop "Docker Engine"; return 0; }
  ensure_git || true
  command -v git >/dev/null || { oc_install_stop "installing git"; return 0; }
  if [[ "$OC_REUSE" == "wipe" ]]; then
    docker volume rm ocis_full_ocis-data ocis_full_ocis-config >/dev/null 2>&1 || true
    log "Previous ownCloud data deleted."
  fi

  ui_step 3 5 "Downloading the ownCloud deployment"
  title "Downloading ownCloud deployment from GitHub (owncloud/ocis)"
  local tag br tmp env
  tag=$(oc_latest_tag); tag=${tag:-$OCIS_FALLBACK_TAG}; br="stable-${tag%.*}"
  log "Latest final release: $tag — deployment branch $br"
  tmp=$(mktemp -d)
  if ! git clone -q --depth 1 --branch "$br" --filter=blob:none --sparse "$OCIS_REPO" "$tmp/src" \
     || ! git -C "$tmp/src" sparse-checkout set deployments/examples/ocis_full \
     || [[ ! -f "$tmp/src/deployments/examples/ocis_full/.env" ]]; then
    rm -rf "$tmp"; warn "Download failed — check internet access to github.com. Nothing installed."; pause; return 0
  fi
  rm -rf "$OCIS_DIR"; mkdir -p "$OCIS_BASE_DIR"
  cp -a "$tmp/src/deployments/examples/ocis_full" "$OCIS_DIR"; rm -rf "$tmp"
  echo "$br" > "$OCIS_DIR/.manager-branch"

  env="$OCIS_DIR/.env"
  [[ -n "$OC_ADMIN_PASS" || "$OC_REUSE" == "reuse" ]] || OC_ADMIN_PASS=$(randpw)
  [[ "$OC_OFFICE" != "collabora" || -n "$OC_OFFICE_PASS" ]] || OC_OFFICE_PASS=$(randpw)
  env_put "$env" INSECURE "false"        # explicit: collabora.yml defaults an UNSET value to true
  env_put "$env" SMTP_INSECURE "false"
  env_put "$env" TRAEFIK_ACME_MAIL "$OC_EMAIL"
  env_put "$env" TRAEFIK_DASHBOARD "false"
  env_put "$env" OCIS_DOCKER_IMAGE "owncloud/ocis"
  env_put "$env" OCIS_DOCKER_TAG "$tag"
  env_put "$env" OCIS_DOMAIN "$OC_DOMAIN"
  [[ -n "$OC_ADMIN_PASS" ]] && env_put "$env" ADMIN_PASSWORD "'$OC_ADMIN_PASS'"
  env_put "$env" DEMO_USERS "false"
  env_off "$env" ONLYOFFICE
  if [[ "$OC_OFFICE" == "collabora" ]]; then
    env_put "$env" COLLABORA ":collabora.yml"
    env_put "$env" COLLABORA_DOMAIN "$OC_OFFICE_DOMAIN"
    env_put "$env" COLLABORA_ADMIN_USER "admin"
    env_put "$env" COLLABORA_ADMIN_PASSWORD "'$OC_OFFICE_PASS'"
  else
    env_off "$env" COLLABORA
  fi
  if [[ "$OC_TIKA" == "yes" ]]; then env_put "$env" TIKA ":tika.yml"; else env_off "$env" TIKA; fi
  if [[ "$OC_CLAMAV" == "yes" ]]; then
    env_put "$env" CLAMAV ":clamav.yml"
    env_put "$env" START_ADDITIONAL_SERVICES '"notifications,antivirus"'
  fi
  if [[ "$OC_DATA_MODE" == "path" ]]; then
    mkdir -p "$OC_DATA_PATH/data" "$OC_DATA_PATH/config"
    chown -R 1000:1000 "$OC_DATA_PATH/data" "$OC_DATA_PATH/config"   # oCIS runs as uid 1000
    env_put "$env" OCIS_DATA_DIR "$OC_DATA_PATH/data"
    env_put "$env" OCIS_CONFIG_DIR "$OC_DATA_PATH/config"
  fi
  if [[ "$OC_SMTP" == "on" ]]; then
    env_put "$env" SMTP_HOST "$OC_SMTP_HOST"
    env_put "$env" SMTP_PORT "$OC_SMTP_PORT"
    env_put "$env" SMTP_SENDER "ownCloud <$OC_SMTP_SENDER>"
    env_put "$env" SMTP_USERNAME "$OC_SMTP_USER"
    env_put "$env" SMTP_PASSWORD "'$OC_SMTP_PASS'"
    env_put "$env" SMTP_AUTHENTICATION "$OC_SMTP_AUTH"
    env_put "$env" SMTP_ENCRYPTION "$OC_SMTP_ENC"
    # upstream ocis.yml does not pass password/auth/encryption into the container — add them
    cat > "$OCIS_DIR/$OCIS_SMTP_OVERRIDE" <<'EOF'
---
# Added by jitsi-wg-manager: wire SMTP settings that upstream ocis.yml does not pass through.
services:
  ocis:
    environment:
      NOTIFICATIONS_SMTP_PASSWORD: "${SMTP_PASSWORD}"
      NOTIFICATIONS_SMTP_AUTHENTICATION: "${SMTP_AUTHENTICATION}"
      NOTIFICATIONS_SMTP_ENCRYPTION: "${SMTP_ENCRYPTION}"
EOF
    env_put "$env" COMPOSE_FILE "$(env_get "$env" COMPOSE_FILE):$OCIS_SMTP_OVERRIDE"
  else
    env_put "$env" SMTP_SENDER "ownCloud <noreply@$OC_DOMAIN>"
  fi
  if [[ "$OC_MFA" == yes ]]; then
    oc_kc_config "$OC_KC_DOMAIN" || { oc_install_stop "preparing the two-factor login (Keycloak)"; return 0; }
  fi
  edge_set_email "$OC_EMAIL"
  oc_edge_config                       # served by the shared web proxy, next to Jitsi Meet
  chmod 600 "$env"

  if ! (cd "$OCIS_DIR" && docker compose config --quiet); then
    oc_install_stop "configuration check (docker compose config)"; return 0
  fi
  fw_sync || { oc_install_stop "firewall rules"; return 0; }
  ui_step 4 5 "Pulling images and starting ownCloud"
  title "Starting ownCloud (first start downloads images — this can take several minutes)"
  if ! compose_at "$OCIS_DIR" pull; then
    oc_install_stop "image download" ; return 0
  fi
  local since; since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  oc_up || { oc_install_stop "starting ownCloud and the shared web proxy"; return 0; }
  audit "OWNCLOUD started tag=$tag domain=$OC_DOMAIN office=$OC_OFFICE tika=$OC_TIKA clamav=$OC_CLAMAV data=$OC_DATA_MODE smtp=$OC_SMTP"

  ui_step 5 5 "Verifying web UI, certificates, login and office isolation"
  local ready="no" tls="no" iso="n/a"
  if [[ "$OC_MFA" == yes ]]; then
    oc_kc_wait_ready || { warn "The Keycloak login server did not answer on https://$OC_KC_DOMAIN."
      note "Logs: cd $OCIS_DIR && docker compose logs --tail=50 keycloak postgres"; oc_install_stop "login server start"; return 0; }
    gate_pass "Login server" "Keycloak answers on https://$OC_KC_DOMAIN"
    edge_cert_gate "$OC_KC_DOMAIN" "$since" || { oc_install_stop "TLS certificate for $OC_KC_DOMAIN"; return 0; }
    if ! kc_user_exists admin; then
      kc_user_add admin "$OC_ADMIN_PASS" "$OC_EMAIL" "ownCloud Admin" admin \
        || { oc_install_stop "creating the 'admin' login in Keycloak"; return 0; }
    fi
    kc_user_exists admin || { oc_install_stop "verifying the 'admin' login in Keycloak"; return 0; }
    gate_pass "Keycloak admin account" "'admin' — ownCloud administrator, sets up its code at first login"
    kc_link_directory || { oc_install_stop "connecting Keycloak to ownCloud's user directory"; return 0; }
    kc_directory_ok || { gate_fail "Admin-screen accounts" "Keycloak cannot read ownCloud's user directory"
      oc_install_stop "Keycloak reading ownCloud's user directory"; return 0; }
    gate_pass "Admin-screen accounts" "Keycloak reads ownCloud's user directory (read-only)"
  fi
  oc_wait_ready "$OC_DOMAIN" || { warn "ownCloud's web UI did not answer on https://$OC_DOMAIN."
    note "Logs: ownCloud menu → Info, URLs & logs"; oc_install_stop "web UI check"; return 0; }
  ready="yes"; gate_pass "ownCloud web UI" "https://$OC_DOMAIN answers"
  edge_cert_gate "$OC_DOMAIN" "$since" || { oc_install_stop "TLS certificate for $OC_DOMAIN"; return 0; }
  tls="trusted (Let's Encrypt)"
  if [[ "$OC_OFFICE" == "collabora" ]]; then
    local i h=""
    for i in $(seq 1 36); do
      h=$(docker inspect -f '{{.State.Health.Status}}' "$(cd "$OCIS_DIR" && docker compose ps -q collabora 2>/dev/null)" 2>/dev/null || true)
      [[ "$h" == healthy ]] && break
      ui_wait 5 "Waiting for Collabora Online to become healthy"
    done
    [[ "$h" == healthy ]] || { warn "Collabora Online is not healthy (status: ${h:-not running})."; oc_install_stop "Collabora health check"; return 0; }
    gate_pass "Collabora" "container healthy"
    oc_collab_ok || { warn "The collaboration service is not reachable by ownCloud — documents would not open."
      oc_install_stop "collaboration service network check"; return 0; }
    gate_pass "Collaboration service" "reachable by ownCloud (documents open)"
    edge_cert_gate "$OC_OFFICE_DOMAIN" "$since" || { oc_install_stop "TLS certificate for $OC_OFFICE_DOMAIN"; return 0; }
    local irc=0; oc_verify_isolation || irc=$?
    iso=$(oc_isolation_line)
    [[ $irc -eq 0 ]] || { warn "Office isolation check failed: $iso"; oc_install_stop "office isolation check"; return 0; }
    gate_pass "Office isolation" "$iso"
  fi
  if [[ "$OC_MFA" == yes ]]; then
    oc_kc_verify || { oc_install_stop "two-factor login check"; return 0; }
  fi
  audit "OWNCLOUD installed and verified domain=$OC_DOMAIN mfa=$OC_MFA"
  gate_summary "ownCloud install"
  save_report "owncloud-install" <<EOF
=========================================================
 OWNCLOUD INFINITE SCALE — INSTALLATION REPORT   $(date '+%F %H:%M %Z')
=========================================================
 URL             : https://$OC_DOMAIN   (web UI responding: $ready)
 Login           : admin / $([[ "$OC_REUSE" == reuse ]] && echo "<previous password>" || echo "$OC_ADMIN_PASS   <-- SAVE NOW")
 Release         : $tag (branch $br, from github.com/owncloud/ocis)
 TLS certificate : $tls
 Web office      : $([[ "$OC_OFFICE" == collabora ]] && echo "Collabora https://$OC_OFFICE_DOMAIN — console admin / $OC_OFFICE_PASS" || echo none)
 Office egress   : $iso
 Search / AV     : $OC_TIKA / $OC_CLAMAV
 Two-factor      : $([[ "$OC_MFA" == yes ]] && echo "ON — sign-in page https://$OC_KC_DOMAIN (Keycloak). At the first login each
                   account scans a QR code with an authenticator app (Aegis, FreeOTP, Google or
                   Microsoft Authenticator); afterwards it types the 6-digit code after the password.
 Accounts        : main menu 2 → Accounts & two-factor login (add, reset password, lost phone)
 Keycloak admin  : https://$OC_KC_DOMAIN/admin/ — from the VPN only; kcadmin / password in $OCIS_DIR/.env" || echo off)
 Data            : $([[ "$OC_DATA_MODE" == path ]] && echo "$OC_DATA_PATH" || echo "Docker volumes ocis_full_ocis-data / ocis_full_ocis-config")
 Notifications   : $([[ "$OC_SMTP" == on ]] && echo "$OC_SMTP_HOST:$OC_SMTP_PORT ($OC_SMTP_ENC)" || echo off)
 Install dir     : $OCIS_DIR   (.env inside, root-only)
 Containers      :
$(cd "$OCIS_DIR" && docker compose ps --format '   {{.Service}}: {{.Status}}' 2>/dev/null)
 Manage          : main menu 2 (start/stop, admin password, isolation check, update)
 Validation      :
$(gate_summary_plain)
=========================================================
EOF
  pause
}

OC_START_OK="no"   # result of the last oc_start (oc_start itself returns 0 so menus keep running)
oc_start() { # start, then verify step by step; stops at the first failed check
  gate_reset; OC_START_OK="no"
  local since step=""; since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  if ! oc_up; then step="starting the containers and the shared web proxy"
  elif oc_kc_enabled && ! oc_kc_wait_ready; then step="login server (Keycloak)"
  elif oc_kc_enabled && ! kc_link_directory; then gate_fail "Admin-screen accounts" "Keycloak could not connect to ownCloud's user directory"
    step="connecting Keycloak to ownCloud's user directory"
  elif oc_kc_enabled && ! kc_directory_ok; then gate_fail "Admin-screen accounts" "Keycloak cannot read ownCloud's user directory"
    step="Keycloak reading ownCloud's user directory"
  else
    oc_kc_enabled && gate_pass "Admin-screen accounts" "Keycloak reads ownCloud's user directory (read-only)"
    if ! oc_wait_ready "$(oc_env OCIS_DOMAIN)"; then step="ownCloud web UI"
    elif ! edge_cert_gate "$(oc_env OCIS_DOMAIN)" "$since"; then step="TLS certificate for $(oc_env OCIS_DOMAIN)"
    fi
  fi
  if [[ -n "$step" ]]; then
    install_stop "ownCloud start" "$step" "Fix the cause above, then use ownCloud → Start again."; return 0
  fi
  OC_START_OK="yes"; log "ownCloud started and verified."; audit "START owncloud"
  gate_summary "ownCloud start"
  return 0
}

oc_reset_admin() {
  warn "ownCloud must be fully shut down for a password reset — signed-in users are disconnected."
  local ok; ask_yn ok "Shut down ownCloud and reset the admin password now?" "no"
  [[ "$ok" == "yes" ]] || return 0
  local was_running="no" data cfg img rc=0
  is_oc_running && was_running="yes"
  oc_down || { warn "ownCloud could not be shut down — password NOT reset."; return 0; }
  data=$(oc_env OCIS_DATA_DIR);   data=${data:-ocis_full_ocis-data}
  cfg=$(oc_env OCIS_CONFIG_DIR);  cfg=${cfg:-ocis_full_ocis-config}
  img="$(oc_env OCIS_DOCKER_IMAGE):$(oc_env OCIS_DOCKER_TAG)"
  note "ownCloud's own reset tool starts now — type the NEW admin password when it asks."
  docker run -it --rm -v "$data:/var/lib/ocis" -v "$cfg:/etc/ocis" "$img" idm resetpassword || rc=$?
  if [[ $rc -eq 0 ]]; then log "Admin password reset."; audit "OWNCLOUD admin password reset"
  else warn "Reset tool exited with code $rc — the password may be unchanged."; fi
  if [[ "$was_running" == "yes" ]]; then oc_up && log "ownCloud restarted."; fi
}

oc_update() {
  local cur br mm latest newest
  cur=$(oc_env OCIS_DOCKER_TAG); br=$(oc_branch); mm=${br#stable-}
  log "Installed release: $cur (branch $br). Checking GitHub..."
  latest=$(oc_latest_tag "$mm."); newest=$(oc_latest_tag)
  [[ -n "$latest" ]] || { warn "Could not reach GitHub — try again later."; return 0; }
  if [[ "$latest" != "$cur" && "$(printf '%s\n%s\n' "$cur" "$latest" | sort -V | tail -1)" == "$latest" ]]; then
    local ok; ask_yn ok "Update ownCloud $cur -> $latest (same release line, images re-pulled)?" "yes"
    [[ "$ok" == "yes" ]] || return 0
    env_put "$OCIS_DIR/.env" OCIS_DOCKER_TAG "$latest"
    audit "OWNCLOUD update $cur -> $latest"
  else
    log "ownCloud is on the newest release of its line ($cur)."
    local ok; ask_yn ok "Re-pull the other images (Traefik, Collabora, Tika) for security fixes?" "no"
    [[ "$ok" == "yes" ]] || { oc_note_newer_line "$newest" "$mm"; return 0; }
  fi
  if ! compose_at "$OCIS_DIR" pull; then
    warn "Image download failed — the running version is unchanged."; return 0
  fi
  if is_oc_running; then   # restart on the new images, then the same step-by-step checks as Start
    oc_start
    [[ "$OC_START_OK" == yes ]] || { warn "Update downloaded, but ownCloud did not come back fully — see the checklist above."; return 0; }
  fi
  log "Update complete."
  oc_note_newer_line "$newest" "$mm"
}
oc_note_newer_line() { # newest X.Y.Z vs current line X.Y
  [[ -n "$1" && "${1%.*}" != "$2" ]] || return 0
  note "A newer release line (${1%.*}) exists. Moving to it is an upgrade that requires ownCloud's"
  note "upgrade guide (configuration diff via 'ocis init --diff') — not automated here."
}

oc_info() {
  title "ownCloud — information"
  echo "  URL            : https://$(oc_env OCIS_DOMAIN)"
  echo "  State          : $(oc_state)"
  echo "  Release        : $(oc_env OCIS_DOCKER_TAG) (branch $(oc_branch))"
  echo "  Web office     : $([[ -n "$(oc_env COLLABORA)" ]] && echo "Collabora https://$(oc_env COLLABORA_DOMAIN)" || echo none)"
  echo "  Office egress  : $(oc_isolation_line)"
  echo "  Search / AV    : $([[ -n "$(oc_env TIKA)" ]] && echo on || echo off) / $([[ -n "$(oc_env CLAMAV)" ]] && echo on || echo off)"
  if oc_kc_enabled; then
    echo "  Two-factor     : ON — login page https://$(oc_kc_domain) (Keycloak)"
    echo "  Keycloak admin : https://$(oc_kc_domain)/admin/  (from the VPN only; user $(oc_env KEYCLOAK_ADMIN_USER), password in $OCIS_DIR/.env)"
  else
    echo "  Two-factor     : off"
  fi
  echo "  Data           : $(oc_env OCIS_DATA_DIR | grep . || echo "Docker volume ocis_full_ocis-data")"
  echo "  Install dir    : $OCIS_DIR"
  if is_oc_running; then
    echo "  TLS            : $(oc_cert_trusted "$(oc_env OCIS_DOMAIN)" && echo "trusted" || echo "not trusted yet (check the web proxy log)")"
    (cd "$OCIS_DIR" && docker compose ps --format '    {{.Service}}: {{.Status}}' 2>/dev/null) || true
  fi
  local r; choose r "Logs:" "Back" "ownCloud log (last 40 lines)" "Web proxy log — certificate issues (last 40 lines)"
  case $r in
    1) (cd "$OCIS_DIR" && docker compose logs --tail 40 ocis 2>&1) || true; pause ;;
    2) docker logs --tail 40 "$EDGE_CTR" 2>&1 || warn "The shared web proxy ($EDGE_CTR) is not running."; pause ;;
  esac
}

rb_owncloud() { # rb_owncloud [force] [keep|purge]
  local force="${1:-}" mode="${2:-purge}" r data cfg
  is_oc_installed || { log "ownCloud is not installed."; return 0; }
  data=$(oc_env OCIS_DATA_DIR); cfg=$(oc_env OCIS_CONFIG_DIR)
  if [[ "$force" != "force" ]]; then
    choose r "Uninstall ownCloud:" "Cancel" \
      "Remove the app, KEEP user files and accounts (a reinstall can reuse them)" \
      "Remove the app AND permanently delete ALL user files and accounts"
    case $r in 0) return 0 ;; 1) mode="keep" ;; 2) mode="purge" ;; esac
    if [[ "$mode" == "purge" ]]; then
      warn "Every user file, share and account will be destroyed$([[ -n "$data" ]] && echo " (including $data)")."
      typed_confirm ROLLBACK "Confirm permanent deletion" || { log "Cancelled — nothing removed."; return 0; }
    fi
  fi
  oc_backup_certs                   # certificates of an older (pre-proxy) install, if any
  if [[ "$mode" == keep && -n "$(oc_env KEYCLOAK)" ]]; then   # a reinstall must open the kept Keycloak database
    install -m 600 /dev/null "$OC_KC_KEEP"
    printf 'KEYCLOAK_DB_PASSWORD=%s\nKEYCLOAK_ADMIN_PASSWORD=%s\n' "$(oc_env KEYCLOAK_DB_PASSWORD)" "$(oc_env KEYCLOAK_ADMIN_PASSWORD)" > "$OC_KC_KEEP"
  elif [[ "$mode" == purge ]]; then rm -f "$OC_KC_KEEP"; fi
  edge_apply without-owncloud || true   # the proxy leaves ownCloud's networks before they are removed
  if [[ "$mode" == "purge" ]]; then
    (cd "$OCIS_DIR" && docker compose down -v --remove-orphans) || true
    [[ -n "$data" ]] && rm -rf "$data"; [[ -n "$cfg" ]] && rm -rf "$cfg"
    docker volume rm ocis_full_ocis-data ocis_full_ocis-config ocis_full_keycloak_postgres_data >/dev/null 2>&1 || true
  else
    (cd "$OCIS_DIR" && docker compose down --remove-orphans) || true
  fi
  docker images --format '{{.Repository}} {{.ID}}' 2>/dev/null \
    | awk '$1 ~ /^(owncloud\/ocis|collabora\/code|apache\/tika|clamav\/clamav|quay\.io\/keycloak\/keycloak)$/ {print $2}' \
    | sort -u | xargs -r docker rmi >/dev/null 2>&1 || true
  rm -rf "$OCIS_DIR"; rmdir "$OCIS_BASE_DIR" 2>/dev/null || true
  fw_sync || true
  log "ownCloud removed ($([[ "$mode" == keep ]] && echo "user data KEPT in Docker volumes${data:+ and $data}" || echo "all data deleted"))."
  audit "ROLLBACK owncloud mode=$mode"
}

#=== Status & paths summary =====================================================
opt_status() {
  title "Status & paths summary"
  local wgline f2bline
  case $(vpn_kind) in
    wireguard) wgline="WireGuard (udp/$(wg_port), $(wg_clients | wc -l) clients, $(systemctl is-active wg-quick@wg0 2>/dev/null || true), client-to-client $(wg_c2c_state | tr '[:lower:]' '[:upper:]'))" ;;
    openvpn)   wgline="OpenVPN ($(ovpn_proto)/$(ovpn_port), $(ovpn_clients | wc -l) clients, TLS $(ovpn_tls)+, $(systemctl is-active openvpn-server@server 2>/dev/null || true), client-to-client $(ovpn_c2c_state | tr '[:lower:]' '[:upper:]'))" ;;
    *)         wgline="not installed" ;;
  esac
  if is_f2b_ready; then f2bline="running ($(f2b_banned | wc -l) banned)"; else f2bline="not running"; fi
  {
    echo "COMPONENT STATUS — $(date '+%F %H:%M %Z')"
    echo "  Jitsi Meet      : $(jitsi_state)$(is_jitsi_installed && echo " — $(jitsi_env PUBLIC_URL)")"
    echo "  Jitsi users     : $(is_jitsi_running && jitsi_users | wc -l || echo '-') registered"
    echo "  Session-erase   : $(systemctl is-active jitsi-privacy-wipe.timer 2>/dev/null || echo 'not enabled')"
    echo "  ownCloud        : $(oc_state)$(is_oc_installed && echo " — https://$(oc_env OCIS_DOMAIN) (release $(oc_env OCIS_DOCKER_TAG))")"
    is_oc_installed && echo "  Office egress   : $(oc_isolation_line)"
    echo "  Web ports 80/443: owned by $(pretty_owner "$(web_port_owner)")"
    echo "  VPN             : $wgline"
    echo "  SSH lockdown    : $(is_lockdown_active && echo "ACTIVE (VPN-only)" || echo "not applied")"
    echo "  OS hardening    : $(is_os_hardened && echo "applied ($(cat "$STATE_DIR/os_hardened"))" || echo "not applied")"
    echo "  fail2ban        : $f2bline"
    echo
    echo "PATHS"
    echo "  Manager log          : $LOG"
    echo "  Action reports       : $REPORT_DIR/"
    echo "  State & cert backups : $STATE_DIR/"
    echo "  Jitsi install/.env   : $JITSI_BASE_DIR/current/"
    echo "  Jitsi runtime config : $JITSI_CFG_DIR/"
    echo "  Session-erase        : $WIPE_SCRIPT + systemd jitsi-privacy-wipe.{service,timer}"
    echo "  ownCloud install/.env: $OCIS_DIR/"
    echo "  ownCloud data        : $(is_oc_installed && { oc_env OCIS_DATA_DIR | grep . || echo "Docker volume ocis_full_ocis-data"; } || echo -)"
    if is_ovpn_installed; then
    echo "  OpenVPN config       : /etc/openvpn/server/   (server.conf, easy-rsa PKI)"
    echo "  OpenVPN installer    : $OVPN_SCRIPT   (log: $OVPN_LOG)"
    echo "  VPN client files     : $(ovpn_client_dir)/<client>.ovpn"
    else
    echo "  WireGuard conf       : $WG_CONF"
    echo "  WG installer         : $WG_SCRIPT"
    echo "  VPN client configs   : $(wg_client_dir)/<client>.conf"
    fi
    echo "  SSH drop-in          : $SSHD_DROPIN"
    echo "  fail2ban jail        : $F2B_JAIL   (log: /var/log/fail2ban.log)"
  } | tee -a "$LOG"
  pause
}

#=== Rollback / uninstall =======================================================
ssh_port_now() { # manager drop-in first, else sshd's effective config (Port set in sshd_config etc.)
  local p; p=$(grep -h '^Port ' "$SSHD_DROPIN" 2>/dev/null | awk '{print $2}' | head -1 || true)
  [[ -n "$p" ]] || p=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }' || true)
  echo "$p"
}
ssh_public_rules() { # UFW rules that still let ANYONE reach SSH port $1 (empty = VPN-only really holds)
  # covers exact ports, lists and ranges (2000:3000/tcp), any-port rules, OpenSSH, (v6) and "on <iface>" rules
  ufw status 2>/dev/null | awk -F'  +' -v p="$1" '
    function covers(spec,   n, i, parts, r) {
      sub(/ on [^ ]+/, "", spec); gsub(/ \(v6\)/, "", spec)
      if (spec == "Anywhere") return 1
      if (spec == "OpenSSH") return p == 22
      if (spec ~ /\/udp$/) return 0
      sub(/\/tcp$/, "", spec)
      n = split(spec, parts, ",")
      for (i = 1; i <= n; i++) {
        if (split(parts[i], r, ":") == 2) { if (p + 0 >= r[1] + 0 && p + 0 <= r[2] + 0) return 1 }
        else if (parts[i] == p) return 1
      }
      return 0
    }
    $2 ~ /^(ALLOW|LIMIT)( IN)?$/ && $3 ~ /^Anywhere/ && covers($1)' || true
}

rb_lockdown() {
  is_lockdown_active || { log "No SSH lockdown is active."; return 0; }
  local p; p=$(ssh_port_now); p=${p:-22}
  ufw allow "$p/tcp" comment 'SSH' || true
  local net; for net in "$WG_SUBNET" "$OVPN_SUBNET"; do
    ufw delete allow from "$net" to any port "$p" proto tcp >/dev/null 2>&1 || true; done
  ufw reload || true
  log "SSH re-opened publicly on port $p (lockdown removed)."
  audit "ROLLBACK lockdown"
}

rb_jitsi() { local force="${1:-}"
  is_jitsi_installed || { log "Jitsi is not installed."; return 0; }
  if [[ "$force" != "force" ]]; then
    warn "Removes ALL Jitsi containers, images, meeting data, user accounts and settings."
    local ok; ask_yn ok "Really roll back Jitsi Meet?" "no"; [[ "$ok" == yes ]] || return 0
  fi
  systemctl disable --now jitsi-privacy-wipe.timer 2>/dev/null || true
  rm -f /etc/systemd/system/jitsi-privacy-wipe.service /etc/systemd/system/jitsi-privacy-wipe.timer "$WIPE_SCRIPT"
  systemctl daemon-reload
  (cd "$JITSI_BASE_DIR/current" 2>/dev/null && docker compose down -v --remove-orphans) || true
  docker images --format '{{.Repository}} {{.ID}}' 2>/dev/null | awk '/jitsi/{print $2}' | xargs -r docker rmi -f >/dev/null 2>&1 || true
  rm -rf "$JITSI_BASE_DIR"
  edge_apply || warn "The shared web proxy could not be updated — ownCloud: use its Start entry."
  fw_sync || true
  log "Jitsi Meet fully removed (containers, images, data, users, wipe timer)."
  audit "ROLLBACK jitsi"
}

rb_wireguard() { local force="${1:-}"
  is_wg_installed || { log "WireGuard is not installed."; return 0; }
  if is_lockdown_active; then
    warn "SSH lockdown is ACTIVE — removing the VPN now would LOCK YOU OUT."
    warn "Remove the lockdown first (Server security → Remove SSH VPN-only lockdown)."
    return 0
  fi
  if [[ "$force" != "force" ]]; then
    warn "Removes the VPN server, packages, firewall rules and ALL client configurations."
    local ok; ask_yn ok "Really roll back WireGuard?" "no"; [[ "$ok" == yes ]] || return 0
  fi
  local port cdir="/root" n
  port=$(wg_port)
  [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]] && cdir=$(getent passwd "$SUDO_USER" | cut -d: -f6)
  while IFS= read -r n; do rm -f "/root/$n.conf" "$cdir/$n.conf"; done \
    < <(grep '^# BEGIN_PEER' "$WG_CONF" 2>/dev/null | awk '{print $3}')
  wg_c2c_cleanup                                    # our client-to-client rule/unit, if any
  bash "$WG_SCRIPT" --uninstall -y || warn "hwdsl2 uninstall reported an issue — verify manually."
  rm -f "$WG_SCRIPT"
  [[ -n "$port" ]] && command -v ufw >/dev/null && { ufw delete allow "$port/udp" >/dev/null 2>&1 || true; }
  docker_forwarding_restore
  log "WireGuard fully removed (server, packages, firewall rules, client configs)."
  audit "ROLLBACK wireguard"
}

docker_forwarding_restore() { # VPN uninstallers switch IPv4 forwarding off — Docker's published ports need it
  if command -v docker >/dev/null && [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != 1 ]]; then
    sysctl -qw net.ipv4.ip_forward=1 >/dev/null 2>&1 && log "IPv4 forwarding restored (needed by Docker / web apps)."
  fi
  return 0
}

rb_docker() { local force="${1:-}"
  command -v docker >/dev/null || { log "Docker is not installed."; return 0; }
  is_jitsi_installed && { warn "Uninstall Jitsi Meet first (it runs on Docker)."; return 0; }
  is_oc_installed && { warn "Uninstall ownCloud first (it runs on Docker)."; return 0; }
  [[ -n "$(oc_kept_volumes)" ]] && warn "Kept ownCloud user data (Docker volumes) will be DESTROYED too."
  if [[ "$force" != "force" ]]; then
    warn "Purges Docker Engine and DELETES ALL images, containers and volumes on this server."
    local ok; ask_yn ok "Really remove Docker completely?" "no"; [[ "$ok" == yes ]] || return 0
  fi
  rb_edge
  systemctl disable --now docker 2>/dev/null || true
  DEBIAN_FRONTEND=noninteractive apt-get purge -y docker-ce docker-ce-cli containerd.io docker-compose-plugin >/dev/null 2>&1 || true
  apt-get autoremove -y >/dev/null 2>&1 || true
  rm -rf /var/lib/docker /var/lib/containerd /etc/docker 2>/dev/null \
    || warn "A Docker data folder is a separate mount point — its contents were deleted, the folder itself was kept."
  rm -f /etc/apt/sources.list.d/docker.list /etc/apt/keyrings/docker.asc
  log "Docker Engine fully removed."
  audit "ROLLBACK docker"
}

rb_hardening() { local force="${1:-}"
  if ! is_os_hardened && [[ ! -f "$SSHD_DROPIN" ]]; then log "OS hardening is not applied."; return 0; fi
  local cur; cur=$(ssh_port_now); cur=${cur:-22}
  if [[ "$force" != "force" ]]; then
    warn "Restores Ubuntu defaults: SSH stock config (port 22), fail2ban removed,"
    warn "UFW disabled & rules cleared, auto-upgrade override removed."
    [[ "$cur" != "22" ]] && warn "You are connected on port $cur — reconnect on port 22 afterwards!"
    local ok; ask_yn ok "Really roll back OS hardening?" "no"; [[ "$ok" == yes ]] || return 0
  fi
  rm -f "$SSHD_DROPIN"
  if sshd -t 2>/dev/null; then
    systemctl daemon-reload
    systemctl restart ssh.socket 2>/dev/null || true
    systemctl restart ssh
  else
    warn "sshd config test failed — drop-in removed but SSH NOT restarted; check manually."
  fi
  systemctl disable --now fail2ban 2>/dev/null || true
  DEBIAN_FRONTEND=noninteractive apt-get purge -y fail2ban >/dev/null 2>&1 || true
  rm -f "$F2B_JAIL" /etc/apt/apt.conf.d/20auto-upgrades
  if command -v ufw >/dev/null; then
    ufw --force disable >/dev/null 2>&1 || true
    ufw --force reset   >/dev/null 2>&1 || true
  fi
  rm -f "$STATE_DIR/os_hardened"
  log "OS hardening rolled back — SSH stock config (port 22), UFW disabled, fail2ban removed."
  audit "ROLLBACK hardening"
}

rb_manager_files() {
  local ok; ask_yn ok "Also delete manager reports, log and state (removes audit history)?" "no"
  [[ "$ok" == yes ]] || { log "Keeping $REPORT_DIR and $LOG for your records."; return 0; }
  rm -rf "$REPORT_DIR" "$STATE_DIR"; rm -f "$LOG"
  echo "  All manager files removed — no trace of this tool remains."
}

#=== Full rollback ==============================================================
full_rollback() {
  warn "FULL ROLLBACK removes: SSH lockdown, Jitsi (+users/data), ownCloud (+ALL user files),"
  warn "the VPN — WireGuard or OpenVPN (+all clients), Docker (+all images/volumes) and OS hardening"
  warn "(SSH back to port 22, UFW off, fail2ban gone). The server returns to a fresh state."
  local cur; cur=$(ssh_port_now)
  [[ -n "$cur" && "$cur" != "22" ]] && warn "SSH will revert to port 22 — reconnect accordingly!"
  typed_confirm ROLLBACK "Proceed with FULL rollback" || { warn "Cancelled — nothing was changed."; return 0; }
  audit "ROLLBACK full started"
  rb_lockdown                  # 1. re-open SSH first (never lock out)
  rb_jitsi     force           # 2. web services before Docker
  rb_owncloud  force purge     # 3.
  rb_edge                      #    shared web proxy + its certificates
  rb_wireguard force           # 4. VPN (lockdown already gone)
  rb_openvpn   force
  rb_docker    force           # 5. Docker after its stacks
  rb_hardening force           # 6. hardening last (UFW edits above still work)
  rb_manager_files             # 7. optionally erase reports/log/state
  echo
  echo "  ================ FULL ROLLBACK COMPLETE ================"
  echo "   Jitsi Meet : removed        ownCloud  : removed"
  echo "   VPN        : removed        Docker    : removed"
  echo "   fail2ban   : removed        Firewall  : UFW disabled and cleared"
  echo "   SSH        : Ubuntu stock config (port 22)"
  echo "  ========================================================"
}

#=== Group menus ================================================================
jitsi_start() {
  gate_reset
  if jitsi_start_verified; then log "Jitsi Meet started and verified."; audit "START jitsi"
  else warn "Jitsi Meet is not fully working — see the messages above."; fi
  gate_summary "Jitsi Meet start"
  return 0
}

menu_jitsi() {
  local r st
  while true; do
    st=$(jitsi_state)
    title "Jitsi Meet — $st"
    if [[ "$st" == "not installed" ]]; then
      choose r "Jitsi Meet:" "Back" "Install Jitsi Meet (guided wizard)"
      case $r in 1) jitsi_install ;; 0) return 0 ;; esac
      continue
    fi
    note "URL: $(jitsi_env PUBLIC_URL)   release: $(basename "$(readlink -f "$JITSI_BASE_DIR/current")" | sed 's/docker-jitsi-meet-//')"
    choose r "Jitsi Meet:" "Back" \
      "$([[ "$st" == running ]] && echo "Stop Jitsi Meet (data kept)" || echo "Start Jitsi Meet")" \
      "Meeting settings (guests / lobby / name control)" \
      "Users & admins" \
      "Info & upgrade command" \
      "Uninstall Jitsi Meet"
    case $r in
      1) if [[ "$st" == running ]]; then stop_component jitsi && log "Jitsi Meet stopped."; else jitsi_start; fi; pause ;;
      2) jitsi_meeting_settings; pause ;;
      3) opt_jitsi_users ;;
      4) note "Upgrade: cd $JITSI_BASE_DIR/current && docker compose pull && docker compose up -d"
         note "Install dir: $JITSI_BASE_DIR/current   runtime config: $JITSI_CFG_DIR"; pause ;;
      5) rb_jitsi; pause ;;
      0) return 0 ;;
    esac
  done
}

menu_owncloud() {
  local r st
  while true; do
    st=$(oc_state)
    title "ownCloud Infinite Scale — $st"
    if [[ "$st" == "not installed" ]]; then
      choose r "ownCloud:" "Back" "Install ownCloud (guided wizard)"
      case $r in 1) oc_install ;; 0) return 0 ;; esac
      continue
    fi
    note "URL: https://$(oc_env OCIS_DOMAIN)   release: $(oc_env OCIS_DOCKER_TAG)"
    choose r "ownCloud:" "Back" \
      "$([[ "$st" == running ]] && echo "Stop ownCloud (data kept)" || echo "Start ownCloud")" \
      "$(oc_kc_enabled && echo "Accounts & two-factor login" || echo "Reset admin password")" \
      "Verify office isolation (no internet access)" \
      "Info, URLs & logs" \
      "Update (current release line)" \
      "Uninstall ownCloud"
    case $r in
      1) if [[ "$st" == running ]]; then stop_component owncloud && log "ownCloud stopped."; else oc_start; fi; pause ;;
      2) if oc_kc_enabled; then oc_kc_users_menu; else oc_reset_admin; pause; fi ;;
      3) note "Office egress: $(oc_isolation_line)"; pause ;;
      4) oc_info ;;
      5) oc_update; pause ;;
      6) rb_owncloud; pause ;;
      0) return 0 ;;
    esac
  done
}

menu_vpn() {
  local r n c2c
  while true; do
    case $(vpn_kind) in
      none)
        title "VPN — not installed"
        note "Only one VPN can be installed. To switch later, uninstall the current one first."
        choose r "Choose the VPN for this server:" "Back" \
          "WireGuard — faster, simpler, phones set up by QR code (Recommended)" \
          "OpenVPN — one .ovpn file per device; can run over TCP where UDP is blocked"
        case $r in 1) wg_install ;; 2) ovpn_install ;; 0) return 0 ;; esac ;;
      wireguard)
        c2c=$(wg_c2c_state)
        title "WireGuard VPN — udp/$(wg_port), $(wg_clients | wc -l) client(s), client-to-client ${c2c^^}"
        is_ovpn_installed && warn "OpenVPN is also installed on this server — remove WireGuard to manage it here."
        choose r "WireGuard VPN:" "Back" \
          "Add a client (shows its QR code)" "List clients" "Show QR code for a client" \
          "Remove a client" "Client-to-client traffic: ${c2c^^} — change" "Uninstall WireGuard"
        case $r in
          1) wg_add_client; pause ;;
          2) wg_list_clients; pause ;;
          3) if wg_pick_client n "show the QR code for"; then bash "$WG_SCRIPT" --showclientqr "$n" || true; fi; pause ;;
          4) wg_remove_client; pause ;;
          5) vpn_c2c_toggle; pause ;;
          6) rb_wireguard; pause ;;
          0) return 0 ;;
        esac ;;
      openvpn)
        c2c=$(ovpn_c2c_state)
        title "OpenVPN — $(ovpn_proto)/$(ovpn_port), $(ovpn_clients | wc -l) client(s), TLS $([[ $(ovpn_tls) == 1.3 ]] && echo "1.3 only" || echo "1.2+"), client-to-client ${c2c^^}"
        choose r "OpenVPN:" "Back" \
          "Add a client" "List clients" "Connected clients now" "Disconnect a client now" \
          "Show a client's file again" "Renew a client certificate" "Revoke a client" \
          "Client-to-client traffic: ${c2c^^} — change" "Uninstall OpenVPN"
        case $r in
          1) ovpn_add_client; pause ;;
          2) ovpn_cmd client list || true; echo "  Client files: $(ovpn_client_dir)/<client>.ovpn"; pause ;;
          3) ovpn_list_connected; pause ;;
          4) ovpn_disconnect; pause ;;
          5) if ovpn_pick_client n "show the file for"; then ovpn_show_file "$n"; fi; pause ;;
          6) ovpn_renew_client; pause ;;
          7) ovpn_revoke_client; pause ;;
          8) vpn_c2c_toggle; pause ;;
          9) rb_openvpn; pause ;;
          0) return 0 ;;
        esac ;;
    esac
  done
}

menu_security() {
  local r
  while true; do
    title "Server security — hardening: $(is_os_hardened && echo on || echo off) | fail2ban: $(is_f2b_ready && echo on || echo off) | SSH lockdown: $(is_lockdown_active && echo on || echo off)"
    choose r "Server security:" "Back" \
      "OS hardening (SSH, firewall, auto-updates, fail2ban)" \
      "Fail2ban — manage" \
      "SSH VPN-only lockdown — apply" \
      "Undo OS hardening (restore Ubuntu defaults)" \
      "Remove SSH VPN-only lockdown" \
      "Firewall — check & repair rules for installed components"
    case $r in
      1) opt_os_harden ;;
      2) opt_fail2ban ;;
      3) opt_lockdown ;;
      4) rb_hardening; pause ;;
      5) rb_lockdown; pause ;;
      6) opt_firewall ;;
      0) return 0 ;;
    esac
  done
}

menu_system() {
  local r
  while true; do
    title "System"
    choose r "System:" "Back" \
      "Status & paths summary" \
      "Remove Docker Engine (only when Jitsi and ownCloud are gone)" \
      "FULL ROLLBACK — server fresh as new"
    case $r in
      1) opt_status ;;
      2) rb_docker; pause ;;
      3) full_rollback; pause ;;
      0) return 0 ;;
    esac
  done
}

main_menu() {
  local m wgf
  while true; do
    case $(vpn_kind) in
      wireguard) wgf="WireGuard udp/$(wg_port), $(wg_clients | wc -l) client(s)" ;;
      openvpn)   wgf="OpenVPN $(ovpn_proto)/$(ovpn_port), $(ovpn_clients | wc -l) client(s)" ;;
      *)         wgf="not installed" ;;
    esac
    local hd fb ld; hd=$(is_os_hardened && echo on || echo off); fb=$(is_f2b_ready && echo on || echo off)
    ld=$(is_lockdown_active && echo on || echo off)
    echo
    if [[ "$UI_TTY" == yes ]]; then
      # width is computed on the plain text; the coloured version is printed ("All" cyan, "in" violet, "One" pink)
      local head=" ◆ AllinOne · Server Manager  v${MGR_VERSION}" host; host="$(hostname -s 2>/dev/null || echo server) · $(date '+%H:%M') "
      local gap=$(( 62 - ${#head} - ${#host} )); (( gap < 1 )) && gap=1
      local chead=" ${u_k}◆${u_0} ${u_b}\e[38;5;51mAll\e[38;5;141min\e[38;5;205mOne${u_0} ${u_s}·${u_0} ${u_b}Server Manager${u_0}  ${u_m}v${MGR_VERSION}${u_0}"
      echo -e "  ${u_v}╭$(ui_rule 62 ─)╮${u_0}"
      echo -e "  ${u_v}│${u_0}${chead}$(printf '%*s' "$gap" '')${u_s}${host}${u_0}${u_v}│${u_0}"
      echo -e "  ${u_v}╰$(ui_rule 62 ─)╯${u_0}"
    else
      echo -e "${c_w}╔═══════════════ AllinOne · SERVER MANAGER  v${MGR_VERSION} ═══════════════╗${c_0}"
    fi
    # one set of rows, computed once; only the security/system wording and the row format differ per mode
    local -a labels=("Jitsi Meet" "ownCloud" "VPN" "Server security" "System") vals; local i
    vals=("$(paint_state "$(jitsi_state)")" "$(paint_state "$(oc_state)")" "$(paint_state "$wgf")")
    if [[ "$UI_TTY" == yes ]]; then
      vals+=("$(ui_dot "$hd") hardening  $(ui_dot "$fb") fail2ban  $(ui_dot "$ld") lockdown"
             "${u_s}web ports:${u_0} $(pretty_owner "$(web_port_owner)")")
      for i in "${!labels[@]}"; do
        printf "   %b%d%b %b▸%b %-18s %b\n" "$u_k" "$((i + 1))" "$u_0" "$u_m" "$u_0" "${labels[i]}" "${vals[i]}"
      done
      printf "   %b0 ▸ Exit%b\n" "$u_s" "$u_0"
      echo -e "  ${u_s}$(ui_rule 64 ┄)${u_0}"
    else
      vals+=("hardening $hd · fail2ban $fb · lockdown $ld" "web ports: $(pretty_owner "$(web_port_owner)")")
      for i in "${!labels[@]}"; do printf "  %d) %-18s[%b]\n" "$((i + 1))" "${labels[i]}" "${vals[i]}"; done
      printf "  0) Exit\n"
      echo -e "${c_w}╚═══════════════════════════════════════════════════════════╝${c_0}"
    fi
    local pr="  Select [0]: "; [[ "$UI_TTY" == yes ]] && printf -v pr '  %b❯%b Select %b[0]%b: ' "$u_m" "$u_0" "$u_d" "$u_0"
    read -rp "$pr" m || m=""; m=${m:-0}
    case $m in
      1) menu_jitsi ;;
      2) menu_owncloud ;;
      3) menu_vpn ;;
      4) menu_security ;;
      5) menu_system ;;
      0)
        echo
        log "Reports: $REPORT_DIR/   |   Log: $LOG"
        local a=""; read -rp "  Type OK to confirm exit: " a || true
        [[ "${a^^}" == "OK" ]] && { log "Goodbye!"; exit 0; }
        ;;
      *) echo "    Enter a number 0-5." ;;
    esac
  done
}

#=== Entry point ================================================================
while [[ $# -gt 0 ]]; do
  case $1 in
    --force-os) FORCE_OS="yes"; shift ;;
    --help|-h)  usage ;;
    *) die "Unknown option: $1 (see --help)" ;;
  esac
done
preflight
ui_splash
jitsi_roles_upgrade_offer
main_menu
exit 0
# Do not remove the marker lines — the embedded WireGuard and OpenVPN installers follow.
#===EMBEDDED_WIREGUARD_INSTALL===
#!/bin/bash
#
# https://github.com/hwdsl2/wireguard-install
#
# Based on the work of Nyr and contributors at:
# https://github.com/Nyr/wireguard-install
#
# Copyright (c) 2022-2026 Lin Song <linsongui@gmail.com>
# Copyright (c) 2020-2023 Nyr
#
# Released under the MIT License, see the accompanying file LICENSE.txt
# or https://opensource.org/licenses/MIT

exiterr()  { echo "Error: $1" >&2; exit 1; }
exiterr2() { exiterr "'apt-get install' failed."; }
exiterr3() { exiterr "'yum install' failed."; }
exiterr4() { exiterr "'zypper install' failed."; }

check_ip() {
	IP_REGEX='^(([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.){3}([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$'
	printf '%s' "$1" | tr -d '\n' | grep -Eq "$IP_REGEX"
}

check_pvt_ip() {
	IPP_REGEX='^(10|127|172\.(1[6-9]|2[0-9]|3[0-1])|192\.168|169\.254)\.'
	printf '%s' "$1" | tr -d '\n' | grep -Eq "$IPP_REGEX"
}

check_dns_name() {
	FQDN_REGEX='^([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
	printf '%s' "$1" | tr -d '\n' | grep -Eq "$FQDN_REGEX"
}

check_root() {
	if [ "$(id -u)" != 0 ]; then
		exiterr "This installer must be run as root. Try 'sudo bash $0'"
	fi
}

check_shell() {
	# Detect Debian users running the script with "sh" instead of bash
	if readlink /proc/$$/exe | grep -q "dash"; then
		exiterr 'This installer needs to be run with "bash", not "sh".'
	fi
}

check_kernel() {
	# Detect OpenVZ 6
	if [[ $(uname -r | cut -d "." -f 1) -eq 2 ]]; then
		exiterr "The system is running an old kernel, which is incompatible with this installer."
	fi
}

check_os() {
	if grep -qs "ubuntu" /etc/os-release; then
		os="ubuntu"
		os_version=$(grep 'VERSION_ID' /etc/os-release | cut -d '"' -f 2 | tr -d '.')
		if [[ -z "$os_version" || ! "$os_version" =~ ^[0-9]+$ || "$os_version" -lt 2004 ]]; then
			ubuntu_codename=$(grep 'UBUNTU_CODENAME' /etc/os-release | cut -d '=' -f 2 | tr -d '"')
			case "$ubuntu_codename" in
				focal)    os_version=2004 ;;
				jammy)    os_version=2204 ;;
				noble)    os_version=2404 ;;
				resolute) os_version=2604 ;;
			esac
		fi
	elif [[ -e /etc/debian_version ]]; then
		os="debian"
		os_version=$(grep -oE '[0-9]+' /etc/debian_version | head -1)
		if [[ -z "$os_version" ]]; then
			debian_codename=$(grep '^DEBIAN_CODENAME' /etc/os-release 2>/dev/null | cut -d '=' -f 2)
			case "$debian_codename" in
				buster)   os_version=10 ;;
				bullseye) os_version=11 ;;
				bookworm) os_version=12 ;;
				trixie)   os_version=13 ;;
			esac
		fi
	elif grep -qs "Alibaba Cloud Linux" /etc/system-release 2>/dev/null; then
		os="centos"
		al_ver=$(grep -oE '[0-9]+' /etc/system-release | head -1)
		if [[ "$al_ver" -ge 3 ]]; then
			os_version=9
		else
			os_version=7
		fi
	elif [[ -e /etc/almalinux-release || -e /etc/rocky-release || -e /etc/centos-release ]]; then
		os="centos"
		os_version=$(grep -shoE '[0-9]+' /etc/almalinux-release /etc/rocky-release /etc/centos-release | head -1)
	elif [[ -e /etc/fedora-release ]]; then
		os="fedora"
		os_version=$(grep -oE '[0-9]+' /etc/fedora-release | head -1)
	elif [[ -e /etc/redhat-release ]]; then
		os="rhel"
		os_version=$(grep -oE '[0-9]+' /etc/redhat-release | head -1)
	elif [[ -e /etc/SUSE-brand && "$(head -1 /etc/SUSE-brand)" == "openSUSE" ]] \
		|| grep -qs '^ID=.*opensuse' /etc/os-release; then
		os="openSUSE"
		if [[ -e /etc/SUSE-brand ]]; then
			os_version=$(tail -1 /etc/SUSE-brand | grep -oE '[0-9\\.]+')
		else
			os_version=$(grep 'VERSION_ID' /etc/os-release | cut -d '"' -f 2)
		fi
	else
		exiterr "This installer seems to be running on an unsupported distribution.
Supported distros are Ubuntu, Debian, AlmaLinux, Rocky Linux, CentOS, RHEL, Fedora and openSUSE."
	fi
}

check_os_ver() {
	if [[ "$os" == "ubuntu" && "$os_version" -lt 2004 ]]; then
		exiterr "Ubuntu 20.04 or higher is required to use this installer.
This version of Ubuntu is too old and unsupported."
	fi
	if [[ "$os" == "debian" && "$os_version" -lt 12 ]]; then
		exiterr "Debian 12 or higher is required to use this installer.
This version of Debian is too old and unsupported."
	fi
	if [[ "$os" == "centos" && "$os_version" -lt 8 ]]; then
		exiterr "CentOS 8 or higher is required to use this installer.
This version of CentOS is too old and unsupported."
	fi
	if [[ "$os" == "rhel" && "$os_version" -lt 8 ]]; then
		exiterr "RHEL 8 or higher is required to use this installer.
This version of RHEL is too old and unsupported."
	fi
}

check_container() {
	if systemd-detect-virt -cq 2>/dev/null; then
		exiterr "This system is running inside a container, which is not supported by this installer."
	fi
}

check_secure_boot() {
	if [[ "$os" == "rhel" && "$os_version" -eq 8 ]] || [[ "$os" == "centos" && "$os_version" -eq 8 ]]; then
		if mokutil --sb-state 2>/dev/null | grep -q "SecureBoot enabled"; then
			echo "Warning: Secure Boot is enabled."
			echo "On RHEL/CentOS 8, the WireGuard kernel module is provided by ELRepo and is not signed by Red Hat."
			echo "The module will likely fail to load unless you disable Secure Boot or enroll the ELRepo key."
			exiterr "Secure Boot is enabled. Disable Secure Boot or enroll the ELRepo key before proceeding."
		fi
	fi
}

set_client_name() {
	# Allow a limited set of characters to avoid conflicts
	# Limit to 15 characters for compatibility with Linux clients
	client=$(sed 's/[^0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_-]/_/g' <<< "$unsanitized_client" | cut -c-15)
}

parse_args() {
	while [ "$#" -gt 0 ]; do
		case $1 in
			--auto)
				auto=1
				shift
				;;
			--addclient)
				add_client=1
				unsanitized_client="$2"
				shift
				shift
				;;
			--listclients)
				list_clients=1
				shift
				;;
			--removeclient)
				remove_client=1
				unsanitized_client="$2"
				shift
				shift
				;;
			--showclientqr)
				show_client_qr=1
				unsanitized_client="$2"
				shift
				shift
				;;
			--uninstall)
				remove_wg=1
				shift
				;;
			--serveraddr)
				server_addr="$2"
				shift
				shift
				;;
			--port)
				server_port="$2"
				shift
				shift
				;;
			--clientname)
				first_client_name="$2"
				shift
				shift
				;;
			--dns1)
				dns1="$2"
				shift
				shift
				;;
			--dns2)
				dns2="$2"
				shift
				shift
				;;
			-y|--yes)
				assume_yes=1
				shift
				;;
			-h|--help)
				show_usage
				;;
			*)
				show_usage "Unknown parameter: $1"
				;;
		esac
	done
}

check_args() {
	if [ "$auto" != 0 ] && [ -e "$WG_CONF" ]; then
		show_usage "Invalid parameter '--auto'. WireGuard is already set up on this server."
	fi
	if [ "$((add_client + list_clients + remove_client + show_client_qr))" -gt 1 ]; then
		show_usage "Invalid parameters. Specify only one of '--addclient', '--listclients', '--removeclient' or '--showclientqr'."
	fi
	if [ "$remove_wg" = 1 ]; then
		if [ "$((add_client + list_clients + remove_client + show_client_qr + auto))" -gt 0 ]; then
			show_usage "Invalid parameters. '--uninstall' cannot be specified with other parameters."
		fi
	fi
	if [ ! -e "$WG_CONF" ]; then
		st_text="You must first set up WireGuard before"
		[ "$add_client" = 1 ] && exiterr "$st_text adding a client."
		[ "$list_clients" = 1 ] && exiterr "$st_text listing clients."
		[ "$remove_client" = 1 ] && exiterr "$st_text removing a client."
		[ "$show_client_qr" = 1 ] && exiterr "$st_text showing QR code for a client."
		[ "$remove_wg" = 1 ] && exiterr "Cannot remove WireGuard because it has not been set up on this server."
	fi
	if [ "$((add_client + remove_client + show_client_qr))" = 1 ] && [ -n "$first_client_name" ]; then
		show_usage "Invalid parameters. '--clientname' can only be specified when installing WireGuard."
	fi
	if [ -n "$server_addr" ] || [ -n "$server_port" ] || [ -n "$first_client_name" ]; then
			if [ -e "$WG_CONF" ]; then
				show_usage "Invalid parameters. WireGuard is already set up on this server."
			elif [ "$auto" = 0 ]; then
				show_usage "Invalid parameters. You must specify '--auto' when using these parameters."
			fi
	fi
	if [ "$add_client" = 1 ]; then
		set_client_name
		if [ -z "$client" ]; then
			exiterr "Invalid client name. Use one word only, no special characters except '-' and '_'."
		elif grep -q "^# BEGIN_PEER $client$" "$WG_CONF"; then
			exiterr "$client: invalid name. Client already exists."
		fi
	fi
	if [ "$remove_client" = 1 ] || [ "$show_client_qr" = 1 ]; then
		set_client_name
		if [ -z "$client" ] || ! grep -q "^# BEGIN_PEER $client$" "$WG_CONF"; then
			exiterr "Invalid client name, or client does not exist."
		fi
	fi
	if [ -n "$server_addr" ] && { ! check_dns_name "$server_addr" && ! check_ip "$server_addr"; }; then
		exiterr "Invalid server address. Must be a fully qualified domain name (FQDN) or an IPv4 address."
	fi
	if [ -n "$first_client_name" ]; then
		unsanitized_client="$first_client_name"
		set_client_name
		if [ -z "$client" ]; then
			exiterr "Invalid client name. Use one word only, no special characters except '-' and '_'."
		fi
	fi
	if [ -n "$server_port" ]; then
		if [[ ! "$server_port" =~ ^[0-9]+$ || "$server_port" -gt 65535 ]]; then
			exiterr "Invalid port. Must be an integer between 1 and 65535."
		fi
	fi
	if [ -n "$dns1" ]; then
		if [ -e "$WG_CONF" ] && [ "$add_client" = 0 ]; then
			show_usage "Invalid parameters. Custom DNS server(s) can only be specified when installing WireGuard or adding a client."
		fi
	fi
	if { [ -n "$dns1" ] && ! check_ip "$dns1"; } \
		|| { [ -n "$dns2" ] && ! check_ip "$dns2"; }; then
		exiterr "Invalid DNS server(s)."
	fi
	if [ -z "$dns1" ] && [ -n "$dns2" ]; then
		show_usage "Invalid DNS server. --dns2 cannot be specified without --dns1."
	fi
	if [ -n "$dns1" ] && [ -n "$dns2" ]; then
		dns="$dns1, $dns2"
	elif [ -n "$dns1" ]; then
		dns="$dns1"
	else
		dns="8.8.8.8, 8.8.4.4"
	fi
}

check_nftables() {
	if [ "$os" = "centos" ] || [ "$os" = "rhel" ]; then
		if grep -qs "hwdsl2 VPN script" /etc/sysconfig/nftables.conf \
			|| systemctl is-active --quiet nftables 2>/dev/null; then
			exiterr "This system has nftables enabled, which is not supported by this installer."
		fi
	fi
}

install_wget() {
	# Detect some Debian minimal setups where neither wget nor curl are installed
	if ! hash wget 2>/dev/null && ! hash curl 2>/dev/null; then
		if [ "$auto" = 0 ]; then
			echo "Wget is required to use this installer."
			read -n1 -r -p "Press any key to install Wget and continue..."
		fi
		export DEBIAN_FRONTEND=noninteractive
		(
			set -x
			apt-get -yqq update || apt-get -yqq update
			apt-get -yqq install wget ca-certificates >/dev/null
		) || exiterr2
	fi
}

install_iproute() {
	if ! hash ip 2>/dev/null; then
		if [ "$auto" = 0 ]; then
			echo "iproute is required to use this installer."
			read -n1 -r -p "Press any key to install iproute and continue..."
		fi
		if [ "$os" = "debian" ] || [ "$os" = "ubuntu" ]; then
			export DEBIAN_FRONTEND=noninteractive
			(
				set -x
				apt-get -yqq update || apt-get -yqq update
				apt-get -yqq install iproute2 >/dev/null
			) || exiterr2
		elif [ "$os" = "openSUSE" ]; then
			(
				set -x
				zypper install iproute2 >/dev/null
			) || exiterr4
		else
			(
				set -x
				yum -y -q install iproute >/dev/null
			) || exiterr3
		fi
	fi
}

show_header() {
cat <<'EOF'

WireGuard Script
https://github.com/hwdsl2/wireguard-install
EOF
}

show_header2() {
cat <<'EOF'

Welcome to this WireGuard server installer!
GitHub: https://github.com/hwdsl2/wireguard-install

EOF
}

show_header3() {
cat <<'EOF'

Copyright (c) 2022-2026 Lin Song
Copyright (c) 2020-2023 Nyr
EOF
}

show_usage() {
	if [ -n "$1" ]; then
		echo "Error: $1" >&2
	fi
	show_header
	show_header3
cat 1>&2 <<EOF

Usage: bash $0 [options]

Options:

  --addclient [client name]      add a new client
  --dns1 [DNS server IP]         primary DNS server for new client (optional, default: Google Public DNS)
  --dns2 [DNS server IP]         secondary DNS server for new client (optional)
  --listclients                  list the names of existing clients
  --removeclient [client name]   remove an existing client
  --showclientqr [client name]   show QR code for an existing client
  --uninstall                    remove WireGuard and delete all configuration
  -y, --yes                      assume "yes" as answer to prompts when removing a client or removing WireGuard
  -h, --help                     show this help message and exit

Install options (optional):

  --auto                         auto install WireGuard using default or custom options
  --serveraddr [DNS name or IP]  server address, must be a fully qualified domain name (FQDN) or an IPv4 address
  --port [number]                port for WireGuard (1-65535, default: 51820)
  --clientname [client name]     name for the first WireGuard client (default: client)
  --dns1 [DNS server IP]         primary DNS server for first client (default: Google Public DNS)
  --dns2 [DNS server IP]         secondary DNS server for first client

To customize options, you may also run this script without arguments.
EOF
	exit 1
}

show_welcome() {
	if [ "$auto" = 0 ]; then
		show_header2
		echo 'I need to ask you a few questions before starting setup.'
		echo 'You can use the default options and just press enter if you are OK with them.'
	else
		show_header
		op_text=default
		if [ -n "$server_addr" ] || [ -n "$server_port" ] \
			|| [ -n "$first_client_name" ] || [ -n "$dns1" ]; then
			op_text=custom
		fi
		echo
		echo "Starting WireGuard setup using $op_text options."
	fi
}

show_dns_name_note() {
cat <<EOF

Note: Make sure this DNS name '$1'
      resolves to the IPv4 address of this server.
EOF
}

enter_server_address() {
	echo
	echo "Do you want WireGuard VPN clients to connect to this server using a DNS name,"
	printf "e.g. vpn.example.com, instead of its IP address? [y/N] "
	read -r response
	case $response in
		[yY][eE][sS]|[yY])
			use_dns_name=1
			echo
			;;
		*)
			use_dns_name=0
			;;
	esac
	if [ "$use_dns_name" = 1 ]; then
		read -rp "Enter the DNS name of this VPN server: " server_addr_i
		until check_dns_name "$server_addr_i"; do
			echo "Invalid DNS name. You must enter a fully qualified domain name (FQDN)."
			read -rp "Enter the DNS name of this VPN server: " server_addr_i
		done
		ip="$server_addr_i"
		show_dns_name_note "$ip"
	else
		detect_ip
		check_nat_ip
	fi
}

fetch_public_ip() {
	local ip_addr="" ip_url="$1"
	if hash wget 2>/dev/null \
	&& ip_addr=$(wget -T 10 -t 1 -4 --max-redirect=0 -qO- "$ip_url" 2>/dev/null); then
		ip_addr=${ip_addr%$'\r'}
		if [[ "$ip_addr" != *$'\n'* && "$ip_addr" != *$'\r'* ]] && check_ip "$ip_addr"; then
			printf '%s' "$ip_addr"
			return 0
		fi
	fi
	if hash curl 2>/dev/null \
	&& ip_addr=$(curl -q -m 10 -4fsS "$ip_url" 2>/dev/null); then
		ip_addr=${ip_addr%$'\r'}
		if [[ "$ip_addr" != *$'\n'* && "$ip_addr" != *$'\r'* ]] && check_ip "$ip_addr"; then
			printf '%s' "$ip_addr"
			return 0
		fi
	fi
	return 1
}

find_public_ip() {
	get_public_ip=$(fetch_public_ip "https://ipv4.icanhazip.com") || get_public_ip=""
	if ! check_ip "$get_public_ip"; then
		get_public_ip=$(fetch_public_ip "https://api.ipify.org") || get_public_ip=""
	fi
}

detect_ip() {
	# If system has a single IPv4, it is selected automatically.
	if [[ $(ip -4 addr | grep inet | grep -vEc '127(\.[0-9]{1,3}){3}') -eq 1 ]]; then
		ip=$(ip -4 addr | grep inet | grep -vE '127(\.[0-9]{1,3}){3}' | cut -d '/' -f 1 | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}')
	else
		# Use the IP address on the default route
		ip=$(ip -4 route get 1 | sed 's/ uid .*//' | awk '{print $NF;exit}' 2>/dev/null)
		if ! check_ip "$ip"; then
			find_public_ip
			ip_match=0
			if [ -n "$get_public_ip" ]; then
				ip_list=$(ip -4 addr | grep inet | grep -vE '127(\.[0-9]{1,3}){3}' | cut -d '/' -f 1 | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}')
				while IFS= read -r line; do
					if [ "$line" = "$get_public_ip" ]; then
						ip_match=1
						ip="$line"
					fi
				done <<< "$ip_list"
			fi
			if [ "$ip_match" = 0 ]; then
				if [ "$auto" = 0 ]; then
					echo
					echo "Which IPv4 address should be used?"
					num_of_ip=$(ip -4 addr | grep inet | grep -vEc '127(\.[0-9]{1,3}){3}')
					ip -4 addr | grep inet | grep -vE '127(\.[0-9]{1,3}){3}' | cut -d '/' -f 1 | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | nl -s ') '
					read -rp "IPv4 address [1]: " ip_num
					until [[ -z "$ip_num" || "$ip_num" =~ ^[0-9]+$ && "$ip_num" -le "$num_of_ip" ]]; do
						echo "$ip_num: invalid selection."
						read -rp "IPv4 address [1]: " ip_num
					done
					[[ -z "$ip_num" ]] && ip_num=1
				else
					ip_num=1
				fi
				ip=$(ip -4 addr | grep inet | grep -vE '127(\.[0-9]{1,3}){3}' | cut -d '/' -f 1 | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | sed -n "$ip_num"p)
			fi
		fi
	fi
	if ! check_ip "$ip"; then
		echo "Error: Could not detect this server's IP address." >&2
		echo "Abort. No changes were made." >&2
		exit 1
	fi
}

check_nat_ip() {
	# If $ip is a private IP address, the server must be behind NAT
	if check_pvt_ip "$ip"; then
		find_public_ip
		if ! check_ip "$get_public_ip"; then
			if [ "$auto" = 0 ]; then
				echo
				echo "This server is behind NAT. What is the public IPv4 address?"
				read -rp "Public IPv4 address: " public_ip
				until check_ip "$public_ip"; do
					echo "Invalid input."
					read -rp "Public IPv4 address: " public_ip
				done
			else
				echo "Error: Could not detect this server's public IP." >&2
				echo "Abort. No changes were made." >&2
				exit 1
			fi
		else
			public_ip="$get_public_ip"
		fi
	fi
}

show_config() {
	if [ "$auto" != 0 ]; then
		echo
		if [ -n "$server_addr" ]; then
			echo "Server address: $server_addr"
		else
			printf '%s' "Server IP: "
			[ -n "$public_ip" ] && printf '%s\n' "$public_ip" || printf '%s\n' "$ip"
		fi
		[ -n "$server_port" ] && port_text="$server_port" || port_text=51820
		[ -n "$first_client_name" ] && client_text="$client" || client_text=client
		if [ -n "$dns1" ] && [ -n "$dns2" ]; then
			dns_text="$dns1, $dns2"
		elif [ -n "$dns1" ]; then
			dns_text="$dns1"
		else
			dns_text="Google Public DNS"
		fi
		echo "Port: UDP/$port_text"
		echo "Client name: $client_text"
		echo "Client DNS: $dns_text"
	fi
}

detect_ipv6() {
	ip6=""
	if [[ $(ip -6 addr | grep -c 'inet6 [23]') -ne 0 ]]; then
		ip6=$(ip -6 addr | grep 'inet6 [23]' | cut -d '/' -f 1 | grep -oE '([0-9a-fA-F]{0,4}:){1,7}[0-9a-fA-F]{0,4}' | sed -n 1p)
	fi
}

select_port() {
	if [ "$auto" = 0 ]; then
		echo
		echo "Which port should WireGuard listen on?"
		read -rp "Port [51820]: " port
		until [[ -z "$port" || "$port" =~ ^[0-9]+$ && "$port" -le 65535 ]]; do
			echo "$port: invalid port."
			read -rp "Port [51820]: " port
		done
		[[ -z "$port" ]] && port=51820
	else
		[ -n "$server_port" ] && port="$server_port" || port=51820
	fi
}

enter_custom_dns() {
	read -rp "Enter primary DNS server: " dns1
	until check_ip "$dns1"; do
		echo "Invalid DNS server."
		read -rp "Enter primary DNS server: " dns1
	done
	read -rp "Enter secondary DNS server (Enter to skip): " dns2
	until [ -z "$dns2" ] || check_ip "$dns2"; do
		echo "Invalid DNS server."
		read -rp "Enter secondary DNS server (Enter to skip): " dns2
	done
}

enter_first_client_name() {
	if [ "$auto" = 0 ]; then
		echo
		echo "Enter a name for the first client:"
		read -rp "Name [client]: " unsanitized_client
		set_client_name
		[[ -z "$client" ]] && client=client
	else
		if [ -n "$first_client_name" ]; then
			unsanitized_client="$first_client_name"
			set_client_name
		else
			client=client
		fi
	fi
}

show_setup_ready() {
	if [ "$auto" = 0 ]; then
		echo
		echo "WireGuard installation is ready to begin."
	fi
}

check_firewall() {
	# Install a firewall if firewalld or iptables are not already available
	if ! systemctl is-active --quiet firewalld.service && ! hash iptables 2>/dev/null; then
		if [[ "$os" == "centos" || "$os" == "fedora" || "$os" == "rhel" ]]; then
			firewall="firewalld"
		elif [[ "$os" == "openSUSE" ]]; then
			firewall="firewalld"
		elif [[ "$os" == "debian" || "$os" == "ubuntu" ]]; then
			firewall="iptables"
		fi
		if [[ "$firewall" == "firewalld" ]]; then
			# We don't want to silently enable firewalld, so we give a subtle warning
			# If the user continues, firewalld will be installed and enabled during setup
			echo
			echo "Note: firewalld, which is required to manage routing tables, will also be installed."
		fi
	fi
}

abort_and_exit() {
	echo "Abort. No changes were made." >&2
	exit 1
}

confirm_setup() {
	if [ "$auto" = 0 ]; then
		printf "Do you want to continue? [Y/n] "
		read -r response
		case $response in
			[yY][eE][sS]|[yY]|'')
				:
				;;
			*)
				abort_and_exit
				;;
		esac
	fi
}

show_start_setup() {
	echo
	echo "Installing WireGuard, please wait..."
}

install_pkgs() {
	if [[ "$os" == "ubuntu" ]]; then
		export DEBIAN_FRONTEND=noninteractive
		(
			set -x
			apt-get -yqq update || apt-get -yqq update
			apt-get -yqq install wireguard qrencode $firewall >/dev/null
		) || exiterr2
	elif [[ "$os" == "debian" ]]; then
		export DEBIAN_FRONTEND=noninteractive
		(
			set -x
			apt-get -yqq update || apt-get -yqq update
			apt-get -yqq install wireguard qrencode $firewall >/dev/null
		) || exiterr2
	elif [[ "$os" == "centos" && "$os_version" -ge 9 ]]; then
		(
			set -x
			yum -y -q install epel-release >/dev/null
			yum -y -q install wireguard-tools qrencode $firewall >/dev/null 2>&1
		) || exiterr3
		mkdir -p /etc/wireguard/
	elif [[ "$os" == "centos" && "$os_version" -eq 8 ]]; then
		(
			set -x
			yum -y -q install epel-release elrepo-release >/dev/null
			yum -y -q --nobest install kmod-wireguard >/dev/null 2>&1
			yum -y -q install wireguard-tools qrencode $firewall >/dev/null 2>&1
		) || exiterr3
		mkdir -p /etc/wireguard/
	elif [[ "$os" == "rhel" && "$os_version" -ge 9 ]]; then
		(
			set -x
			yum -y -q install https://dl.fedoraproject.org/pub/epel/epel-release-latest-9.noarch.rpm >/dev/null
			yum -y -q install wireguard-tools qrencode $firewall >/dev/null 2>&1
		) || exiterr3
		mkdir -p /etc/wireguard/
	elif [[ "$os" == "rhel" && "$os_version" -eq 8 ]]; then
		(
			set -x
			yum -y -q install https://dl.fedoraproject.org/pub/epel/epel-release-latest-8.noarch.rpm >/dev/null
			yum -y -q install https://www.elrepo.org/elrepo-release-8.el8.elrepo.noarch.rpm >/dev/null
			yum -y -q --nobest install kmod-wireguard >/dev/null 2>&1
			yum -y -q install wireguard-tools qrencode $firewall >/dev/null 2>&1
		) || exiterr3
		mkdir -p /etc/wireguard/
	elif [[ "$os" == "fedora" ]]; then
		(
			set -x
			dnf install -y wireguard-tools qrencode $firewall >/dev/null
		) || exiterr "'dnf install' failed."
		mkdir -p /etc/wireguard/
	elif [[ "$os" == "openSUSE" ]]; then
		(
			set -x
			zypper install -y wireguard-tools qrencode $firewall >/dev/null
		) || exiterr4
		mkdir -p /etc/wireguard/
	fi
	[ ! -d /etc/wireguard ] && exiterr2
	# If firewalld was just installed, enable it
	if [[ "$firewall" == "firewalld" ]]; then
		(
			set -x
			systemctl enable --now firewalld.service >/dev/null 2>&1
		)
	fi
}

remove_pkgs() {
	if [[ "$os" == "ubuntu" ]]; then
		(
			set -x
			rm -rf /etc/wireguard/
			apt-get remove --purge -y wireguard wireguard-tools >/dev/null
		)
	elif [[ "$os" == "debian" ]]; then
		(
			set -x
			rm -rf /etc/wireguard/
			apt-get remove --purge -y wireguard wireguard-tools >/dev/null
		)
	elif [[ "$os" == "centos" && "$os_version" -ge 9 ]]; then
		(
			set -x
			yum -y -q remove wireguard-tools >/dev/null
			rm -rf /etc/wireguard/
		)
	elif [[ "$os" == "centos" && "$os_version" -eq 8 ]]; then
		(
			set -x
			yum -y -q remove kmod-wireguard wireguard-tools >/dev/null
			rm -rf /etc/wireguard/
		)
	elif [[ "$os" == "rhel" && "$os_version" -ge 9 ]]; then
		(
			set -x
			yum -y -q remove wireguard-tools >/dev/null
			rm -rf /etc/wireguard/
		)
	elif [[ "$os" == "rhel" && "$os_version" -eq 8 ]]; then
		(
			set -x
			yum -y -q remove kmod-wireguard wireguard-tools >/dev/null
			rm -rf /etc/wireguard/
		)
	elif [[ "$os" == "fedora" ]]; then
		(
			set -x
			dnf remove -y wireguard-tools >/dev/null
			rm -rf /etc/wireguard/
		)
	elif [[ "$os" == "openSUSE" ]]; then
		(
			set -x
			zypper remove -y wireguard-tools >/dev/null
			rm -rf /etc/wireguard/
		)
	fi
}

create_server_config() {
	# Generate wg0.conf
	cat << EOF > "$WG_CONF"
# Do not alter the commented lines
# They are used by wireguard-install
# ENDPOINT $([[ -n "$public_ip" ]] && echo "$public_ip" || echo "$ip")

[Interface]
Address = 10.7.0.1/24$([[ -n "$ip6" ]] && echo ", fddd:2c4:2c4:2c4::1/64")
PrivateKey = $(wg genkey)
ListenPort = $port

EOF
	chmod 600 "$WG_CONF"
}

create_firewall_rules() {
	if systemctl is-active --quiet firewalld.service; then
		# Using both permanent and not permanent rules to avoid a firewalld reload
		firewall-cmd -q --add-port="$port"/udp
		firewall-cmd -q --zone=trusted --add-source=10.7.0.0/24
		firewall-cmd -q --permanent --add-port="$port"/udp
		firewall-cmd -q --permanent --zone=trusted --add-source=10.7.0.0/24
		# Set NAT for the VPN subnet
		firewall-cmd -q --direct --add-rule ipv4 nat POSTROUTING 0 -s 10.7.0.0/24 ! -d 10.7.0.0/24 -j MASQUERADE
		firewall-cmd -q --permanent --direct --add-rule ipv4 nat POSTROUTING 0 -s 10.7.0.0/24 ! -d 10.7.0.0/24 -j MASQUERADE
		if [[ -n "$ip6" ]]; then
			firewall-cmd -q --zone=trusted --add-source=fddd:2c4:2c4:2c4::/64
			firewall-cmd -q --permanent --zone=trusted --add-source=fddd:2c4:2c4:2c4::/64
			firewall-cmd -q --direct --add-rule ipv6 nat POSTROUTING 0 -s fddd:2c4:2c4:2c4::/64 ! -d fddd:2c4:2c4:2c4::/64 -j MASQUERADE
			firewall-cmd -q --permanent --direct --add-rule ipv6 nat POSTROUTING 0 -s fddd:2c4:2c4:2c4::/64 ! -d fddd:2c4:2c4:2c4::/64 -j MASQUERADE
		fi
	else
		# Create a service to set up persistent iptables rules
		iptables_path=$(command -v iptables)
		ip6tables_path=$(command -v ip6tables)
		# nf_tables is not available as standard in OVZ kernels. So use iptables-legacy
		# if we are in OVZ, with a nf_tables backend and iptables-legacy is available.
		if [[ $(systemd-detect-virt) == "openvz" ]] && readlink -f "$(command -v iptables)" | grep -q "nft" && hash iptables-legacy 2>/dev/null; then
			iptables_path=$(command -v iptables-legacy)
			ip6tables_path=$(command -v ip6tables-legacy)
		fi
		echo "[Unit]
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=$iptables_path -w 5 -t nat -A POSTROUTING -s 10.7.0.0/24 ! -d 10.7.0.0/24 -j MASQUERADE
ExecStart=$iptables_path -w 5 -I INPUT -p udp --dport $port -j ACCEPT
ExecStart=$iptables_path -w 5 -I FORWARD -s 10.7.0.0/24 -j ACCEPT
ExecStart=$iptables_path -w 5 -I FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT
ExecStop=$iptables_path -w 5 -t nat -D POSTROUTING -s 10.7.0.0/24 ! -d 10.7.0.0/24 -j MASQUERADE
ExecStop=$iptables_path -w 5 -D INPUT -p udp --dport $port -j ACCEPT
ExecStop=$iptables_path -w 5 -D FORWARD -s 10.7.0.0/24 -j ACCEPT
ExecStop=$iptables_path -w 5 -D FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT" > /etc/systemd/system/wg-iptables.service
		if [[ -n "$ip6" ]]; then
			echo "ExecStart=$ip6tables_path -w 5 -t nat -A POSTROUTING -s fddd:2c4:2c4:2c4::/64 ! -d fddd:2c4:2c4:2c4::/64 -j MASQUERADE
ExecStart=$ip6tables_path -w 5 -I FORWARD -s fddd:2c4:2c4:2c4::/64 -j ACCEPT
ExecStart=$ip6tables_path -w 5 -I FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT
ExecStop=$ip6tables_path -w 5 -t nat -D POSTROUTING -s fddd:2c4:2c4:2c4::/64 ! -d fddd:2c4:2c4:2c4::/64 -j MASQUERADE
ExecStop=$ip6tables_path -w 5 -D FORWARD -s fddd:2c4:2c4:2c4::/64 -j ACCEPT
ExecStop=$ip6tables_path -w 5 -D FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT" >> /etc/systemd/system/wg-iptables.service
		fi
		echo "RemainAfterExit=yes
[Install]
WantedBy=multi-user.target" >> /etc/systemd/system/wg-iptables.service
		(
			set -x
			systemctl enable --now wg-iptables.service >/dev/null 2>&1
		)
	fi
}

remove_firewall_rules() {
	port=$(grep '^ListenPort' "$WG_CONF" | cut -d " " -f 3)
	if systemctl is-active --quiet firewalld.service; then
		ip=$(firewall-cmd --direct --get-rules ipv4 nat POSTROUTING | grep '\-s 10.7.0.0/24 '"'"'!'"'"' -d 10.7.0.0/24' | grep -oE '[^ ]+$')
		# Using both permanent and not permanent rules to avoid a firewalld reload.
		firewall-cmd -q --remove-port="$port"/udp
		firewall-cmd -q --zone=trusted --remove-source=10.7.0.0/24
		firewall-cmd -q --permanent --remove-port="$port"/udp
		firewall-cmd -q --permanent --zone=trusted --remove-source=10.7.0.0/24
		firewall-cmd -q --direct --remove-rule ipv4 nat POSTROUTING 0 -s 10.7.0.0/24 ! -d 10.7.0.0/24 -j MASQUERADE
		firewall-cmd -q --permanent --direct --remove-rule ipv4 nat POSTROUTING 0 -s 10.7.0.0/24 ! -d 10.7.0.0/24 -j MASQUERADE
		if grep -qs 'fddd:2c4:2c4:2c4::1/64' "$WG_CONF"; then
			ip6=$(firewall-cmd --direct --get-rules ipv6 nat POSTROUTING | grep '\-s fddd:2c4:2c4:2c4::/64 '"'"'!'"'"' -d fddd:2c4:2c4:2c4::/64' | grep -oE '[^ ]+$')
			firewall-cmd -q --zone=trusted --remove-source=fddd:2c4:2c4:2c4::/64
			firewall-cmd -q --permanent --zone=trusted --remove-source=fddd:2c4:2c4:2c4::/64
			firewall-cmd -q --direct --remove-rule ipv6 nat POSTROUTING 0 -s fddd:2c4:2c4:2c4::/64 ! -d fddd:2c4:2c4:2c4::/64 -j MASQUERADE
			firewall-cmd -q --permanent --direct --remove-rule ipv6 nat POSTROUTING 0 -s fddd:2c4:2c4:2c4::/64 ! -d fddd:2c4:2c4:2c4::/64 -j MASQUERADE
		fi
	else
		systemctl disable --now wg-iptables.service
		rm -f /etc/systemd/system/wg-iptables.service
	fi
}

get_export_dir() {
	export_to_home_dir=0
	export_dir=~/
	if [ -n "$SUDO_USER" ] && getent group "$SUDO_USER" >/dev/null 2>&1; then
		user_home_dir=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
		if [ -d "$user_home_dir" ] && [ "$user_home_dir" != "/" ]; then
			export_dir="$user_home_dir/"
			export_to_home_dir=1
		fi
	fi
}

select_dns() {
	if [ "$auto" = 0 ]; then
		echo
		echo "Select a DNS server for the client:"
		echo "   1) Current system resolvers"
		echo "   2) Google Public DNS"
		echo "   3) Cloudflare DNS"
		echo "   4) OpenDNS"
		echo "   5) Quad9"
		echo "   6) AdGuard DNS"
		echo "   7) Custom"
		read -rp "DNS server [2]: " dns
		until [[ -z "$dns" || "$dns" =~ ^[1-7]$ ]]; do
			echo "$dns: invalid selection."
			read -rp "DNS server [2]: " dns
		done
	else
		dns=2
	fi
		# DNS
	case "$dns" in
		1)
			# Locate the proper resolv.conf
			# Needed for systems running systemd-resolved
			if grep '^nameserver' "/etc/resolv.conf" | grep -qv '127.0.0.53' ; then
				resolv_conf="/etc/resolv.conf"
			else
				resolv_conf="/run/systemd/resolve/resolv.conf"
			fi
			# Extract nameservers and provide them in the required format
			dns=$(grep -v '^#\|^;' "$resolv_conf" | grep '^nameserver' | grep -v '127.0.0.53' | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | xargs | sed -e 's/ /, /g')
		;;
		2|"")
			dns="8.8.8.8, 8.8.4.4"
		;;
		3)
			dns="1.1.1.1, 1.0.0.1"
		;;
		4)
			dns="208.67.222.222, 208.67.220.220"
		;;
		5)
			dns="9.9.9.9, 149.112.112.112"
		;;
		6)
			dns="94.140.14.14, 94.140.15.15"
		;;
		7)
			enter_custom_dns
			if [ -n "$dns2" ]; then
				dns="$dns1, $dns2"
			else
				dns="$dns1"
			fi
		;;
	esac
}

select_client_ip() {
	# Given a list of the assigned internal IPv4 addresses, obtain the lowest still
	# available octet. Important to start looking at 2, because 1 is our gateway.
	octet=2
	while grep AllowedIPs "$WG_CONF" | cut -d "." -f 4 | cut -d "/" -f 1 | grep -q "^$octet$"; do
		(( octet++ ))
	done
	# Don't break the WireGuard configuration in case the address space is full
	if [[ "$octet" -eq 255 ]]; then
		exiterr "253 clients are already configured. The WireGuard internal subnet is full!"
	fi
}

new_client() {
	select_client_ip
	specify_ip=n
	if [ "$1" = "add_client" ] && [ "$add_client" = 0 ]; then
		echo
		read -rp "Do you want to specify an internal IP address for the new client? [y/N]: " specify_ip
		until [[ "$specify_ip" =~ ^[yYnN]*$ ]]; do
			echo "$specify_ip: invalid selection."
			read -rp "Do you want to specify an internal IP address for the new client? [y/N]: " specify_ip
		done
		if [[ ! "$specify_ip" =~ ^[yY]$ ]]; then
			echo "Using auto assigned IP address 10.7.0.$octet."
		fi
	fi
	if [[ "$specify_ip" =~ ^[yY]$ ]]; then
		echo
		read -rp "Enter IP address for the new client (e.g. 10.7.0.X): " client_ip
		octet=$(printf '%s' "$client_ip" | cut -d "." -f 4)
		until [[ $client_ip =~ ^10\.7\.0\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]] \
			&& ! grep AllowedIPs "$WG_CONF" | cut -d "." -f 4 | cut -d "/" -f 1 | grep -q "^$octet$"; do
			if [[ ! $client_ip =~ ^10\.7\.0\.([2-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]]; then
				echo "Invalid IP address. Must be within the range 10.7.0.2 to 10.7.0.254."
			else
				echo "The IP address is already in use. Please choose another one."
			fi
			read -rp "Enter IP address for the new client (e.g. 10.7.0.X): " client_ip
			octet=$(printf '%s' "$client_ip" | cut -d "." -f 4)
		done
	fi
	key=$(wg genkey)
	psk=$(wg genpsk)
	# Configure client in the server
	cat << EOF >> "$WG_CONF"
# BEGIN_PEER $client
[Peer]
PublicKey = $(wg pubkey <<< "$key")
PresharedKey = $psk
AllowedIPs = 10.7.0.$octet/32$(grep -q 'fddd:2c4:2c4:2c4::1' "$WG_CONF" && echo ", fddd:2c4:2c4:2c4::$octet/128")
# END_PEER $client
EOF
	# Create client configuration
	get_export_dir
	cat << EOF > "$export_dir$client".conf
[Interface]
Address = 10.7.0.$octet/24$(grep -q 'fddd:2c4:2c4:2c4::1' "$WG_CONF" && echo ", fddd:2c4:2c4:2c4::$octet/64")
DNS = $dns
PrivateKey = $key

[Peer]
PublicKey = $(grep PrivateKey "$WG_CONF" | cut -d " " -f 3 | wg pubkey)
PresharedKey = $psk
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = $(grep '^# ENDPOINT' "$WG_CONF" | cut -d " " -f 3):$(grep ListenPort "$WG_CONF" | cut -d " " -f 3)
PersistentKeepalive = 25
EOF
	if [ "$export_to_home_dir" = 1 ]; then
		chown "$SUDO_USER:$SUDO_USER" "$export_dir$client".conf
	fi
	chmod 600 "$export_dir$client".conf
}

update_sysctl() {
	mkdir -p /etc/sysctl.d
	conf_fwd="/etc/sysctl.d/99-wireguard-forward.conf"
	conf_opt="/etc/sysctl.d/99-wireguard-optimize.conf"
	# Enable net.ipv4.ip_forward for the system
	echo 'net.ipv4.ip_forward=1' > "$conf_fwd"
	if [[ -n "$ip6" ]]; then
		# Enable net.ipv6.conf.all.forwarding for the system
		echo "net.ipv6.conf.all.forwarding=1" >> "$conf_fwd"
	fi
	# Optimize sysctl settings such as TCP buffer sizes
	base_url="https://github.com/hwdsl2/vpn-extras/releases/download/v1.0.0"
	conf_url="$base_url/sysctl-wg-$os"
	[ "$auto" != 0 ] && conf_url="${conf_url}-auto"
	wget -t 3 -T 30 -q -O "$conf_opt" "$conf_url" 2>/dev/null \
		|| curl -m 30 -fsL "$conf_url" -o "$conf_opt" 2>/dev/null \
		|| { /bin/rm -f "$conf_opt"; touch "$conf_opt"; }
	# Enable TCP BBR congestion control if kernel version >= 4.20
	if modprobe -q tcp_bbr \
		&& printf '%s\n%s' "4.20" "$(uname -r)" | sort -C -V \
		&& [ -f /proc/sys/net/ipv4/tcp_congestion_control ]; then
cat >> "$conf_opt" <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
	fi
	# Apply sysctl settings
	sysctl -e -q -p "$conf_fwd"
	sysctl -e -q -p "$conf_opt"
}

update_rclocal() {
	ipt_cmd="systemctl restart wg-iptables.service"
	if ! grep -qs "$ipt_cmd" /etc/rc.local; then
		if [ ! -f /etc/rc.local ]; then
			echo '#!/bin/sh' > /etc/rc.local
		else
			if [ "$os" = "ubuntu" ] || [ "$os" = "debian" ]; then
				sed --follow-symlinks -i '/^exit 0/d' /etc/rc.local
			fi
		fi
cat >> /etc/rc.local <<EOF

$ipt_cmd
EOF
		if [ "$os" = "ubuntu" ] || [ "$os" = "debian" ]; then
			echo "exit 0" >> /etc/rc.local
		fi
		chmod +x /etc/rc.local
	fi
}

start_wg_service() {
	# Enable and start the wg-quick service
	(
		set -x
		systemctl enable --now wg-quick@wg0.service >/dev/null 2>&1
	)
}

show_client_qr_code() {
	qrencode -t UTF8 < "$export_dir$client".conf
	echo -e '\xE2\x86\x91 That is a QR code containing the client configuration.'
}

finish_setup() {
	echo
	# If the kernel module didn't load, system probably had an outdated kernel
	if ! modprobe -nq wireguard; then
		echo "Warning!"
		echo "Installation was finished, but the WireGuard kernel module could not load."
		echo "Reboot the system to load the most recent kernel."
	else
		echo "Finished!"
	fi
	echo
	echo "The client configuration is available in: $export_dir$client.conf"
	echo "New clients can be added by running this script again."
}

select_menu_option() {
	echo
	echo "WireGuard is already installed."
	echo
	echo "Select an option:"
	echo "   1) Add a new client"
	echo "   2) List existing clients"
	echo "   3) Remove an existing client"
	echo "   4) Show QR code for a client"
	echo "   5) Remove WireGuard"
	echo "   6) Exit"
	read -rp "Option: " option
	until [[ "$option" =~ ^[1-6]$ ]]; do
		echo "$option: invalid selection."
		read -rp "Option: " option
	done
}

show_clients() {
	grep '^# BEGIN_PEER' "$WG_CONF" | cut -d ' ' -f 3 | nl -s ') '
}

enter_client_name() {
	echo
	echo "Provide a name for the client:"
	read -rp "Name: " unsanitized_client
	[ -z "$unsanitized_client" ] && abort_and_exit
	set_client_name
	while [[ -z "$client" ]] || grep -q "^# BEGIN_PEER $client$" "$WG_CONF"; do
		if [ -z "$client" ]; then
			echo "Invalid client name. Use one word only, no special characters except '-' and '_'."
		else
			echo "$client: invalid name. Client already exists."
		fi
		read -rp "Name: " unsanitized_client
		[ -z "$unsanitized_client" ] && abort_and_exit
		set_client_name
	done
}

update_wg_conf() {
	# Append new client configuration to the WireGuard interface
	wg addconf wg0 <(sed -n "/^# BEGIN_PEER $client/,/^# END_PEER $client/p" "$WG_CONF")
}

print_client_added() {
	echo
	echo "$client added. Configuration available in: $export_dir$client.conf"
}

print_check_clients() {
	echo
	echo "Checking for existing client(s)..."
}

check_clients() {
	num_of_clients=$(grep -c '^# BEGIN_PEER' "$WG_CONF")
	if [[ "$num_of_clients" = 0 ]]; then
		echo
		echo "There are no existing clients!"
		exit 1
	fi
}

print_client_total() {
	if [ "$num_of_clients" = 1 ]; then
		printf '\n%s\n' "Total: 1 client"
	elif [ -n "$num_of_clients" ]; then
		printf '\n%s\n' "Total: $num_of_clients clients"
	fi
}

select_client_to() {
	echo
	echo "Select the client to $1:"
	show_clients
	read -rp "Client: " client_num
	[ -z "$client_num" ] && abort_and_exit
	until [[ "$client_num" =~ ^[0-9]+$ && "$client_num" -le "$num_of_clients" ]]; do
		echo "$client_num: invalid selection."
		read -rp "Client: " client_num
		[ -z "$client_num" ] && abort_and_exit
	done
	client=$(grep '^# BEGIN_PEER' "$WG_CONF" | cut -d ' ' -f 3 | sed -n "$client_num"p)
}

confirm_remove_client() {
	if [ "$assume_yes" != 1 ]; then
		echo
		read -rp "Confirm $client removal? [y/N]: " remove
		until [[ "$remove" =~ ^[yYnN]*$ ]]; do
			echo "$remove: invalid selection."
			read -rp "Confirm $client removal? [y/N]: " remove
		done
	else
		remove=y
	fi
}

remove_client_conf() {
	get_export_dir
	wg_file="$export_dir$client.conf"
	if [ -f "$wg_file" ]; then
		echo "Removing $wg_file..."
		rm -f "$wg_file"
	fi
}

print_remove_client() {
	echo
	echo "Removing $client..."
}

remove_client_wg() {
	# The following is the right way to avoid disrupting other active connections:
	# Remove from the live interface
	wg set wg0 peer "$(sed -n "/^# BEGIN_PEER $client$/,\$p" "$WG_CONF" | grep -m 1 PublicKey | cut -d " " -f 3)" remove
	# Remove from the configuration file
	sed -i "/^# BEGIN_PEER $client$/,/^# END_PEER $client$/d" "$WG_CONF"
	remove_client_conf
}

print_client_removed() {
	echo
	echo "$client removed!"
}

print_client_removal_aborted() {
	echo
	echo "$client removal aborted!"
}

check_client_conf() {
	wg_file="$export_dir$client.conf"
	if [ ! -f "$wg_file" ]; then
		echo "Error: Cannot show QR code. Missing client config file $wg_file" >&2
		echo "       You may instead re-run this script and add a new client." >&2
		exit 1
	fi
}

print_client_conf() {
	echo
	echo "Configuration for '$client' is available in: $wg_file"
}

confirm_remove_wg() {
	if [ "$assume_yes" != 1 ]; then
		echo
		read -rp "Confirm WireGuard removal? [y/N]: " remove
		until [[ "$remove" =~ ^[yYnN]*$ ]]; do
			echo "$remove: invalid selection."
			read -rp "Confirm WireGuard removal? [y/N]: " remove
		done
	else
		remove=y
	fi
}

print_remove_wg() {
	echo
	echo "Removing WireGuard, please wait..."
}

disable_wg_service() {
	systemctl disable --now wg-quick@wg0.service
}

remove_sysctl_rules() {
	rm -f /etc/sysctl.d/99-wireguard-forward.conf /etc/sysctl.d/99-wireguard-optimize.conf
	if [ ! -f /usr/sbin/openvpn ] && [ ! -f /usr/sbin/ipsec ] \
		&& [ ! -f /usr/local/sbin/ipsec ]; then
		echo 0 > /proc/sys/net/ipv4/ip_forward
		echo 0 > /proc/sys/net/ipv6/conf/all/forwarding
	fi
}

remove_rclocal_rules() {
	ipt_cmd="systemctl restart wg-iptables.service"
	if grep -qs "$ipt_cmd" /etc/rc.local; then
		sed --follow-symlinks -i "/^$ipt_cmd/d" /etc/rc.local
	fi
}

print_wg_removed() {
	echo
	echo "WireGuard removed!"
}

print_wg_removal_aborted() {
	echo
	echo "WireGuard removal aborted!"
}

wgsetup() {

export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

check_root
check_shell
check_kernel
check_os
check_os_ver
check_container
check_secure_boot

WG_CONF="/etc/wireguard/wg0.conf"

auto=0
assume_yes=0
add_client=0
list_clients=0
remove_client=0
show_client_qr=0
remove_wg=0
public_ip=""
server_addr=""
server_port=""
first_client_name=""
unsanitized_client=""
client=""
dns=""
dns1=""
dns2=""

parse_args "$@"
check_args

if [ "$add_client" = 1 ]; then
	show_header
	new_client add_client
	update_wg_conf
	echo
	show_client_qr_code
	print_client_added
	exit 0
fi

if [ "$list_clients" = 1 ]; then
	show_header
	print_check_clients
	check_clients
	echo
	show_clients
	print_client_total
	exit 0
fi

if [ "$remove_client" = 1 ]; then
	show_header
	confirm_remove_client
	if [[ "$remove" =~ ^[yY]$ ]]; then
		print_remove_client
		remove_client_wg
		print_client_removed
		exit 0
	else
		print_client_removal_aborted
		exit 1
	fi
fi

if [ "$show_client_qr" = 1 ]; then
	show_header
	echo
	get_export_dir
	check_client_conf
	show_client_qr_code
	print_client_conf
	exit 0
fi

if [ "$remove_wg" = 1 ]; then
	show_header
	confirm_remove_wg
	if [[ "$remove" =~ ^[yY]$ ]]; then
		print_remove_wg
		remove_firewall_rules
		disable_wg_service
		remove_sysctl_rules
		remove_rclocal_rules
		remove_pkgs
		print_wg_removed
		exit 0
	else
		print_wg_removal_aborted
		exit 1
	fi
fi

if [[ ! -e "$WG_CONF" ]]; then
	check_nftables
	install_wget
	install_iproute
	show_welcome
	if [ "$auto" = 0 ]; then
		enter_server_address
	else
		if [ -n "$server_addr" ]; then
			ip="$server_addr"
		else
			detect_ip
			check_nat_ip
		fi
	fi
	show_config
	detect_ipv6
	select_port
	enter_first_client_name
	if [ "$auto" = 0 ]; then
		select_dns
	fi
	show_setup_ready
	check_firewall
	confirm_setup
	show_start_setup
	install_pkgs
	create_server_config
	update_sysctl
	create_firewall_rules
	if [ "$os" != "openSUSE" ]; then
		update_rclocal
	fi
	new_client
	start_wg_service
	echo
	show_client_qr_code
	if [ "$auto" != 0 ] && check_dns_name "$server_addr"; then
		show_dns_name_note "$server_addr"
	fi
	finish_setup
else
	show_header
	select_menu_option
	case "$option" in
		1)
			enter_client_name
			select_dns
			new_client add_client
			update_wg_conf
			echo
			show_client_qr_code
			print_client_added
			exit 0
		;;
		2)
			print_check_clients
			check_clients
			echo
			show_clients
			print_client_total
			exit 0
		;;
		3)
			check_clients
			select_client_to remove
			confirm_remove_client
			if [[ "$remove" =~ ^[yY]$ ]]; then
				print_remove_client
				remove_client_wg
				print_client_removed
				exit 0
			else
				print_client_removal_aborted
				exit 1
			fi
		;;
		4)
			check_clients
			select_client_to "show QR code for"
			echo
			get_export_dir
			check_client_conf
			show_client_qr_code
			print_client_conf
			exit 0
		;;
		5)
			confirm_remove_wg
			if [[ "$remove" =~ ^[yY]$ ]]; then
				print_remove_wg
				remove_firewall_rules
				disable_wg_service
				remove_sysctl_rules
				remove_rclocal_rules
				remove_pkgs
				print_wg_removed
				exit 0
			else
				print_wg_removal_aborted
				exit 1
			fi
		;;
		6)
			exit 0
		;;
	esac
fi
}

## Defer setup until we have the complete script
wgsetup "$@"

exit 0
#===EMBEDDED_OPENVPN_INSTALL===
#!/bin/bash
# shellcheck disable=SC1091,SC2034
# SC1091: Not following /etc/os-release (sourced dynamically)
# SC2034: Variables used indirectly or exported for subprocesses

# Secure OpenVPN server installer for Debian, Ubuntu, CentOS, Amazon Linux 2023, Fedora, Oracle Linux, Arch Linux, Rocky Linux and AlmaLinux.
# https://github.com/angristan/openvpn-install

# Configuration constants
readonly DEFAULT_CERT_VALIDITY_DURATION_DAYS=3650 # 10 years
readonly DEFAULT_CRL_VALIDITY_DURATION_DAYS=5475  # 15 years
readonly EASYRSA_VERSION="3.2.6"
readonly EASYRSA_SHA256="c2572990ce91112eef8d1b8e4a3b58790da95b68501785c621f69121dfbd22d7"

# =============================================================================
# Logging Configuration
# =============================================================================
# Set VERBOSE=1 to see command output, VERBOSE=0 (default) for quiet mode
# Set LOG_FILE to customize log location (default: openvpn-install.log in current dir)
# Set LOG_FILE="" to disable file logging
VERBOSE=${VERBOSE:-0}
LOG_FILE=${LOG_FILE:-openvpn-install.log}
OUTPUT_FORMAT=${OUTPUT_FORMAT:-table} # table or json - json suppresses log output

# Color definitions (disabled if not a terminal, unless FORCE_COLOR=1).
# Keep these mutable so --no-color can disable colors after startup.
if [[ -t 1 ]] || [[ $FORCE_COLOR == "1" ]]; then
	COLOR_RESET='\033[0m'
	COLOR_RED='\033[0;31m'
	COLOR_GREEN='\033[0;32m'
	COLOR_YELLOW='\033[0;33m'
	COLOR_BLUE='\033[0;34m'
	COLOR_CYAN='\033[0;36m'
	COLOR_DIM='\033[0;90m'
	COLOR_BOLD='\033[1m'
else
	COLOR_RESET=''
	COLOR_RED=''
	COLOR_GREEN=''
	COLOR_YELLOW=''
	COLOR_BLUE=''
	COLOR_CYAN=''
	COLOR_DIM=''
	COLOR_BOLD=''
fi

# Write to log file (no colors, with timestamp)
_log_to_file() {
	if [[ -n "$LOG_FILE" ]]; then
		echo "$(date '+%Y-%m-%d %H:%M:%S') $*" >>"$LOG_FILE"
	fi
}

# Logging functions
log_info() {
	[[ $OUTPUT_FORMAT == "json" ]] && return
	echo -e "${COLOR_BLUE}[INFO]${COLOR_RESET} $*"
	_log_to_file "[INFO] $*"
}

log_warn() {
	[[ $OUTPUT_FORMAT == "json" ]] && return
	echo -e "${COLOR_YELLOW}[WARN]${COLOR_RESET} $*"
	_log_to_file "[WARN] $*"
}

log_error() {
	echo -e "${COLOR_RED}[ERROR]${COLOR_RESET} $*" >&2
	_log_to_file "[ERROR] $*"
	if [[ -n "$LOG_FILE" ]]; then
		echo -e "${COLOR_YELLOW}        Check the log file for details: ${LOG_FILE}${COLOR_RESET}" >&2
	fi
}

log_fatal() {
	echo -e "${COLOR_RED}[ERROR]${COLOR_RESET} $*" >&2
	_log_to_file "[FATAL] $*"
	if [[ -n "$LOG_FILE" ]]; then
		echo -e "${COLOR_YELLOW}        Check the log file for details: ${LOG_FILE}${COLOR_RESET}" >&2
		_log_to_file "Script exited with error"
	fi
	exit 1
}

log_success() {
	[[ $OUTPUT_FORMAT == "json" ]] && return
	echo -e "${COLOR_GREEN}[OK]${COLOR_RESET} $*"
	_log_to_file "[OK] $*"
}

log_debug() {
	if [[ $VERBOSE -eq 1 && $OUTPUT_FORMAT != "json" ]]; then
		echo -e "${COLOR_DIM}[DEBUG]${COLOR_RESET} $*"
	fi
	_log_to_file "[DEBUG] $*"
}

log_prompt() {
	# For user-facing prompts/questions (no prefix, just cyan)
	# Skip display in non-interactive mode
	if [[ $NON_INTERACTIVE_INSTALL != "y" ]]; then
		echo -e "${COLOR_CYAN}$*${COLOR_RESET}"
	fi
	_log_to_file "[PROMPT] $*"
}

log_header() {
	# For section headers
	# Skip display in non-interactive mode
	if [[ $NON_INTERACTIVE_INSTALL != "y" ]]; then
		echo ""
		echo -e "${COLOR_BOLD}${COLOR_BLUE}=== $* ===${COLOR_RESET}"
		echo ""
	fi
	_log_to_file "=== $* ==="
}

log_menu() {
	# For menu options - only show in interactive mode
	if [[ $NON_INTERACTIVE_INSTALL != "y" ]]; then
		echo "$@"
	fi
}

# Run a command with optional output suppression
# Usage: run_cmd "description" command [args...]
run_cmd() {
	local desc="$1"
	shift
	# Display the command being run
	echo -e "${COLOR_DIM}> $*${COLOR_RESET}"
	_log_to_file "[CMD] $*"
	if [[ $VERBOSE -eq 1 ]]; then
		if [[ -n "$LOG_FILE" ]]; then
			"$@" 2>&1 | tee -a "$LOG_FILE"
		else
			"$@"
		fi
	else
		if [[ -n "$LOG_FILE" ]]; then
			"$@" >>"$LOG_FILE" 2>&1
		else
			"$@" >/dev/null 2>&1
		fi
	fi
	local ret=$?
	if [[ $ret -eq 0 ]]; then
		log_debug "$desc completed successfully"
	else
		log_error "$desc failed with exit code $ret"
	fi
	return $ret
}

# Run a command that must succeed, exit on failure
# Usage: run_cmd_fatal "description" command [args...]
run_cmd_fatal() {
	local desc="$1"
	shift
	if ! run_cmd "$desc" "$@"; then
		log_fatal "$desc failed"
	fi
}

# =============================================================================
# CLI Configuration
# =============================================================================
readonly SCRIPT_NAME="openvpn-install"

# =============================================================================
# Help Text Functions
# =============================================================================
show_help() {
	cat <<-EOF
		OpenVPN installer and manager

		Usage: $SCRIPT_NAME <command> [options]

		Commands:
			install       Install and configure OpenVPN server
			uninstall     Remove OpenVPN server
			client        Manage client certificates
			server        Server management
			interactive   Launch interactive menu

		Global Options:
			--verbose     Show detailed output
			--log <path>  Log file path (default: openvpn-install.log)
			--no-log      Disable file logging
			--no-color    Disable colored output
			-h, --help    Show help

		Run '$SCRIPT_NAME <command> --help' for command-specific help.
	EOF
}

show_install_help() {
	cat <<-EOF
		Install and configure OpenVPN server

		Usage: $SCRIPT_NAME install [options]

		Options:
			-i, --interactive     Run interactive install wizard

		Network Options:
			--endpoint <host>     Public IP or hostname for clients (auto-detected)
			--endpoint-type <4|6> Endpoint IP version: 4 or 6 (default: 4)
			--ip <addr>           Server listening IP (auto-detected)
			--client-ipv4         Enable IPv4 for VPN clients (default: enabled)
			--no-client-ipv4      Disable IPv4 for VPN clients
			--client-ipv6         Enable IPv6 for VPN clients
			--no-client-ipv6      Disable IPv6 for VPN clients (default)
			--subnet-ipv4 <x.x.x.0>  IPv4 VPN subnet (default: 10.8.0.0)
			--subnet-ipv6 <prefix>   IPv6 VPN subnet (default: fd42:42:42:42::)
			--route-internet      Route client internet traffic through VPN (default)
			--no-route-internet   Keep client internet traffic outside VPN
			--client-to-client    Allow VPN clients to access each other
			--no-client-to-client Isolate VPN clients from each other (default)
			--local-network <CIDR>  Allow access to a server-side network (repeatable)
			--port <num>          OpenVPN port (default: 1194)
			--port-random         Use random port (49152-65535)
			--protocol <proto>    Protocol: udp or tcp (default: udp)
			--mtu <size>          Tunnel MTU (default: 1500)

		DNS Options:
			--dns <provider>      DNS provider (default: cloudflare)
				Providers: system, unbound, cloudflare, quad9, quad9-uncensored,
				fdn, dnswatch, opendns, google, yandex, adguard, nextdns, custom
			--dns-primary <ip>    Custom primary DNS (requires --dns custom)
			--dns-secondary <ip>  Custom secondary DNS (optional)

		Security Options:
			--cipher <cipher>     Data channel cipher (default: AES-128-GCM)
				Ciphers: AES-128-GCM, AES-192-GCM, AES-256-GCM, AES-128-CBC,
				AES-192-CBC, AES-256-CBC, CHACHA20-POLY1305
			--cert-type <type>    Certificate type: ecdsa or rsa (default: ecdsa)
			--cert-curve <curve>  ECDSA curve (default: prime256v1)
				Curves: prime256v1, secp384r1, secp521r1
			--rsa-bits <size>     RSA key size: 2048, 3072, 4096 (default: 2048)
			--cc-cipher <cipher>  Control channel cipher (auto-selected)
			--tls-version-min <ver>  Minimum TLS version: 1.2 or 1.3 (default: 1.2)
			--tls-ciphersuites <list>  TLS 1.3 cipher suites, colon-separated
			--tls-groups <list>   Key exchange groups, colon-separated
				(default: X25519:prime256v1:secp384r1:secp521r1)
			--hmac <alg>          HMAC algorithm: SHA256, SHA384, SHA512 (default: SHA256)
			--tls-sig <mode>      TLS mode: crypt-v2, crypt, auth (default: crypt-v2)
			--auth-mode <mode>    Auth mode: pki, fingerprint (default: pki)
				fingerprint requires OpenVPN 2.6+
			--server-cert-days <n>  Server cert validity in days (default: 3650)

		Other Options:
			--multi-client        Allow same cert on multiple devices

		Initial Client Options:
			--client <name>       Initial client name (default: client)
			--client-password [p] Password-protect client (prompts if no value given)
			--client-cert-days <n>  Client cert validity in days (default: 3650)
			--no-client           Skip initial client creation

		Examples:
			$SCRIPT_NAME install
			$SCRIPT_NAME install --port 443 --protocol tcp
			$SCRIPT_NAME install --dns quad9 --cipher AES-256-GCM
			$SCRIPT_NAME install -i
	EOF
}

show_uninstall_help() {
	cat <<-EOF
		Remove OpenVPN server

		Usage: $SCRIPT_NAME uninstall [options]

		Options:
			-f, --force   Skip confirmation prompt

		Examples:
			$SCRIPT_NAME uninstall
			$SCRIPT_NAME uninstall --force
	EOF
}

show_client_help() {
	cat <<-EOF
		Manage client certificates

		Usage: $SCRIPT_NAME client <subcommand> [options]

		Subcommands:
			add <name>     Add a new client
			list           List all clients
			revoke <name>  Revoke a client certificate
			renew <name>   Renew a client certificate

		Run '$SCRIPT_NAME client <subcommand> --help' for more info.
	EOF
}

show_client_add_help() {
	cat <<-EOF
		Add a new VPN client

		Usage: $SCRIPT_NAME client add <name> [options]

		Options:
			--password [pass]   Password-protect client (prompts if no value given)
			--cert-days <n>     Certificate validity in days (default: 3650)
			--output <path>     Output path for .ovpn file (default: ~/<name>.ovpn)

		Examples:
			$SCRIPT_NAME client add alice
			$SCRIPT_NAME client add bob --password
			$SCRIPT_NAME client add charlie --cert-days 365 --output /tmp/charlie.ovpn
	EOF
}

show_client_list_help() {
	cat <<-EOF
		List all client certificates

		Usage: $SCRIPT_NAME client list [options]

		Options:
			--format <fmt>  Output format: table or json (default: table)

		Examples:
			$SCRIPT_NAME client list
			$SCRIPT_NAME client list --format json
	EOF
}

show_client_revoke_help() {
	cat <<-EOF
		Revoke a client certificate

		Usage: $SCRIPT_NAME client revoke <name> [options]

		Options:
			-f, --force   Skip confirmation prompt

		Examples:
			$SCRIPT_NAME client revoke alice
			$SCRIPT_NAME client revoke bob --force
	EOF
}

show_client_renew_help() {
	cat <<-EOF
		Renew a client certificate

		Usage: $SCRIPT_NAME client renew <name> [options]

		Options:
			--cert-days <n>   New certificate validity in days (default: 3650)

		Examples:
			$SCRIPT_NAME client renew alice
			$SCRIPT_NAME client renew bob --cert-days 365
	EOF
}

show_server_help() {
	cat <<-EOF
		Server management

		Usage: $SCRIPT_NAME server <subcommand> [options]

		Subcommands:
			status   List currently connected clients
			renew    Renew server certificate

		Run '$SCRIPT_NAME server <subcommand> --help' for more info.
	EOF
}

show_server_status_help() {
	cat <<-EOF
		List currently connected clients

		Note: Client data is updated every 60 seconds by OpenVPN.

		Usage: $SCRIPT_NAME server status [options]

		Options:
			--format <fmt>  Output format: table or json (default: table)

		Examples:
			$SCRIPT_NAME server status
			$SCRIPT_NAME server status --format json
	EOF
}

show_server_renew_help() {
	cat <<-EOF
		Renew server certificate

		Usage: $SCRIPT_NAME server renew [options]

		Options:
			--cert-days <n>   New certificate validity in days (default: 3650)
			-f, --force       Skip confirmation/warning

		Examples:
			$SCRIPT_NAME server renew
			$SCRIPT_NAME server renew --cert-days 1825
	EOF
}

# =============================================================================
# CLI Command Handlers
# =============================================================================

# Check if OpenVPN is installed
isOpenVPNInstalled() {
	[[ -e /etc/openvpn/server/server.conf ]]
}

# Require OpenVPN to be installed
requireOpenVPN() {
	if ! isOpenVPNInstalled; then
		log_fatal "OpenVPN is not installed. Run '$SCRIPT_NAME install' first."
	fi
}

# Require OpenVPN to NOT be installed
requireNoOpenVPN() {
	if isOpenVPNInstalled; then
		log_fatal "OpenVPN is already installed. Use '$SCRIPT_NAME client' to manage clients or '$SCRIPT_NAME uninstall' to remove."
	fi
}

# Parse DNS provider string to DNS number
parse_dns_provider() {
	case "$1" in
	system | unbound | cloudflare | quad9 | quad9-uncensored | fdn | dnswatch | opendns | google | yandex | adguard | nextdns | custom)
		DNS="$1"
		;;
	*) log_fatal "Invalid DNS provider: $1. See '$SCRIPT_NAME install --help' for valid providers." ;;
	esac
}

# Parse cipher string
parse_cipher() {
	case "$1" in
	AES-128-GCM | AES-192-GCM | AES-256-GCM | AES-128-CBC | AES-192-CBC | AES-256-CBC | CHACHA20-POLY1305)
		CIPHER="$1"
		;;
	*) log_fatal "Invalid cipher: $1. See '$SCRIPT_NAME install --help' for valid ciphers." ;;
	esac
}

# Parse curve string
parse_curve() {
	case "$1" in
	prime256v1 | secp384r1 | secp521r1) echo "$1" ;;
	*) log_fatal "Invalid curve: $1. Valid curves: prime256v1, secp384r1, secp521r1" ;;
	esac
}

# =============================================================================
# Configuration Constants
# =============================================================================
# Protocol options
readonly PROTOCOLS=("udp" "tcp")

# DNS providers (use string names)
readonly DNS_PROVIDERS=("system" "unbound" "cloudflare" "quad9" "quad9-uncensored" "fdn" "dnswatch" "opendns" "google" "yandex" "adguard" "nextdns" "custom")

# Cipher options
readonly CIPHERS=("AES-128-GCM" "AES-192-GCM" "AES-256-GCM" "AES-128-CBC" "AES-192-CBC" "AES-256-CBC" "CHACHA20-POLY1305")

# Certificate types (use strings)
readonly CERT_TYPES=("ecdsa" "rsa")

# ECDSA curves
readonly CERT_CURVES=("prime256v1" "secp384r1" "secp521r1")

# RSA key sizes
readonly RSA_KEY_SIZES=("2048" "3072" "4096")

# TLS versions
readonly TLS_VERSIONS=("1.2" "1.3")

# TLS signature modes (use strings)
readonly TLS_SIG_MODES=("crypt-v2" "crypt" "auth")

# Authentication modes: pki (CA-based) or fingerprint (peer-fingerprint, OpenVPN 2.6+)
readonly AUTH_MODES=("pki" "fingerprint")

# HMAC algorithms
readonly HMAC_ALGS=("SHA256" "SHA384" "SHA512")

# Networks that internet access must not implicitly expose. Explicit local
# networks are allowed before these deny rules are evaluated.
readonly PROTECTED_IPV4_NETWORKS=("10.0.0.0/8" "100.64.0.0/10" "127.0.0.0/8" "169.254.0.0/16" "172.16.0.0/12" "192.168.0.0/16")
readonly PROTECTED_IPV6_NETWORKS=("::1/128" "fc00::/7" "fe80::/10")

# TLS 1.3 cipher suite options
readonly TLS13_OPTIONS=("all" "aes-256-only" "aes-128-only" "chacha20-only")

# TLS groups options
readonly TLS_GROUPS_OPTIONS=("all" "x25519-only" "nist-only")

# =============================================================================
# Set Installation Defaults
# =============================================================================
# Centralized function to set all defaults - called before configuration
set_installation_defaults() {
	# Network
	ENDPOINT_TYPE="${ENDPOINT_TYPE:-4}"
	CLIENT_IPV4="${CLIENT_IPV4:-y}"
	CLIENT_IPV6="${CLIENT_IPV6:-n}"
	VPN_SUBNET_IPV4="${VPN_SUBNET_IPV4:-10.8.0.0}"
	VPN_SUBNET_IPV6="${VPN_SUBNET_IPV6:-fd42:42:42:42::}"
	ROUTE_INTERNET="${ROUTE_INTERNET:-y}"
	CLIENT_TO_CLIENT="${CLIENT_TO_CLIENT:-n}"
	LOCAL_NETWORKS="${LOCAL_NETWORKS:-}"
	PORT="${PORT:-1194}"
	PROTOCOL="${PROTOCOL:-udp}"

	# DNS (use string name)
	DNS="${DNS:-cloudflare}"

	# Multi-client
	MULTI_CLIENT="${MULTI_CLIENT:-n}"

	# Encryption
	CIPHER="${CIPHER:-AES-128-GCM}"
	CERT_TYPE="${CERT_TYPE:-ecdsa}"
	CERT_CURVE="${CERT_CURVE:-prime256v1}"
	RSA_KEY_SIZE="${RSA_KEY_SIZE:-2048}"
	TLS_VERSION_MIN="${TLS_VERSION_MIN:-1.2}"
	TLS13_CIPHERSUITES="${TLS13_CIPHERSUITES:-TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256}"
	TLS_GROUPS="${TLS_GROUPS:-X25519:prime256v1:secp384r1:secp521r1}"
	HMAC_ALG="${HMAC_ALG:-SHA256}"
	TLS_SIG="${TLS_SIG:-crypt-v2}"
	AUTH_MODE="${AUTH_MODE:-pki}"

	# Derive CC_CIPHER from CERT_TYPE if not set
	if [[ -z $CC_CIPHER ]]; then
		if [[ $CERT_TYPE == "ecdsa" ]]; then
			CC_CIPHER="TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256"
		else
			CC_CIPHER="TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256"
		fi
	fi

	# Client
	CLIENT="${CLIENT:-client}"
	PASS="${PASS:-1}"
	CLIENT_CERT_DURATION_DAYS="${CLIENT_CERT_DURATION_DAYS:-$DEFAULT_CERT_VALIDITY_DURATION_DAYS}"
	SERVER_CERT_DURATION_DAYS="${SERVER_CERT_DURATION_DAYS:-$DEFAULT_CERT_VALIDITY_DURATION_DAYS}"

	# Note: Gateway values (VPN_GATEWAY_IPV4, VPN_GATEWAY_IPV6) and IPV6_SUPPORT
	# are computed in prepare_network_config() which is called after validation
}

# Version comparison: returns 0 if version1 >= version2
version_ge() {
	local ver1="$1" ver2="$2"
	# Use sort -V for version comparison
	[[ "$(printf '%s\n%s' "$ver1" "$ver2" | sort -V | head -n1)" == "$ver2" ]]
}

# Get installed OpenVPN version (e.g., "2.6.12")
get_openvpn_version() {
	openvpn --version 2>/dev/null | head -1 | awk '{print $2}'
}

# Validation functions
validate_port() {
	local port="$1"
	if ! [[ "$port" =~ ^[0-9]+$ ]] || [[ "$port" -lt 1 ]] || [[ "$port" -gt 65535 ]]; then
		log_fatal "Invalid port: $port. Must be a number between 1 and 65535."
	fi
}

validate_subnet_ipv4() {
	local subnet="$1"
	# Check format: x.x.x.0 where x is 0-255
	if ! [[ "$subnet" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.0$ ]]; then
		log_fatal "Invalid IPv4 subnet: $subnet. Must be in format x.x.x.0 (e.g., 10.8.0.0)"
	fi
	local octet1="${BASH_REMATCH[1]}"
	local octet2="${BASH_REMATCH[2]}"
	local octet3="${BASH_REMATCH[3]}"
	# Validate each octet is 0-255
	if [[ "$octet1" -gt 255 ]] || [[ "$octet2" -gt 255 ]] || [[ "$octet3" -gt 255 ]]; then
		log_fatal "Invalid IPv4 subnet: $subnet. Octets must be 0-255."
	fi
	# Check for RFC1918 private address ranges
	if ! { [[ "$octet1" -eq 10 ]] ||
		[[ "$octet1" -eq 172 && "$octet2" -ge 16 && "$octet2" -le 31 ]] ||
		[[ "$octet1" -eq 192 && "$octet2" -eq 168 ]]; }; then
		log_fatal "Invalid IPv4 subnet: $subnet. Must be a private network (10.x.x.0, 172.16-31.x.0, or 192.168.x.0)."
	fi
}

validate_subnet_ipv6() {
	local subnet="$1"
	# Accept format: IPv6 address ending with :: (prefix only, no CIDR notation here)
	# We expect formats like: fd42:42:42:42:: or fdxx:xxxx:xxxx:xxxx::
	# The script will append /112 for the server directive

	# IPv6 ULA validation (fd00::/8 range with at least /48 prefix)
	# ULA format: fdxx:xxxx:xxxx:: or fdxx:xxxx:xxxx:xxxx:: where x is hex
	if ! [[ "$subnet" =~ ^fd[0-9a-fA-F]{2}(:[0-9a-fA-F]{1,4}){2,5}::$ ]]; then
		log_fatal "Invalid IPv6 subnet: $subnet. Must be a ULA address with at least a /48 prefix, ending with :: (e.g., fd42:42:42::)"
	fi
}

is_valid_ipv4_cidr() {
	local cidr="$1" address prefix extra
	local -a octets

	[[ $cidr == */* ]] || return 1
	address="${cidr%/*}"
	prefix="${cidr##*/}"
	[[ $prefix =~ ^(0|[1-9][0-9]?)$ ]] || return 1
	prefix=$((10#$prefix))
	((prefix >= 1 && prefix <= 32)) || return 1

	IFS='.' read -r -a octets <<<"$address"
	[[ ${#octets[@]} -eq 4 ]] || return 1
	for extra in "${octets[@]}"; do
		[[ $extra =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
		extra=$((10#$extra))
		((extra >= 0 && extra <= 255)) || return 1
	done

	local ip mask
	ip=$(((10#${octets[0]} << 24) | (10#${octets[1]} << 16) | (10#${octets[2]} << 8) | 10#${octets[3]}))
	if ((prefix == 0)); then
		mask=0
	else
		mask=$(((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF))
	fi
	(((ip & mask) == ip))
}

expand_ipv6_address() {
	local address="$1"
	local -n result_ref="$2"
	local left right remainder part
	local -a left_parts=() right_parts=()

	[[ $address == *:* ]] || return 1
	[[ $address =~ ^[0-9a-fA-F:]+$ ]] || return 1

	if [[ $address == *::* ]]; then
		remainder="${address#*::}"
		[[ $remainder != *::* ]] || return 1
		left="${address%%::*}"
		right="${address#*::}"
		[[ -z $left ]] || IFS=':' read -r -a left_parts <<<"$left"
		[[ -z $right ]] || IFS=':' read -r -a right_parts <<<"$right"
		((${#left_parts[@]} + ${#right_parts[@]} < 8)) || return 1
	else
		IFS=':' read -r -a left_parts <<<"$address"
		[[ ${#left_parts[@]} -eq 8 ]] || return 1
	fi

	for part in "${left_parts[@]}" "${right_parts[@]}"; do
		[[ $part =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
	done

	result_ref=()
	for part in "${left_parts[@]}"; do
		result_ref+=("$((16#$part))")
	done
	while ((${#result_ref[@]} + ${#right_parts[@]} < 8)); do
		result_ref+=(0)
	done
	for part in "${right_parts[@]}"; do
		result_ref+=("$((16#$part))")
	done
	[[ ${#result_ref[@]} -eq 8 ]]
}

is_valid_ipv6_cidr() {
	local cidr="$1" address prefix_text prefix index remaining host_mask
	local -a hextets

	[[ $cidr == */* ]] || return 1
	address="${cidr%/*}"
	prefix_text="${cidr##*/}"
	[[ $prefix_text =~ ^(0|[1-9][0-9]{0,2})$ ]] || return 1
	prefix=$((10#$prefix_text))
	((prefix >= 1 && prefix <= 128)) || return 1
	expand_ipv6_address "$address" hextets || return 1

	remaining=$prefix
	for index in "${!hextets[@]}"; do
		if ((remaining >= 16)); then
			remaining=$((remaining - 16))
		elif ((remaining <= 0)); then
			((hextets[index] == 0)) || return 1
		else
			host_mask=$(((1 << (16 - remaining)) - 1))
			(((hextets[index] & host_mask) == 0)) || return 1
			remaining=0
		fi
	done
}

is_valid_local_network() {
	is_valid_ipv4_cidr "$1" || is_valid_ipv6_cidr "$1"
}

is_private_ipv4_network() {
	local cidr="$1" address prefix first second
	is_valid_ipv4_cidr "$cidr" || return 1

	address="${cidr%/*}"
	prefix=$((10#${cidr##*/}))
	IFS='.' read -r first second _ <<<"$address"

	case "$first" in
	10)
		((prefix >= 8))
		;;
	172)
		((second >= 16 && second <= 31 && prefix >= 12))
		;;
	192)
		((second == 168 && prefix >= 16))
		;;
	*)
		return 1
		;;
	esac
}

is_private_ipv6_network() {
	local cidr="$1" address prefix
	local -a hextets
	is_valid_ipv6_cidr "$cidr" || return 1

	address="${cidr%/*}"
	prefix=$((10#${cidr##*/}))
	expand_ipv6_address "$address" hextets || return 1
	((prefix >= 7 && (hextets[0] & 0xFE00) == 0xFC00))
}

interface_has_public_ipv4() {
	local interface="$1" address
	while read -r _ _ _ address _; do
		[[ -n $address ]] || continue
		is_private_ipv4_network "${address%/*}/32" || return 0
	done < <(ip -4 -o address show dev "$interface" scope global 2>/dev/null || true)
	return 1
}

detect_private_local_networks() {
	local detect_ipv4="${1:-y}" detect_ipv6="${2:-y}" route network interface
	local -a detected_networks=()

	if [[ $detect_ipv4 == "y" ]]; then
		while IFS= read -r route; do
			[[ " $route " == *" via "* ]] && continue
			network="${route%% *}"
			is_private_ipv4_network "$network" || continue
			[[ $route == *" dev "* ]] || continue
			interface="${route#* dev }"
			interface="${interface%% *}"
			interface_has_public_ipv4 "$interface" && continue
			if [[ -n ${VPN_SUBNET_IPV4:-} ]] && ipv4_cidrs_overlap "$network" "${VPN_SUBNET_IPV4}/24"; then
				continue
			fi
			if ((${#detected_networks[@]} == 0)) || [[ " ${detected_networks[*]} " != *" $network "* ]]; then
				detected_networks+=("$network")
			fi
		done < <(ip -4 -o route show type unicast 2>/dev/null || true)
	fi

	if [[ $detect_ipv6 == "y" ]]; then
		while IFS= read -r route; do
			[[ " $route " == *" via "* ]] && continue
			network="${route%% *}"
			is_private_ipv6_network "$network" || continue
			if [[ -n ${VPN_SUBNET_IPV6:-} ]] && ipv6_cidrs_overlap "$network" "${VPN_SUBNET_IPV6}/112"; then
				continue
			fi
			if ((${#detected_networks[@]} == 0)) || [[ " ${detected_networks[*]} " != *" $network "* ]]; then
				detected_networks+=("$network")
			fi
		done < <(ip -6 -o route show type unicast 2>/dev/null || true)
	fi

	((${#detected_networks[@]} > 0)) || return 0
	local IFS=,
	printf '%s\n' "${detected_networks[*]}"
}

add_local_network() {
	local network="${1//[[:space:]]/}"
	is_valid_local_network "$network" || log_fatal "Invalid local network: $1. Use a network CIDR such as 192.168.1.0/24 or fd00:1::/64."

	if [[ -z $LOCAL_NETWORKS ]]; then
		LOCAL_NETWORKS="$network"
	elif [[ ",$LOCAL_NETWORKS," != *",$network,"* ]]; then
		LOCAL_NETWORKS+=",$network"
	fi
}

normalize_local_networks() {
	local configured="${LOCAL_NETWORKS//[[:space:]]/}" network
	LOCAL_NETWORKS=""
	[[ -z $configured ]] && return

	while IFS= read -r network; do
		add_local_network "$network"
	done < <(tr ',' '\n' <<<"$configured")
}

local_networks_for_family() {
	local family="$1" network
	[[ -z $LOCAL_NETWORKS ]] && return

	while IFS= read -r network; do
		if [[ $family == "4" && $network == *.* ]] || [[ $family == "6" && $network == *:* ]]; then
			echo "$network"
		fi
	done < <(tr ',' '\n' <<<"$LOCAL_NETWORKS")
}

has_local_network_family() {
	[[ -n $(local_networks_for_family "$1") ]]
}

ipv4_prefix_to_netmask() {
	local prefix="$1" mask
	if ((prefix == 0)); then
		mask=0
	else
		mask=$(((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF))
	fi
	printf '%d.%d.%d.%d\n' \
		$(((mask >> 24) & 255)) \
		$(((mask >> 16) & 255)) \
		$(((mask >> 8) & 255)) \
		$((mask & 255))
}

ipv4_cidrs_overlap() {
	local first="$1" second="$2" first_address second_address first_prefix second_prefix prefix mask
	local -a first_octets second_octets
	first_address="${first%/*}"
	second_address="${second%/*}"
	first_prefix=$((10#${first##*/}))
	second_prefix=$((10#${second##*/}))
	prefix=$first_prefix
	((second_prefix < prefix)) && prefix=$second_prefix
	IFS='.' read -r -a first_octets <<<"$first_address"
	IFS='.' read -r -a second_octets <<<"$second_address"
	mask=$(((0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF))
	local first_ip=$(((10#${first_octets[0]} << 24) | (10#${first_octets[1]} << 16) | (10#${first_octets[2]} << 8) | 10#${first_octets[3]}))
	local second_ip=$(((10#${second_octets[0]} << 24) | (10#${second_octets[1]} << 16) | (10#${second_octets[2]} << 8) | 10#${second_octets[3]}))
	(((first_ip & mask) == (second_ip & mask)))
}

ipv6_cidrs_overlap() {
	local first="$1" second="$2" first_prefix second_prefix prefix index remaining mask
	local -a first_hextets second_hextets
	first_prefix=$((10#${first##*/}))
	second_prefix=$((10#${second##*/}))
	prefix=$first_prefix
	((second_prefix < prefix)) && prefix=$second_prefix
	expand_ipv6_address "${first%/*}" first_hextets || return 1
	expand_ipv6_address "${second%/*}" second_hextets || return 1

	remaining=$prefix
	for index in "${!first_hextets[@]}"; do
		((remaining <= 0)) && return 0
		if ((remaining >= 16)); then
			((first_hextets[index] == second_hextets[index])) || return 1
			remaining=$((remaining - 16))
		else
			mask=$(((0xFFFF << (16 - remaining)) & 0xFFFF))
			(((first_hextets[index] & mask) == (second_hextets[index] & mask)))
			return
		fi
	done
	return 0
}

validate_positive_int() {
	local value="$1"
	local name="$2"
	if ! [[ "$value" =~ ^[0-9]+$ ]] || [[ "$value" -lt 1 ]]; then
		log_fatal "Invalid $name: $value. Must be a positive integer."
	fi
}

validate_mtu() {
	local mtu="$1"
	if ! [[ "$mtu" =~ ^[0-9]+$ ]] || [[ "$mtu" -lt 576 ]] || [[ "$mtu" -gt 65535 ]]; then
		log_fatal "Invalid MTU: $mtu. Must be between 576 and 65535."
	fi
}

# Maximum length for client names (OpenSSL CN limit)
readonly MAX_CLIENT_NAME_LENGTH=64

# Check if client name is valid (non-fatal, returns true/false)
is_valid_client_name() {
	local name="$1"
	[[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]] && [[ ${#name} -le $MAX_CLIENT_NAME_LENGTH ]]
}

# Validate client name and exit with error if invalid
validate_client_name() {
	local name="$1"
	if [[ -z "$name" ]]; then
		log_fatal "Client name cannot be empty."
	fi
	if ! [[ "$name" =~ ^[a-zA-Z0-9_-]+$ ]]; then
		log_fatal "Invalid client name: $name. Only alphanumeric characters, underscores, and hyphens are allowed."
	fi
	if [[ ${#name} -gt $MAX_CLIENT_NAME_LENGTH ]]; then
		log_fatal "Client name too long: ${#name} characters. Maximum is $MAX_CLIENT_NAME_LENGTH characters (OpenSSL CN limit)."
	fi
}

# Validate all configuration values (catches invalid env vars in non-interactive mode)
validate_configuration() {
	# Validate PROTOCOL
	case "$PROTOCOL" in
	udp | tcp) ;;
	*) log_fatal "Invalid protocol: $PROTOCOL. Must be 'udp' or 'tcp'." ;;
	esac

	# Validate DNS. Split-tunnel installs do not push a DNS server.
	case "$DNS" in
	system | unbound | cloudflare | quad9 | quad9-uncensored | fdn | dnswatch | opendns | google | yandex | adguard | nextdns | custom) ;;
	"")
		[[ $ROUTE_INTERNET == "n" ]] || log_fatal "A DNS provider is required when internet routing is enabled."
		;;
	*) log_fatal "Invalid DNS provider: $DNS. Valid providers: system, unbound, cloudflare, quad9, quad9-uncensored, fdn, dnswatch, opendns, google, yandex, adguard, nextdns, custom" ;;
	esac

	# Validate CERT_TYPE
	case "$CERT_TYPE" in
	ecdsa | rsa) ;;
	*) log_fatal "Invalid cert type: $CERT_TYPE. Must be 'ecdsa' or 'rsa'." ;;
	esac

	# Validate TLS_SIG
	case "$TLS_SIG" in
	crypt-v2 | crypt | auth) ;;
	*) log_fatal "Invalid TLS signature mode: $TLS_SIG. Must be 'crypt-v2', 'crypt', or 'auth'." ;;
	esac

	# Validate AUTH_MODE
	case "$AUTH_MODE" in
	pki | fingerprint) ;;
	*) log_fatal "Invalid auth mode: $AUTH_MODE. Must be 'pki' or 'fingerprint'." ;;
	esac

	# Fingerprint mode requires OpenVPN 2.6+
	if [[ $AUTH_MODE == "fingerprint" ]]; then
		local openvpn_ver
		openvpn_ver=$(get_openvpn_version)
		if [[ -n "$openvpn_ver" ]] && ! version_ge "$openvpn_ver" "2.6.0"; then
			log_fatal "Fingerprint mode requires OpenVPN 2.6.0 or later. Installed version: $openvpn_ver"
		fi
	fi

	# Validate PORT
	if ! [[ "$PORT" =~ ^[0-9]+$ ]] || [[ "$PORT" -lt 1 ]] || [[ "$PORT" -gt 65535 ]]; then
		log_fatal "Invalid port: $PORT. Must be a number between 1 and 65535."
	fi

	# Validate CLIENT_IPV4/CLIENT_IPV6
	if [[ $CLIENT_IPV4 != "y" ]] && [[ $CLIENT_IPV6 != "y" ]]; then
		log_fatal "At least one of CLIENT_IPV4 or CLIENT_IPV6 must be 'y'"
	fi

	case "$ROUTE_INTERNET" in
	y | n) ;;
	*) log_fatal "Invalid ROUTE_INTERNET value: $ROUTE_INTERNET. Must be 'y' or 'n'." ;;
	esac
	case "$CLIENT_TO_CLIENT" in
	y | n) ;;
	*) log_fatal "Invalid CLIENT_TO_CLIENT value: $CLIENT_TO_CLIENT. Must be 'y' or 'n'." ;;
	esac

	normalize_local_networks
	if has_local_network_family 4 && [[ $CLIENT_IPV4 != "y" ]]; then
		log_fatal "IPv4 local networks require IPv4 for VPN clients. Use --client-ipv4 or remove the IPv4 local network."
	fi
	if has_local_network_family 6 && [[ $CLIENT_IPV6 != "y" ]]; then
		log_fatal "IPv6 local networks require IPv6 for VPN clients. Use --client-ipv6 or remove the IPv6 local network."
	fi
	local local_network
	while IFS= read -r local_network; do
		if [[ $local_network == *.* ]] && ipv4_cidrs_overlap "$local_network" "$VPN_SUBNET_IPV4/24"; then
			log_fatal "Local network $local_network overlaps the IPv4 VPN subnet $VPN_SUBNET_IPV4/24."
		elif [[ $local_network == *:* ]] && ipv6_cidrs_overlap "$local_network" "${VPN_SUBNET_IPV6}/112"; then
			log_fatal "Local network $local_network overlaps the IPv6 VPN subnet ${VPN_SUBNET_IPV6}/112."
		fi
	done < <(tr ',' '\n' <<<"$LOCAL_NETWORKS")

	# Validate ENDPOINT_TYPE
	case "$ENDPOINT_TYPE" in
	4 | 6) ;;
	*) log_fatal "Invalid endpoint type: $ENDPOINT_TYPE. Must be '4' or '6'." ;;
	esac

	# Validate CIPHER
	case "$CIPHER" in
	AES-128-GCM | AES-192-GCM | AES-256-GCM | AES-128-CBC | AES-192-CBC | AES-256-CBC | CHACHA20-POLY1305) ;;
	*) log_fatal "Invalid cipher: $CIPHER. Valid ciphers: AES-128-GCM, AES-192-GCM, AES-256-GCM, AES-128-CBC, AES-192-CBC, AES-256-CBC, CHACHA20-POLY1305" ;;
	esac

	# Validate CERT_CURVE (only if ECDSA)
	if [[ $CERT_TYPE == "ecdsa" ]]; then
		case "$CERT_CURVE" in
		prime256v1 | secp384r1 | secp521r1) ;;
		*) log_fatal "Invalid cert curve: $CERT_CURVE. Must be 'prime256v1', 'secp384r1', or 'secp521r1'." ;;
		esac
	fi

	# Validate RSA_KEY_SIZE (only if RSA)
	if [[ $CERT_TYPE == "rsa" ]]; then
		case "$RSA_KEY_SIZE" in
		2048 | 3072 | 4096) ;;
		*) log_fatal "Invalid RSA key size: $RSA_KEY_SIZE. Must be 2048, 3072, or 4096." ;;
		esac
	fi

	# Validate TLS_VERSION_MIN
	case "$TLS_VERSION_MIN" in
	1.2 | 1.3) ;;
	*) log_fatal "Invalid TLS version: $TLS_VERSION_MIN. Must be '1.2' or '1.3'." ;;
	esac

	# Validate HMAC_ALG
	case "$HMAC_ALG" in
	SHA256 | SHA384 | SHA512) ;;
	*) log_fatal "Invalid HMAC algorithm: $HMAC_ALG. Must be SHA256, SHA384, or SHA512." ;;
	esac

	# Validate MTU if set
	if [[ -n $MTU ]]; then
		if ! [[ "$MTU" =~ ^[0-9]+$ ]] || [[ "$MTU" -lt 576 ]] || [[ "$MTU" -gt 65535 ]]; then
			log_fatal "Invalid MTU: $MTU. Must be a number between 576 and 65535."
		fi
	fi

	# Validate custom DNS if selected
	if [[ $DNS == "custom" ]] && [[ -z $DNS1 ]]; then
		log_fatal "Custom DNS selected but DNS1 (primary DNS) is not set. Use --dns-primary to specify."
	fi

	# Validate VPN subnets using the dedicated validation functions
	# These check format, octet ranges, and RFC1918/ULA compliance
	if [[ -n $VPN_SUBNET_IPV4 ]]; then
		validate_subnet_ipv4 "$VPN_SUBNET_IPV4"
	fi

	if [[ $CLIENT_IPV6 == "y" ]] && [[ -n $VPN_SUBNET_IPV6 ]]; then
		validate_subnet_ipv6 "$VPN_SUBNET_IPV6"
	fi
}

# =============================================================================
# Interactive Helper Functions
# =============================================================================
# Generic select-from-menu function for arrays
# Usage: select_from_array "prompt" array_name "default_value" result_var
# Note: Uses namerefs (-n) for arrays
select_from_array() {
	local prompt="$1"
	local -n _options_ref="$2"
	local default="$3"
	local -n _result_ref="$4"

	# If already set (non-interactive mode), just return
	if [[ -n $_result_ref ]]; then
		return
	fi

	# Find default index (1-based for display)
	local default_idx=1
	for i in "${!_options_ref[@]}"; do
		if [[ "${_options_ref[$i]}" == "$default" ]]; then
			default_idx=$((i + 1))
			break
		fi
	done

	# Display menu
	local count=${#_options_ref[@]}
	for i in "${!_options_ref[@]}"; do
		log_menu "   $((i + 1))) ${_options_ref[$i]}"
	done

	# Read selection
	local choice
	until [[ $choice =~ ^[0-9]+$ ]] && ((choice >= 1 && choice <= count)); do
		read -rp "$prompt [1-$count]: " -e -i "$default_idx" choice
	done

	_result_ref="${_options_ref[$((choice - 1))]}"
}

# Select with custom labels (for menu items that need different display text)
# Usage: select_with_labels "prompt" labels_array values_array "default_value" result_var
select_with_labels() {
	local prompt="$1"
	local -n _labels_ref="$2"
	local -n _values_ref="$3"
	local default="$4"
	local -n _result_ref="$5"

	# If already set (non-interactive mode), just return
	if [[ -n $_result_ref ]]; then
		return
	fi

	# Find default index
	local default_idx=1
	for i in "${!_values_ref[@]}"; do
		if [[ "${_values_ref[$i]}" == "$default" ]]; then
			default_idx=$((i + 1))
			break
		fi
	done

	# Display menu
	local count=${#_labels_ref[@]}
	for i in "${!_labels_ref[@]}"; do
		log_menu "   $((i + 1))) ${_labels_ref[$i]}"
	done

	# Read selection
	local choice
	until [[ $choice =~ ^[0-9]+$ ]] && ((choice >= 1 && choice <= count)); do
		read -rp "$prompt [1-$count]: " -e -i "$default_idx" choice
	done

	_result_ref="${_values_ref[$((choice - 1))]}"
}

# Prompt for yes/no with default
# Usage: prompt_yes_no "prompt" "default" result_var
prompt_yes_no() {
	local prompt="$1"
	local default="$2"
	local -n _result_ref="$3"

	# If already set, just return
	if [[ $_result_ref =~ ^[yn]$ ]]; then
		return
	fi

	until [[ $_result_ref =~ ^[yn]$ ]]; do
		read -rp "$prompt [y/n]: " -e -i "$default" _result_ref
	done
}

# Prompt for a value with validation function
# Usage: prompt_validated "prompt" "validator_func" "default" result_var
# The validator should return 0 for valid, non-0 for invalid
prompt_validated() {
	local prompt="$1"
	local validator="$2"
	local default="$3"
	local -n _result_ref="$4"

	# If already set and valid, return
	if [[ -n $_result_ref ]] && $validator "$_result_ref" 2>/dev/null; then
		return
	fi

	_result_ref=""
	until [[ -n $_result_ref ]] && $validator "$_result_ref" 2>/dev/null; do
		read -rp "$prompt: " -e -i "$default" _result_ref
	done
}

# Non-fatal port validator (returns 0/1)
is_valid_port() {
	local port="$1"
	[[ "$port" =~ ^[0-9]+$ ]] && ((port >= 1 && port <= 65535))
}

# Non-fatal MTU validator (returns 0/1)
is_valid_mtu() {
	local mtu="$1"
	[[ "$mtu" =~ ^[0-9]+$ ]] && ((mtu >= 576 && mtu <= 65535))
}

# Handle install command
cmd_install() {
	local interactive=false
	local no_client=false
	local client_password_flag=false
	local client_password_value=""

	while [[ $# -gt 0 ]]; do
		case "$1" in
		-i | --interactive)
			interactive=true
			shift
			;;
		--endpoint)
			[[ -z "${2:-}" ]] && log_fatal "--endpoint requires an argument"
			ENDPOINT="$2"
			shift 2
			;;
		--ip)
			[[ -z "${2:-}" ]] && log_fatal "--ip requires an argument"
			IP="$2"
			APPROVE_IP=y
			shift 2
			;;
		--endpoint-type)
			[[ -z "${2:-}" ]] && log_fatal "--endpoint-type requires an argument"
			case "$2" in
			4) ENDPOINT_TYPE="4" ;;
			6) ENDPOINT_TYPE="6" ;;
			*) log_fatal "Invalid endpoint type: $2. Use '4' or '6'." ;;
			esac
			shift 2
			;;
		--client-ipv4)
			CLIENT_IPV4=y
			shift
			;;
		--no-client-ipv4)
			CLIENT_IPV4=n
			shift
			;;
		--client-ipv6)
			CLIENT_IPV6=y
			shift
			;;
		--no-client-ipv6)
			CLIENT_IPV6=n
			shift
			;;
		--ipv6)
			# Legacy flag: enable IPv6 for clients (backward compatibility)
			CLIENT_IPV6=y
			shift
			;;
		--subnet-ipv4)
			[[ -z "${2:-}" ]] && log_fatal "--subnet-ipv4 requires an argument"
			validate_subnet_ipv4 "$2"
			VPN_SUBNET_IPV4="$2"
			shift 2
			;;
		--subnet-ipv6)
			[[ -z "${2:-}" ]] && log_fatal "--subnet-ipv6 requires an argument"
			validate_subnet_ipv6 "$2"
			VPN_SUBNET_IPV6="$2"
			shift 2
			;;
		--subnet)
			# Legacy flag: --subnet now maps to --subnet-ipv4
			[[ -z "${2:-}" ]] && log_fatal "--subnet requires an argument"
			validate_subnet_ipv4 "$2"
			VPN_SUBNET_IPV4="$2"
			shift 2
			;;
		--route-internet)
			ROUTE_INTERNET=y
			shift
			;;
		--no-route-internet)
			ROUTE_INTERNET=n
			shift
			;;
		--client-to-client)
			CLIENT_TO_CLIENT=y
			shift
			;;
		--no-client-to-client)
			CLIENT_TO_CLIENT=n
			shift
			;;
		--local-network)
			[[ -z "${2:-}" ]] && log_fatal "--local-network requires an argument"
			add_local_network "$2"
			shift 2
			;;
		--port)
			[[ -z "${2:-}" ]] && log_fatal "--port requires an argument"
			validate_port "$2"
			PORT="$2"
			shift 2
			;;
		--port-random)
			PORT="random"
			shift
			;;
		--protocol)
			[[ -z "${2:-}" ]] && log_fatal "--protocol requires an argument"
			case "$2" in
			udp | tcp)
				PROTOCOL="$2"
				;;
			*) log_fatal "Invalid protocol: $2. Use 'udp' or 'tcp'." ;;
			esac
			shift 2
			;;
		--mtu)
			[[ -z "${2:-}" ]] && log_fatal "--mtu requires an argument"
			validate_mtu "$2"
			MTU="$2"
			shift 2
			;;
		--dns)
			[[ -z "${2:-}" ]] && log_fatal "--dns requires an argument"
			parse_dns_provider "$2"
			shift 2
			;;
		--dns-primary)
			[[ -z "${2:-}" ]] && log_fatal "--dns-primary requires an argument"
			DNS1="$2"
			shift 2
			;;
		--dns-secondary)
			[[ -z "${2:-}" ]] && log_fatal "--dns-secondary requires an argument"
			DNS2="$2"
			shift 2
			;;
		--multi-client)
			MULTI_CLIENT=y
			shift
			;;
		--cipher)
			[[ -z "${2:-}" ]] && log_fatal "--cipher requires an argument"
			parse_cipher "$2"
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--cert-type)
			[[ -z "${2:-}" ]] && log_fatal "--cert-type requires an argument"
			case "$2" in
			ecdsa | rsa) CERT_TYPE="$2" ;;
			*) log_fatal "Invalid cert-type: $2. Use 'ecdsa' or 'rsa'." ;;
			esac
			shift 2
			;;
		--cert-curve)
			[[ -z "${2:-}" ]] && log_fatal "--cert-curve requires an argument"
			CERT_CURVE=$(parse_curve "$2")
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--rsa-bits)
			[[ -z "${2:-}" ]] && log_fatal "--rsa-bits requires an argument"
			case "$2" in
			2048 | 3072 | 4096) RSA_KEY_SIZE="$2" ;;
			*) log_fatal "Invalid RSA key size: $2. Use 2048, 3072, or 4096." ;;
			esac
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--cc-cipher)
			[[ -z "${2:-}" ]] && log_fatal "--cc-cipher requires an argument"
			CC_CIPHER="$2"
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--tls-ciphersuites)
			[[ -z "${2:-}" ]] && log_fatal "--tls-ciphersuites requires an argument"
			TLS13_CIPHERSUITES="$2"
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--tls-version-min)
			[[ -z "${2:-}" ]] && log_fatal "--tls-version-min requires an argument"
			case "$2" in
			1.2 | 1.3) TLS_VERSION_MIN="$2" ;;
			*) log_fatal "Invalid TLS version: $2. Use '1.2' or '1.3'." ;;
			esac
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--tls-groups)
			[[ -z "${2:-}" ]] && log_fatal "--tls-groups requires an argument"
			TLS_GROUPS="$2"
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--hmac)
			[[ -z "${2:-}" ]] && log_fatal "--hmac requires an argument"
			case "$2" in
			SHA256 | SHA384 | SHA512) HMAC_ALG="$2" ;;
			*) log_fatal "Invalid HMAC algorithm: $2. Use SHA256, SHA384, or SHA512." ;;
			esac
			CUSTOMIZE_ENC=y
			shift 2
			;;
		--tls-sig)
			[[ -z "${2:-}" ]] && log_fatal "--tls-sig requires an argument"
			case "$2" in
			crypt-v2 | crypt | auth) TLS_SIG="$2" ;;
			*) log_fatal "Invalid TLS mode: $2. Use 'crypt-v2', 'crypt', or 'auth'." ;;
			esac
			shift 2
			;;
		--auth-mode)
			[[ -z "${2:-}" ]] && log_fatal "--auth-mode requires an argument"
			case "$2" in
			pki | fingerprint) AUTH_MODE="$2" ;;
			*) log_fatal "Invalid auth mode: $2. Use 'pki' or 'fingerprint'." ;;
			esac
			shift 2
			;;
		--server-cert-days)
			[[ -z "${2:-}" ]] && log_fatal "--server-cert-days requires an argument"
			validate_positive_int "$2" "server-cert-days"
			SERVER_CERT_DURATION_DAYS="$2"
			shift 2
			;;
		--client)
			[[ -z "${2:-}" ]] && log_fatal "--client requires an argument"
			validate_client_name "$2"
			CLIENT="$2"
			shift 2
			;;
		--client-password)
			client_password_flag=true
			# Check if next arg is a value or another flag
			if [[ -n "${2:-}" ]] && [[ ! "$2" =~ ^- ]]; then
				client_password_value="$2"
				shift
			fi
			shift
			;;
		--client-cert-days)
			[[ -z "${2:-}" ]] && log_fatal "--client-cert-days requires an argument"
			validate_positive_int "$2" "client-cert-days"
			CLIENT_CERT_DURATION_DAYS="$2"
			shift 2
			;;
		--no-client)
			no_client=true
			shift
			;;
		-h | --help)
			show_install_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME install --help' for usage."
			;;
		esac
	done

	# Validate custom DNS settings
	if [[ -n "${DNS1:-}" || -n "${DNS2:-}" ]] && [[ "${DNS:-}" != "custom" ]]; then
		log_fatal "--dns-primary and --dns-secondary require --dns custom"
	fi

	# Check if already installed
	requireNoOpenVPN

	if [[ $interactive == true ]]; then
		# Run interactive installer
		installQuestions
	else
		# Non-interactive mode - set flags and defaults
		NON_INTERACTIVE_INSTALL=y
		APPROVE_INSTALL=y
		APPROVE_IP=${APPROVE_IP:-y}
		CONTINUE=y

		# Handle random port
		if [[ $PORT == "random" ]]; then
			PORT=$(shuf -i 49152-65535 -n1)
			log_info "Random Port: $PORT"
		fi

		# Client setup
		if [[ $no_client == true ]]; then
			NEW_CLIENT=n
		else
			NEW_CLIENT=y
			if [[ $client_password_flag == true ]]; then
				PASS=2
				if [[ -n "$client_password_value" ]]; then
					PASSPHRASE="$client_password_value"
				fi
			fi
		fi

		# Set all defaults for any unset values
		set_installation_defaults

		# Detect IPs and set up network config (interactive mode does this in installQuestions)
		detect_server_ips
	fi

	# Split-tunnel installs leave the client's DNS configuration unchanged.
	if [[ $ROUTE_INTERNET == "n" ]]; then
		DNS=""
	fi

	# Validate both CLI and interactive configuration.
	validate_configuration

	# Prepare derived network configuration (gateways, etc.)
	prepare_network_config

	installOpenVPN
}

# Handle uninstall command
cmd_uninstall() {
	local force=false

	while [[ $# -gt 0 ]]; do
		case "$1" in
		-f | --force)
			force=true
			shift
			;;
		-h | --help)
			show_uninstall_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME uninstall --help' for usage."
			;;
		esac
	done

	requireOpenVPN

	if [[ $force == true ]]; then
		REMOVE=y
	fi

	removeOpenVPN
}

# Handle client command
cmd_client() {
	local subcmd="${1:-}"
	shift || true

	case "$subcmd" in
	"" | "-h" | "--help")
		show_client_help
		exit 0
		;;
	add)
		cmd_client_add "$@"
		;;
	list)
		cmd_client_list "$@"
		;;
	revoke)
		cmd_client_revoke "$@"
		;;
	renew)
		cmd_client_renew "$@"
		;;
	*)
		log_fatal "Unknown client subcommand: $subcmd. See '$SCRIPT_NAME client --help' for usage."
		;;
	esac
}

# Handle client add command
cmd_client_add() {
	local client_name=""
	local password_flag=false
	local password_value=""

	# First non-flag argument is the client name
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--password)
			password_flag=true
			# Check if next arg is a value or another flag
			if [[ -n "${2:-}" ]] && [[ ! "$2" =~ ^- ]]; then
				password_value="$2"
				shift
			fi
			shift
			;;
		--cert-days)
			[[ -z "${2:-}" ]] && log_fatal "--cert-days requires an argument"
			validate_positive_int "$2" "cert-days"
			CLIENT_CERT_DURATION_DAYS="$2"
			shift 2
			;;
		--output)
			[[ -z "${2:-}" ]] && log_fatal "--output requires an argument"
			CLIENT_FILEPATH="$2"
			shift 2
			;;
		-h | --help)
			show_client_add_help
			exit 0
			;;
		-*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME client add --help' for usage."
			;;
		*)
			if [[ -z "$client_name" ]]; then
				client_name="$1"
			else
				log_fatal "Unexpected argument: $1"
			fi
			shift
			;;
		esac
	done

	[[ -z "$client_name" ]] && log_fatal "Client name is required. See '$SCRIPT_NAME client add --help' for usage."
	validate_client_name "$client_name"

	requireOpenVPN

	# Set up variables for newClient function
	CLIENT="$client_name"
	CLIENT_CERT_DURATION_DAYS=${CLIENT_CERT_DURATION_DAYS:-$DEFAULT_CERT_VALIDITY_DURATION_DAYS}

	if [[ $password_flag == true ]]; then
		PASS=2
		if [[ -n "$password_value" ]]; then
			PASSPHRASE="$password_value"
		fi
	else
		PASS=1
	fi

	newClient
	exit 0
}

# Handle client list command
cmd_client_list() {
	local format="table"

	while [[ $# -gt 0 ]]; do
		case "$1" in
		--format)
			[[ -z "${2:-}" ]] && log_fatal "--format requires an argument"
			case "$2" in
			table | json) format="$2" ;;
			*) log_fatal "Invalid format: $2. Use 'table' or 'json'." ;;
			esac
			shift 2
			;;
		-h | --help)
			show_client_list_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME client list --help' for usage."
			;;
		esac
	done

	requireOpenVPN

	OUTPUT_FORMAT="$format" listClients
}

# Handle client revoke command
cmd_client_revoke() {
	local client_name=""
	local force=false

	while [[ $# -gt 0 ]]; do
		case "$1" in
		-f | --force)
			force=true
			shift
			;;
		-h | --help)
			show_client_revoke_help
			exit 0
			;;
		-*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME client revoke --help' for usage."
			;;
		*)
			if [[ -z "$client_name" ]]; then
				client_name="$1"
			else
				log_fatal "Unexpected argument: $1"
			fi
			shift
			;;
		esac
	done

	[[ -z "$client_name" ]] && log_fatal "Client name is required. See '$SCRIPT_NAME client revoke --help' for usage."

	requireOpenVPN

	CLIENT="$client_name"
	if [[ $force == true ]]; then
		REVOKE_CONFIRM=y
	fi

	revokeClient
}

# Handle client renew command
cmd_client_renew() {
	local client_name=""

	while [[ $# -gt 0 ]]; do
		case "$1" in
		--cert-days)
			[[ -z "${2:-}" ]] && log_fatal "--cert-days requires an argument"
			validate_positive_int "$2" "cert-days"
			CLIENT_CERT_DURATION_DAYS="$2"
			shift 2
			;;
		-h | --help)
			show_client_renew_help
			exit 0
			;;
		-*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME client renew --help' for usage."
			;;
		*)
			if [[ -z "$client_name" ]]; then
				client_name="$1"
			else
				log_fatal "Unexpected argument: $1"
			fi
			shift
			;;
		esac
	done

	[[ -z "$client_name" ]] && log_fatal "Client name is required. See '$SCRIPT_NAME client renew --help' for usage."

	requireOpenVPN

	CLIENT="$client_name"
	CLIENT_CERT_DURATION_DAYS=${CLIENT_CERT_DURATION_DAYS:-$DEFAULT_CERT_VALIDITY_DURATION_DAYS}

	renewClient
}

# Handle server command
cmd_server() {
	local subcmd="${1:-}"
	shift || true

	case "$subcmd" in
	"" | "-h" | "--help")
		show_server_help
		exit 0
		;;
	status)
		cmd_server_status "$@"
		;;
	renew)
		cmd_server_renew "$@"
		;;
	*)
		log_fatal "Unknown server subcommand: $subcmd. See '$SCRIPT_NAME server --help' for usage."
		;;
	esac
}

# Handle server status command
cmd_server_status() {
	local format="table"

	while [[ $# -gt 0 ]]; do
		case "$1" in
		--format)
			[[ -z "${2:-}" ]] && log_fatal "--format requires an argument"
			case "$2" in
			table | json) format="$2" ;;
			*) log_fatal "Invalid format: $2. Use 'table' or 'json'." ;;
			esac
			shift 2
			;;
		-h | --help)
			show_server_status_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME server status --help' for usage."
			;;
		esac
	done

	requireOpenVPN

	OUTPUT_FORMAT="$format" listConnectedClients
}

# Handle server renew command
cmd_server_renew() {
	local force=false

	while [[ $# -gt 0 ]]; do
		case "$1" in
		--cert-days)
			[[ -z "${2:-}" ]] && log_fatal "--cert-days requires an argument"
			validate_positive_int "$2" "cert-days"
			SERVER_CERT_DURATION_DAYS="$2"
			shift 2
			;;
		-f | --force)
			force=true
			shift
			;;
		-h | --help)
			show_server_renew_help
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1. See '$SCRIPT_NAME server renew --help' for usage."
			;;
		esac
	done

	requireOpenVPN

	SERVER_CERT_DURATION_DAYS=${SERVER_CERT_DURATION_DAYS:-$DEFAULT_CERT_VALIDITY_DURATION_DAYS}
	if [[ $force == true ]]; then
		CONTINUE=y
	fi

	renewServer
}

# Handle interactive command (legacy menu)
cmd_interactive() {
	while [[ $# -gt 0 ]]; do
		case "$1" in
		-h | --help)
			echo "Launch interactive menu for OpenVPN management"
			echo ""
			echo "Usage: $SCRIPT_NAME interactive"
			exit 0
			;;
		*)
			log_fatal "Unknown option: $1"
			;;
		esac
	done

	if isOpenVPNInstalled; then
		manageMenu
	else
		cmd_install --interactive
	fi
}

# Main argument parser
parse_args() {
	# Parse global options first
	while [[ $# -gt 0 ]]; do
		case "$1" in
		--verbose)
			VERBOSE=1
			shift
			;;
		--log)
			[[ -z "${2:-}" ]] && log_fatal "--log requires an argument"
			LOG_FILE="$2"
			shift 2
			;;
		--no-log)
			LOG_FILE=""
			shift
			;;
		--no-color)
			# Colors already set at script start, but we can unset them
			COLOR_RESET=''
			COLOR_RED=''
			COLOR_GREEN=''
			COLOR_YELLOW=''
			COLOR_BLUE=''
			COLOR_CYAN=''
			COLOR_DIM=''
			COLOR_BOLD=''
			shift
			;;
		-h | --help)
			show_help
			exit 0
			;;
		-*)
			# Could be a command-specific option, let command handle it
			break
			;;
		*)
			# First non-option is the command
			break
			;;
		esac
	done

	# Get the command
	local cmd="${1:-}"
	shift || true

	# Check if user just wants help (don't require root for help)
	# Also detect --format json early to suppress log output before initialCheck
	local wants_help=false
	local prev_arg=""
	for arg in "$@"; do
		if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
			wants_help=true
		fi
		if [[ "$prev_arg" == "--format" && "$arg" == "json" ]]; then
			OUTPUT_FORMAT="json"
		fi
		prev_arg="$arg"
	done

	# Dispatch to command handler
	case "$cmd" in
	"")
		show_help
		exit 0
		;;
	install)
		[[ $wants_help == false ]] && initialCheck
		cmd_install "$@"
		;;
	uninstall)
		[[ $wants_help == false ]] && initialCheck
		cmd_uninstall "$@"
		;;
	client)
		[[ $wants_help == false ]] && initialCheck
		cmd_client "$@"
		;;
	server)
		[[ $wants_help == false ]] && initialCheck
		cmd_server "$@"
		;;
	interactive)
		[[ $wants_help == false ]] && initialCheck
		cmd_interactive "$@"
		;;
	*)
		log_fatal "Unknown command: $cmd. See '$SCRIPT_NAME --help' for usage."
		;;
	esac
}

# =============================================================================
# System Check Functions
# =============================================================================
function isRoot() {
	if [ "$EUID" -ne 0 ]; then
		return 1
	fi
}

function tunAvailable() {
	if [ ! -e /dev/net/tun ]; then
		return 1
	fi
}

function checkOS() {
	if [[ -e /etc/debian_version ]]; then
		OS="debian"
		source /etc/os-release

		if [[ $ID == "debian" || $ID == "raspbian" ]]; then
			# Debian testing and unstable do not set VERSION_ID.
			if [[ -n ${VERSION_ID:-} && $VERSION_ID -lt 11 ]]; then
				log_warn "Your version of Debian is not supported."
				log_info "However, if you're using Debian >= 11 or unstable/testing, you can continue at your own risk."
				until [[ $CONTINUE =~ (y|n) ]]; do
					read -rp "Continue? [y/n]: " -e CONTINUE
				done
				if [[ $CONTINUE == "n" ]]; then
					exit 1
				fi
			fi
		elif [[ $ID == "ubuntu" ]]; then
			OS="ubuntu"
			MAJOR_UBUNTU_VERSION=$(echo "$VERSION_ID" | cut -d '.' -f1)
			if [[ $MAJOR_UBUNTU_VERSION -lt 18 ]]; then
				log_warn "Your version of Ubuntu is not supported."
				log_info "However, if you're using Ubuntu >= 18.04 or beta, you can continue at your own risk."
				until [[ $CONTINUE =~ (y|n) ]]; do
					read -rp "Continue? [y/n]: " -e CONTINUE
				done
				if [[ $CONTINUE == "n" ]]; then
					exit 1
				fi
			fi
		fi
	elif [[ -e /etc/os-release ]]; then
		source /etc/os-release
		if [[ $ID == "fedora" || $ID_LIKE == "fedora" ]]; then
			OS="fedora"
		fi
		if [[ $ID == "opensuse-tumbleweed" ]]; then
			OS="opensuse"
		fi
		if [[ $ID == "opensuse-leap" ]]; then
			OS="opensuse"
			if [[ ${VERSION_ID%.*} -lt 16 ]]; then
				log_info "The script only supports openSUSE Leap 16+."
				log_fatal "Your version of openSUSE Leap is not supported."
			fi
		fi
		if [[ $ID == "centos" || $ID == "rocky" || $ID == "almalinux" ]]; then
			OS="centos"
		fi
		if [[ $ID == "ol" ]]; then
			OS="oracle"
		fi
		if [[ $OS =~ (centos|oracle) ]] && [[ ${VERSION_ID%.*} -lt 8 ]]; then
			log_info "The script only supports CentOS Stream / Rocky Linux / AlmaLinux / Oracle Linux version 8+."
			log_fatal "Your version is not supported."
		fi
		if [[ $ID == "amzn" ]]; then
			if [[ "$PRETTY_NAME" =~ ^Amazon\ Linux\ 2023\.([0-9]+) ]] && [[ "${BASH_REMATCH[1]}" -ge 6 ]]; then
				OS="amzn2023"
			else
				log_info "The script only supports Amazon Linux 2023.6+"
				log_info "Amazon Linux 2 is EOL and no longer supported."
				log_fatal "Your version of Amazon Linux is not supported."
			fi
		fi
		if [[ $ID == "arch" ]]; then
			OS="arch"
		fi
	elif [[ -e /etc/arch-release ]]; then
		OS=arch
	else
		log_fatal "It looks like you aren't running this installer on a Debian, Ubuntu, Fedora, openSUSE, CentOS, Amazon Linux 2023, Oracle Linux, Arch Linux, Rocky Linux or AlmaLinux system."
	fi
}

function checkArchPendingKernelUpgrade() {
	if [[ $OS != "arch" ]]; then
		return 0
	fi

	# Check if running kernel's modules are available
	# (detects if kernel was upgraded but system not rebooted)
	# Skip this check in containers - they share host kernel but have their own /lib/modules
	if [[ -f /.dockerenv ]] || grep -qE '(docker|lxc|containerd)' /proc/1/cgroup 2>/dev/null; then
		log_info "Running in container, skipping kernel modules check"
	else
		local running_kernel
		running_kernel=$(uname -r)
		if [[ ! -d "/lib/modules/${running_kernel}" ]]; then
			log_error "Kernel modules for running kernel ($running_kernel) not found!"
			log_info "This usually means the kernel was upgraded but the system wasn't rebooted."
			log_fatal "Please reboot your system and run this script again."
		fi
	fi

	log_info "Checking for pending kernel upgrades on Arch Linux..."

	# Sync package database to check for updates
	if ! pacman -Sy &>/dev/null; then
		log_warn "Failed to sync package database, skipping kernel upgrade check"
		return 0
	fi

	# Check for pending linux kernel upgrades
	local pending_kernels
	pending_kernels=$(pacman -Qu 2>/dev/null | grep -E '^linux' || true)

	if [[ -n "$pending_kernels" ]]; then
		log_warn "Linux kernel upgrade(s) pending:"
		echo "$pending_kernels" | while read -r line; do
			log_info "  $line"
		done
		echo ""
		log_info "This script uses 'pacman -Syu' which will upgrade your kernel."
		log_info "After a kernel upgrade, the TUN module won't be available until you reboot."
		echo ""
		log_info "Please upgrade your system and reboot first:"
		log_info "  sudo pacman -Syu"
		log_info "  sudo reboot"
		echo ""
		log_fatal "Aborting. Run this script again after upgrading and rebooting."
	fi

	log_success "No pending kernel upgrades"
}

function initialCheck() {
	log_debug "Checking root privileges..."
	if ! isRoot; then
		log_fatal "Sorry, you need to run this script as root."
	fi
	log_debug "Root check passed"

	log_debug "Checking TUN device availability..."
	if ! tunAvailable; then
		log_fatal "TUN is not available."
	fi
	log_debug "TUN device available at /dev/net/tun"

	log_debug "Detecting operating system..."
	checkOS
	log_debug "Detected OS: $OS (${PRETTY_NAME:-unknown})"
	checkArchPendingKernelUpgrade
}

# Check if OpenVPN version is at least the specified version
# Usage: openvpnVersionAtLeast "2.5"
# Returns 0 if version is >= specified, 1 otherwise
function openvpnVersionAtLeast() {
	local required_version="$1"
	local installed_version

	if ! command -v openvpn &>/dev/null; then
		return 1
	fi

	installed_version=$(openvpn --version 2>/dev/null | head -1 | awk '{print $2}')
	if [[ -z "$installed_version" ]]; then
		return 1
	fi

	# Compare versions using sort -V
	if [[ "$(printf '%s\n' "$required_version" "$installed_version" | sort -V | head -n1)" == "$required_version" ]]; then
		return 0
	fi
	return 1
}

# Check if kernel version is at least the specified version
# Usage: kernelVersionAtLeast "6.16"
# Returns 0 if version is >= specified, 1 otherwise
function kernelVersionAtLeast() {
	local required_version="$1"
	local kernel_version

	kernel_version=$(uname -r | cut -d'-' -f1)
	if [[ -z "$kernel_version" ]]; then
		return 1
	fi

	if [[ "$(printf '%s\n' "$required_version" "$kernel_version" | sort -V | head -n1)" == "$required_version" ]]; then
		return 0
	fi
	return 1
}

# Check if Data Channel Offload (DCO) is available
# DCO requires: OpenVPN 2.6+, kernel support (Linux 6.16+ or ovpn-dco module)
# Returns 0 if DCO is available, 1 otherwise
function isDCOAvailable() {
	# DCO requires OpenVPN 2.6+
	if ! openvpnVersionAtLeast "2.6"; then
		return 1
	fi

	# DCO is built into Linux 6.16+, or available via ovpn-dco module
	if kernelVersionAtLeast "6.16"; then
		return 0
	elif lsmod 2>/dev/null | grep -q "^ovpn_dco" || modinfo ovpn-dco &>/dev/null; then
		return 0
	fi
	return 1
}

function installOpenVPNRepo() {
	log_info "Setting up official OpenVPN repository..."

	if [[ $OS =~ (debian|ubuntu) ]]; then
		local repo_url="https://build.openvpn.net/debian/openvpn/stable"
		local repo_list="/etc/apt/sources.list.d/openvpn-aptrepo.list"
		local repo_status

		# Remove configuration left by an interrupted or failed installation so
		# that it cannot prevent the prerequisite package update.
		if [[ -e $repo_list ]]; then
			run_cmd_fatal "Removing existing OpenVPN repository configuration" rm -f "$repo_list"
		fi

		run_cmd_fatal "Update package lists" apt-get update
		run_cmd_fatal "Installing prerequisites" apt-get install -y ca-certificates curl

		# The OpenVPN repository does not publish packages for every Debian and
		# Ubuntu suite. This commonly affects Debian testing and unstable.
		if [[ -z ${VERSION_CODENAME:-} ]]; then
			log_warn "Distribution codename is unavailable; using distribution packages"
			return 0
		fi

		if ! repo_status=$(curl -sL --connect-timeout 10 --max-time 30 -o /dev/null -w "%{http_code}" "${repo_url}/dists/${VERSION_CODENAME}/Release"); then
			log_fatal "Failed to check OpenVPN repository availability for ${VERSION_CODENAME}"
		fi

		if [[ $repo_status == "404" ]]; then
			log_warn "Official OpenVPN repository does not publish packages for ${VERSION_CODENAME}; using distribution packages"
			return 0
		elif [[ $repo_status != "200" ]]; then
			log_fatal "OpenVPN repository availability check returned HTTP ${repo_status} for ${VERSION_CODENAME}"
		fi

		# Create keyrings directory
		run_cmd "Creating keyrings directory" mkdir -p /etc/apt/keyrings

		# Download and install GPG key
		if ! run_cmd "Downloading OpenVPN GPG key" curl -fsSL https://swupdate.openvpn.net/repos/repo-public.gpg -o /etc/apt/keyrings/openvpn-repo-public.asc; then
			log_fatal "Failed to download OpenVPN repository GPG key"
		fi

		# Add repository - using stable release
		echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/openvpn-repo-public.asc] ${repo_url} ${VERSION_CODENAME} main" >"$repo_list"

		log_info "Updating package lists with new repository..."
		run_cmd_fatal "Update package lists" apt-get update

		log_info "OpenVPN official repository configured"

	elif [[ $OS =~ (centos|oracle) ]]; then
		# For RHEL-based systems, use Fedora Copr (OpenVPN 2.6 stable)
		# EPEL is required for pkcs11-helper dependency
		log_info "Configuring OpenVPN Copr repository for RHEL-based system..."

		# Oracle Linux uses oracle-epel-release-el* instead of epel-release
		if [[ $OS == "oracle" ]]; then
			EPEL_PACKAGE="oracle-epel-release-el${VERSION_ID%.*}"
		else
			EPEL_PACKAGE="epel-release"
		fi

		if ! command -v dnf &>/dev/null; then
			run_cmd_fatal "Installing EPEL repository" yum install -y "$EPEL_PACKAGE"
			run_cmd_fatal "Installing yum-plugin-copr" yum install -y yum-plugin-copr
			run_cmd_fatal "Enabling OpenVPN Copr repo" yum copr enable -y @OpenVPN/openvpn-release-2.6
		else
			run_cmd_fatal "Installing EPEL repository" dnf install -y "$EPEL_PACKAGE"
			run_cmd_fatal "Installing dnf-plugins-core" dnf install -y dnf-plugins-core
			run_cmd_fatal "Enabling OpenVPN Copr repo" dnf copr enable -y @OpenVPN/openvpn-release-2.6
		fi

		log_info "OpenVPN Copr repository configured"

	elif [[ $OS == "fedora" ]]; then
		# Fedora already ships with recent OpenVPN 2.6.x, no Copr needed
		log_info "Fedora already has recent OpenVPN packages, using distribution version"

	else
		log_info "No official OpenVPN repository available for this OS, using distribution packages"
	fi
}

function installUnbound() {
	log_info "Installing Unbound DNS resolver..."

	# Install Unbound if not present
	if [[ ! -e /etc/unbound/unbound.conf ]]; then
		if [[ $OS =~ (debian|ubuntu) ]]; then
			run_cmd_fatal "Installing Unbound" apt-get install -y unbound
		elif [[ $OS =~ (centos|oracle) ]]; then
			run_cmd_fatal "Installing Unbound" yum install -y unbound
		elif [[ $OS =~ (fedora|amzn2023) ]]; then
			run_cmd_fatal "Installing Unbound" dnf install -y unbound
		elif [[ $OS == "opensuse" ]]; then
			run_cmd_fatal "Installing Unbound" zypper install -y unbound
		elif [[ $OS == "arch" ]]; then
			run_cmd_fatal "Installing Unbound" pacman -Syu --noconfirm unbound
		fi
	fi

	# Configure Unbound for OpenVPN (runs whether freshly installed or pre-existing)
	# Create conf.d directory (works on all distros)
	run_cmd "Creating Unbound config directory" mkdir -p /etc/unbound/unbound.conf.d

	# Ensure main config includes conf.d directory
	# Modern Debian/Ubuntu use include-toplevel, others need include directive
	if ! grep -qE "include(-toplevel)?:\s*.*/etc/unbound/unbound.conf.d" /etc/unbound/unbound.conf 2>/dev/null; then
		# Add include directive for conf.d if not present
		echo 'include: "/etc/unbound/unbound.conf.d/*.conf"' >>/etc/unbound/unbound.conf
	fi

	# Generate OpenVPN-specific Unbound configuration
	# Using consistent best-practice settings across all distros
	{
		echo 'server:'
		echo '    # OpenVPN DNS resolver configuration'

		# IPv4 VPN interface (only if clients get IPv4)
		if [[ $CLIENT_IPV4 == 'y' ]]; then
			echo "    interface: $VPN_GATEWAY_IPV4"
			echo "    access-control: $VPN_SUBNET_IPV4/24 allow"
		fi

		# IPv6 VPN interface (only if clients get IPv6)
		if [[ $CLIENT_IPV6 == 'y' ]]; then
			echo "    interface: $VPN_GATEWAY_IPV6"
			echo "    access-control: ${VPN_SUBNET_IPV6}/112 allow"
		fi

		echo ''
		echo '    # Security hardening'
		echo '    hide-identity: yes'
		echo '    hide-version: yes'
		echo '    harden-glue: yes'
		echo '    harden-dnssec-stripped: yes'
		echo ''
		echo '    # Performance optimizations'
		echo '    prefetch: yes'
		echo '    use-caps-for-id: yes'
		echo '    qname-minimisation: yes'
		echo ''
		echo '    # Allow binding before tun interface exists'
		echo '    ip-freebind: yes'
		echo ''
		echo '    # DNS rebinding protection'
		echo '    private-address: 10.0.0.0/8'
		echo '    private-address: 172.16.0.0/12'
		echo '    private-address: 192.168.0.0/16'
		echo '    private-address: 169.254.0.0/16'
		echo '    private-address: 127.0.0.0/8'
		echo '    private-address: fd00::/8'
		echo '    private-address: fe80::/10'
		echo '    private-address: ::ffff:0:0/96'

		# Add VPN subnet to private addresses if IPv6 enabled
		if [[ $CLIENT_IPV6 == 'y' ]]; then
			echo "    private-address: ${VPN_SUBNET_IPV6}/112"
		fi

		# Disable remote-control (requires SSL certs on openSUSE)
		if [[ $OS == "opensuse" ]]; then
			echo ''
			echo 'remote-control:'
			echo '    control-enable: no'
		fi
	} >/etc/unbound/unbound.conf.d/openvpn.conf

	run_cmd "Enabling Unbound service" systemctl enable unbound
	run_cmd "Starting Unbound service" systemctl restart unbound

	# Validate Unbound is running
	for i in {1..10}; do
		if pgrep -x unbound >/dev/null; then
			return 0
		fi
		sleep 1
	done
	log_fatal "Unbound failed to start. Check 'journalctl -u unbound' for details."
}

function resolvePublicIPv4() {
	local public_ip=""

	# Try to resolve public IPv4 using: https://api.seeip.org
	if [[ -z $public_ip ]]; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -4 https://api.seeip.org 2>/dev/null)
	fi

	# Try to resolve using: https://ifconfig.me
	if [[ -z $public_ip ]]; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -4 https://ifconfig.me 2>/dev/null)
	fi

	# Try to resolve using: https://api.ipify.org
	if [[ -z $public_ip ]]; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -4 https://api.ipify.org 2>/dev/null)
	fi

	# Try to resolve using: ns1.google.com
	if [[ -z $public_ip ]]; then
		public_ip=$(dig -4 TXT +short o-o.myaddr.l.google.com @ns1.google.com | tr -d '"')
	fi

	echo "$public_ip"
}

function resolvePublicIPv6() {
	local public_ip=""

	# Try to resolve public IPv6 using: https://api6.seeip.org
	if [[ -z $public_ip ]]; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -6 https://api6.seeip.org 2>/dev/null)
	fi

	# Try to resolve using: https://ifconfig.me (IPv6)
	if [[ -z $public_ip ]]; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -6 https://ifconfig.me 2>/dev/null)
	fi

	# Try to resolve using: https://api64.ipify.org (dual-stack, prefer IPv6)
	if [[ -z $public_ip ]]; then
		public_ip=$(curl -f -m 5 -sS --retry 2 --retry-connrefused -6 https://api64.ipify.org 2>/dev/null)
	fi

	# Try to resolve using: ns1.google.com
	if [[ -z $public_ip ]]; then
		public_ip=$(dig -6 TXT +short o-o.myaddr.l.google.com @ns1.google.com | tr -d '"')
	fi

	echo "$public_ip"
}

# Legacy wrapper for backward compatibility
function resolvePublicIP() {
	if [[ $ENDPOINT_TYPE == "6" ]]; then
		resolvePublicIPv6
	else
		resolvePublicIPv4
	fi
}

# Detect server's IPv4 and IPv6 addresses
function detect_server_ips() {
	IP_IPV4=$(ip -4 addr | sed -ne 's|^.* inet \([^/]*\)/.* scope global.*$|\1|p' | head -1)
	IP_IPV6=$(ip -6 addr | sed -ne 's|^.* inet6 \([^/]*\)/.* scope global.*$|\1|p' | head -1)

	# Set IP based on ENDPOINT_TYPE
	if [[ $ENDPOINT_TYPE == "6" ]]; then
		IP="$IP_IPV6"
	else
		IP="$IP_IPV4"
	fi
}

# Calculate derived network configuration values
function prepare_network_config() {
	# Calculate IPv4 gateway (always needed for leak prevention)
	VPN_GATEWAY_IPV4="${VPN_SUBNET_IPV4%.*}.1"

	# Calculate IPv6 gateway if IPv6 is enabled
	if [[ $CLIENT_IPV6 == "y" ]]; then
		VPN_GATEWAY_IPV6="${VPN_SUBNET_IPV6}1"
	fi

	# Set legacy variable for backward compatibility
	IPV6_SUPPORT="$CLIENT_IPV6"
}

function installQuestions() {
	log_header "OpenVPN Installer"
	log_prompt "The git repository is available at: https://github.com/angristan/openvpn-install"

	log_prompt "I need to ask you a few questions before starting the setup."
	log_prompt "You can leave the default options and just press enter if you are okay with them."

	# ==========================================================================
	# Step 1: Detect server IP addresses
	# ==========================================================================
	log_menu ""
	log_prompt "Detecting server IP addresses..."

	# Detect IPv4 address
	IP_IPV4=$(ip -4 addr | sed -ne 's|^.* inet \([^/]*\)/.* scope global.*$|\1|p' | head -1)
	# Detect IPv6 address
	IP_IPV6=$(ip -6 addr | sed -ne 's|^.* inet6 \([^/]*\)/.* scope global.*$|\1|p' | head -1)

	if [[ -n $IP_IPV4 ]]; then
		log_prompt "  IPv4 address detected: $IP_IPV4"
	else
		log_prompt "  No IPv4 address detected"
	fi
	if [[ -n $IP_IPV6 ]]; then
		log_prompt "  IPv6 address detected: $IP_IPV6"
	else
		log_prompt "  No IPv6 address detected"
	fi

	# ==========================================================================
	# Step 2: Endpoint type selection
	# ==========================================================================
	log_menu ""
	log_prompt "What IP version should clients use to connect to this server?"

	# Determine default based on available addresses
	if [[ -n $IP_IPV4 ]]; then
		ENDPOINT_TYPE_DEFAULT=1
	elif [[ -n $IP_IPV6 ]]; then
		ENDPOINT_TYPE_DEFAULT=2
	else
		log_fatal "No IPv4 or IPv6 address detected on this server."
	fi

	log_menu "   1) IPv4"
	log_menu "   2) IPv6"
	until [[ $ENDPOINT_TYPE_CHOICE =~ ^[1-2]$ ]]; do
		read -rp "Endpoint type [1-2]: " -e -i $ENDPOINT_TYPE_DEFAULT ENDPOINT_TYPE_CHOICE
	done
	case $ENDPOINT_TYPE_CHOICE in
	1)
		ENDPOINT_TYPE="4"
		IP="$IP_IPV4"
		;;
	2)
		ENDPOINT_TYPE="6"
		IP="$IP_IPV6"
		;;
	esac

	# ==========================================================================
	# Step 3: Endpoint address (handle NAT for IPv4, direct for IPv6)
	# ==========================================================================
	APPROVE_IP=${APPROVE_IP:-n}
	if [[ $APPROVE_IP =~ n ]]; then
		log_menu ""
		if [[ $ENDPOINT_TYPE == "4" ]]; then
			log_prompt "Server listening IPv4 address:"
			read -rp "IPv4 address: " -e -i "$IP" IP
		else
			log_prompt "Server listening IPv6 address:"
			read -rp "IPv6 address: " -e -i "$IP" IP
		fi
	fi

	# If IPv4 and private IP, server is behind NAT
	if [[ $ENDPOINT_TYPE == "4" ]] && echo "$IP" | grep -qE '^(10\.|172\.1[6789]\.|172\.2[0-9]\.|172\.3[01]\.|192\.168)'; then
		log_menu ""
		log_prompt "It seems this server is behind NAT. What is its public IPv4 address or hostname?"
		log_prompt "We need it for the clients to connect to the server."

		if [[ -z $ENDPOINT ]]; then
			DEFAULT_ENDPOINT=$(resolvePublicIPv4)
		fi

		until [[ $ENDPOINT != "" ]]; do
			read -rp "Public IPv4 address or hostname: " -e -i "$DEFAULT_ENDPOINT" ENDPOINT
		done
	elif [[ $ENDPOINT_TYPE == "6" ]]; then
		# For IPv6, check if it's a link-local address (starts with fe80)
		if echo "$IP" | grep -qiE '^fe80'; then
			log_menu ""
			log_prompt "The detected IPv6 address is link-local. What is the public IPv6 address or hostname?"
			log_prompt "We need it for the clients to connect to the server."

			if [[ -z $ENDPOINT ]]; then
				DEFAULT_ENDPOINT=$(resolvePublicIPv6)
			fi

			until [[ $ENDPOINT != "" ]]; do
				read -rp "Public IPv6 address or hostname: " -e -i "$DEFAULT_ENDPOINT" ENDPOINT
			done
		fi
	fi

	# ==========================================================================
	# Step 4: Client IP versions
	# ==========================================================================
	log_menu ""
	log_prompt "What IP versions should VPN clients use?"
	log_prompt "This determines both their VPN addresses and internet access through the tunnel."

	# Check IPv6 connectivity for suggestion
	if type ping6 >/dev/null 2>&1; then
		PING6="ping6 -c1 -W2 ipv6.google.com > /dev/null 2>&1"
	else
		PING6="ping -6 -c1 -W2 ipv6.google.com > /dev/null 2>&1"
	fi
	HAS_IPV6_CONNECTIVITY="n"
	if eval "$PING6"; then
		HAS_IPV6_CONNECTIVITY="y"
	fi

	# Default suggestion based on connectivity
	if [[ $HAS_IPV6_CONNECTIVITY == "y" ]]; then
		CLIENT_IP_DEFAULT=3 # Dual-stack if IPv6 available
	else
		CLIENT_IP_DEFAULT=1 # IPv4 only otherwise
	fi

	log_menu "   1) IPv4 only"
	log_menu "   2) IPv6 only"
	log_menu "   3) Dual-stack (IPv4 + IPv6)"
	until [[ $CLIENT_IP_CHOICE =~ ^[1-3]$ ]]; do
		read -rp "Client IP versions [1-3]: " -e -i $CLIENT_IP_DEFAULT CLIENT_IP_CHOICE
	done
	case $CLIENT_IP_CHOICE in
	1)
		CLIENT_IPV4="y"
		CLIENT_IPV6="n"
		;;
	2)
		CLIENT_IPV4="n"
		CLIENT_IPV6="y"
		;;
	3)
		CLIENT_IPV4="y"
		CLIENT_IPV6="y"
		;;
	esac

	# ==========================================================================
	# Step 5: IPv4 subnet (prompt only if IPv4 enabled, but always set for leak prevention)
	# ==========================================================================
	if [[ $CLIENT_IPV4 == "y" ]]; then
		log_menu ""
		log_prompt "IPv4 VPN subnet:"
		log_menu "   1) Default: 10.8.0.0/24"
		log_menu "   2) Custom"
		until [[ $SUBNET_IPV4_CHOICE =~ ^[1-2]$ ]]; do
			read -rp "IPv4 subnet choice [1-2]: " -e -i 1 SUBNET_IPV4_CHOICE
		done
		case $SUBNET_IPV4_CHOICE in
		1)
			VPN_SUBNET_IPV4="10.8.0.0"
			;;
		2)
			# Skip prompt if VPN_SUBNET_IPV4 is already set (e.g., via environment variable)
			if [[ -z $VPN_SUBNET_IPV4 ]]; then
				until [[ $VPN_SUBNET_IPV4 =~ ^(10\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|172\.(1[6-9]|2[0-9]|3[0-1])\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])|192\.168\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))\.0$ ]]; do
					read -rp "Custom IPv4 subnet (e.g., 10.9.0.0): " VPN_SUBNET_IPV4
				done
			fi
			;;
		esac
	else
		# IPv6-only mode: still need IPv4 subnet for leak prevention (redirect-gateway def1)
		VPN_SUBNET_IPV4="10.8.0.0"
	fi

	# ==========================================================================
	# Step 6: IPv6 subnet (if IPv6 enabled for clients)
	# ==========================================================================
	if [[ $CLIENT_IPV6 == "y" ]]; then
		log_menu ""
		log_prompt "IPv6 VPN subnet:"
		log_menu "   1) Default: fd42:42:42:42::/112"
		log_menu "   2) Custom"
		until [[ $SUBNET_IPV6_CHOICE =~ ^[1-2]$ ]]; do
			read -rp "IPv6 subnet choice [1-2]: " -e -i 1 SUBNET_IPV6_CHOICE
		done
		case $SUBNET_IPV6_CHOICE in
		1)
			VPN_SUBNET_IPV6="fd42:42:42:42::"
			;;
		2)
			# Skip prompt if VPN_SUBNET_IPV6 is already set (e.g., via environment variable)
			if [[ -z $VPN_SUBNET_IPV6 ]]; then
				until [[ $VPN_SUBNET_IPV6 =~ ^fd[0-9a-fA-F]{0,2}(:[0-9a-fA-F]{0,4}){0,6}::$ ]]; do
					read -rp "Custom IPv6 subnet (e.g., fd12:3456:789a::): " VPN_SUBNET_IPV6
				done
			fi
			;;
		esac
	fi

	# ==========================================================================
	# Step 7: Client access policy
	# ==========================================================================
	log_menu ""
	log_prompt "What should VPN clients be allowed to access?"
	prompt_yes_no "Route client internet traffic through the VPN?" "y" ROUTE_INTERNET
	prompt_yes_no "Allow VPN clients to access each other?" "n" CLIENT_TO_CLIENT

	local local_network_access
	prompt_yes_no "Allow VPN clients to access the server's local network? (mainly for home servers)" "n" local_network_access
	if [[ $local_network_access == "y" ]]; then
		local detected_local_networks
		detected_local_networks=$(detect_private_local_networks "$CLIENT_IPV4" "$CLIENT_IPV6")
		log_prompt "Enter the server-side networks clients may access."
		log_prompt "Use comma-separated CIDRs, for example: 192.168.1.0/24,fd00:1::/64"
		if [[ -n $detected_local_networks ]]; then
			log_prompt "Detected local networks: $detected_local_networks"
			log_prompt "Review the list and remove any network that VPN clients should not access."
		fi
		until [[ -n $LOCAL_NETWORKS ]]; do
			local configured_networks network networks_valid=true
			read -rp "Local networks: " -e -i "$detected_local_networks" configured_networks
			while IFS= read -r network; do
				network="${network//[[:space:]]/}"
				if [[ -z $network ]] || ! is_valid_local_network "$network"; then
					log_warn "Invalid network CIDR: ${network:-<empty>}"
					networks_valid=false
					break
				fi
			done < <(tr ',' '\n' <<<"$configured_networks")
			if [[ $networks_valid == true ]]; then
				LOCAL_NETWORKS="$configured_networks"
				normalize_local_networks
			fi
		done
	else
		LOCAL_NETWORKS=""
	fi

	log_menu ""
	log_prompt "What port do you want OpenVPN to listen to?"
	log_menu "   1) Default: 1194"
	log_menu "   2) Custom"
	log_menu "   3) Random [49152-65535]"
	until [[ $PORT_CHOICE =~ ^[1-3]$ ]]; do
		read -rp "Port choice [1-3]: " -e -i 1 PORT_CHOICE
	done
	case $PORT_CHOICE in
	1)
		PORT="1194"
		;;
	2)
		until [[ $PORT =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ]; do
			read -rp "Custom port [1-65535]: " -e -i 1194 PORT
		done
		;;
	3)
		# Generate random number within private ports range
		PORT=$(shuf -i 49152-65535 -n1)
		log_info "Random Port: $PORT"
		;;
	esac
	log_menu ""
	log_prompt "What protocol do you want OpenVPN to use?"
	log_prompt "UDP is faster. Unless it is not available, you shouldn't use TCP."
	log_menu "   1) UDP"
	log_menu "   2) TCP"
	until [[ $PROTOCOL_CHOICE =~ ^[1-2]$ ]]; do
		read -rp "Protocol [1-2]: " -e -i 1 PROTOCOL_CHOICE
	done
	case $PROTOCOL_CHOICE in
	1)
		PROTOCOL="udp"
		;;
	2)
		PROTOCOL="tcp"
		;;
	esac
	if [[ $ROUTE_INTERNET == "y" ]]; then
		log_menu ""
		log_prompt "What DNS resolvers do you want to use with the VPN?"
		local dns_labels=("Current system resolvers (from /etc/resolv.conf)" "Self-hosted DNS Resolver (Unbound)" "Cloudflare (Anycast: worldwide)" "Quad9 (Anycast: worldwide)" "Quad9 uncensored (Anycast: worldwide)" "FDN (France)" "DNS.WATCH (Germany)" "OpenDNS (Anycast: worldwide)" "Google (Anycast: worldwide)" "Yandex Basic (Russia)" "AdGuard DNS (Anycast: worldwide)" "NextDNS (Anycast: worldwide)" "Custom")
		local dns_valid=false
		until [[ $dns_valid == true ]]; do
			select_with_labels "DNS" dns_labels DNS_PROVIDERS "cloudflare" DNS
			if [[ $DNS == "unbound" ]] && [[ -e /etc/unbound/unbound.conf ]]; then
				log_menu ""
				log_prompt "Unbound is already installed."
				log_prompt "You can allow the script to configure it in order to use it from your OpenVPN clients"
				log_prompt "We will simply add a second server to /etc/unbound/unbound.conf for the OpenVPN subnet."
				log_prompt "No changes are made to the current configuration."
				log_menu ""

				local unbound_continue
				until [[ $unbound_continue =~ ^[yn]$ ]]; do
					read -rp "Apply configuration changes to Unbound? [y/n]: " -e unbound_continue
				done
				if [[ $unbound_continue == "n" ]]; then
					unset DNS
				else
					dns_valid=true
				fi
			elif [[ $DNS == "custom" ]]; then
				until [[ $DNS1 =~ ^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$ ]]; do
					read -rp "Primary DNS: " -e DNS1
				done
				until [[ $DNS2 =~ ^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$ ]]; do
					read -rp "Secondary DNS (optional): " -e DNS2
					if [[ $DNS2 == "" ]]; then
						break
					fi
				done
				dns_valid=true
			else
				dns_valid=true
			fi
		done
	else
		DNS=""
		log_info "VPN DNS is not configured because internet routing is disabled."
	fi
	log_menu ""
	log_prompt "Do you want to allow a single .ovpn profile to be used on multiple devices simultaneously?"
	log_prompt "Note: Enabling this disables persistent IP addresses for clients."
	until [[ $MULTI_CLIENT =~ (y|n) ]]; do
		read -rp "Allow multiple devices per client? [y/n]: " -e -i n MULTI_CLIENT
	done
	log_menu ""
	log_prompt "Do you want to customize the tunnel MTU?"
	log_menu "   MTU controls the maximum packet size. Lower values can help"
	log_menu "   with connectivity issues on some networks (e.g., PPPoE, mobile)."
	log_menu "   1) Default (1500) - works for most networks"
	log_menu "   2) Custom"
	until [[ $MTU_CHOICE =~ ^[1-2]$ ]]; do
		read -rp "MTU choice [1-2]: " -e -i 1 MTU_CHOICE
	done
	if [[ $MTU_CHOICE == "2" ]]; then
		until [[ $MTU =~ ^[0-9]+$ ]] && [[ $MTU -ge 576 ]] && [[ $MTU -le 65535 ]]; do
			read -rp "MTU [576-65535]: " -e -i 1500 MTU
		done
	fi
	log_menu ""
	log_prompt "Choose the authentication mode:"
	log_menu "   1) PKI (Certificate Authority) - Traditional CA-based authentication (recommended for larger setups)"
	log_menu "   2) Peer Fingerprint - Simplified WireGuard-like authentication using certificate fingerprints"
	log_menu "      Note: Fingerprint mode requires OpenVPN 2.6+ and is ideal for small/home setups"
	local auth_mode_choice
	until [[ $auth_mode_choice =~ ^[1-2]$ ]]; do
		read -rp "Authentication mode [1-2]: " -e -i 1 auth_mode_choice
	done
	case $auth_mode_choice in
	1)
		AUTH_MODE="pki"
		;;
	2)
		AUTH_MODE="fingerprint"
		# Verify OpenVPN 2.6+ is available for fingerprint mode
		local openvpn_ver
		openvpn_ver=$(get_openvpn_version)
		if [[ -n "$openvpn_ver" ]] && ! version_ge "$openvpn_ver" "2.6.0"; then
			log_warn "OpenVPN $openvpn_ver detected. Fingerprint mode requires 2.6.0+."
			log_warn "OpenVPN 2.6+ will be installed during setup."
		fi
		;;
	esac
	log_menu ""
	log_prompt "Do you want to customize encryption settings?"
	log_prompt "Unless you know what you're doing, you should stick with the default parameters provided by the script."
	log_prompt "Note that whatever you choose, all the choices presented in the script are safe (unlike OpenVPN's defaults)."
	log_prompt "See https://github.com/angristan/openvpn-install#security-and-encryption to learn more."
	log_menu ""
	until [[ $CUSTOMIZE_ENC =~ (y|n) ]]; do
		read -rp "Customize encryption settings? [y/n]: " -e -i n CUSTOMIZE_ENC
	done
	if [[ $CUSTOMIZE_ENC == "n" ]]; then
		# Use default, sane and fast parameters
		CIPHER="AES-128-GCM"
		CERT_TYPE="ecdsa"
		CERT_CURVE="prime256v1"
		CC_CIPHER="TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256"
		TLS13_CIPHERSUITES="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
		TLS_VERSION_MIN="1.2"
		TLS_GROUPS="X25519:prime256v1:secp384r1:secp521r1"
		HMAC_ALG="SHA256"
		TLS_SIG="crypt-v2"
	else
		log_menu ""
		log_prompt "Choose which cipher you want to use for the data channel:"
		log_menu "   1) AES-128-GCM (recommended)"
		log_menu "   2) AES-192-GCM"
		log_menu "   3) AES-256-GCM"
		log_menu "   4) AES-128-CBC"
		log_menu "   5) AES-192-CBC"
		log_menu "   6) AES-256-CBC"
		log_menu "   7) CHACHA20-POLY1305 (requires OpenVPN 2.5+, good for devices without AES-NI)"
		until [[ $CIPHER_CHOICE =~ ^[1-7]$ ]]; do
			read -rp "Cipher [1-7]: " -e -i 1 CIPHER_CHOICE
		done
		case $CIPHER_CHOICE in
		1)
			CIPHER="AES-128-GCM"
			;;
		2)
			CIPHER="AES-192-GCM"
			;;
		3)
			CIPHER="AES-256-GCM"
			;;
		4)
			CIPHER="AES-128-CBC"
			;;
		5)
			CIPHER="AES-192-CBC"
			;;
		6)
			CIPHER="AES-256-CBC"
			;;
		7)
			CIPHER="CHACHA20-POLY1305"
			;;
		esac
		log_menu ""
		log_prompt "Choose what kind of certificate you want to use:"
		log_menu "   1) ECDSA (recommended)"
		log_menu "   2) RSA"
		local cert_type_choice
		until [[ $cert_type_choice =~ ^[1-2]$ ]]; do
			read -rp "Certificate key type [1-2]: " -e -i 1 cert_type_choice
		done
		case $cert_type_choice in
		1)
			CERT_TYPE="ecdsa"
			log_menu ""
			log_prompt "Choose which curve you want to use for the certificate's key:"
			select_from_array "Curve" CERT_CURVES "prime256v1" CERT_CURVE
			;;
		2)
			CERT_TYPE="rsa"
			log_menu ""
			log_prompt "Choose which size you want to use for the certificate's RSA key:"
			select_from_array "RSA key size" RSA_KEY_SIZES "2048" RSA_KEY_SIZE
			;;
		esac
		log_menu ""
		log_prompt "Choose which cipher you want to use for the control channel:"
		local cc_labels cc_values
		if [[ $CERT_TYPE == "ecdsa" ]]; then
			cc_labels=("ECDHE-ECDSA-AES-128-GCM-SHA256 (recommended)" "ECDHE-ECDSA-AES-256-GCM-SHA384" "ECDHE-ECDSA-CHACHA20-POLY1305 (OpenVPN 2.5+)")
			cc_values=("TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256" "TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384" "TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256")
		else
			cc_labels=("ECDHE-RSA-AES-128-GCM-SHA256 (recommended)" "ECDHE-RSA-AES-256-GCM-SHA384" "ECDHE-RSA-CHACHA20-POLY1305 (OpenVPN 2.5+)")
			cc_values=("TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256" "TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384" "TLS-ECDHE-RSA-WITH-CHACHA20-POLY1305-SHA256")
		fi
		select_with_labels "Control channel cipher" cc_labels cc_values "${cc_values[0]}" CC_CIPHER
		log_menu ""
		log_prompt "Choose the minimum TLS version:"
		log_menu "   1) TLS 1.2 (recommended, compatible with all clients)"
		log_menu "   2) TLS 1.3 (more secure, requires OpenVPN 2.5+ clients)"
		until [[ $TLS_VERSION_MIN_CHOICE =~ ^[1-2]$ ]]; do
			read -rp "Minimum TLS version [1-2]: " -e -i 1 TLS_VERSION_MIN_CHOICE
		done
		case $TLS_VERSION_MIN_CHOICE in
		1)
			TLS_VERSION_MIN="1.2"
			;;
		2)
			TLS_VERSION_MIN="1.3"
			;;
		esac
		log_menu ""
		log_prompt "Choose TLS 1.3 cipher suites (used when TLS 1.3 is negotiated):"
		log_menu "   1) All secure ciphers (recommended)"
		log_menu "   2) AES-256-GCM only"
		log_menu "   3) AES-128-GCM only"
		log_menu "   4) ChaCha20-Poly1305 only"
		until [[ $TLS13_CIPHER_CHOICE =~ ^[1-4]$ ]]; do
			read -rp "TLS 1.3 cipher suite [1-4]: " -e -i 1 TLS13_CIPHER_CHOICE
		done
		case $TLS13_CIPHER_CHOICE in
		1)
			TLS13_CIPHERSUITES="TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"
			;;
		2)
			TLS13_CIPHERSUITES="TLS_AES_256_GCM_SHA384"
			;;
		3)
			TLS13_CIPHERSUITES="TLS_AES_128_GCM_SHA256"
			;;
		4)
			TLS13_CIPHERSUITES="TLS_CHACHA20_POLY1305_SHA256"
			;;
		esac
		log_menu ""
		log_prompt "Choose TLS key exchange groups (for ECDH key exchange):"
		log_menu "   1) All modern curves (recommended)"
		log_menu "   2) X25519 only (most secure, may have compatibility issues)"
		log_menu "   3) NIST curves only (prime256v1, secp384r1, secp521r1)"
		until [[ $TLS_GROUPS_CHOICE =~ ^[1-3]$ ]]; do
			read -rp "TLS groups [1-3]: " -e -i 1 TLS_GROUPS_CHOICE
		done
		case $TLS_GROUPS_CHOICE in
		1)
			TLS_GROUPS="X25519:prime256v1:secp384r1:secp521r1"
			;;
		2)
			TLS_GROUPS="X25519"
			;;
		3)
			TLS_GROUPS="prime256v1:secp384r1:secp521r1"
			;;
		esac
		log_menu ""
		# The "auth" options behaves differently with AEAD ciphers (GCM, ChaCha20-Poly1305)
		if [[ $CIPHER =~ CBC$ ]]; then
			log_prompt "The digest algorithm authenticates data channel packets and tls-auth packets from the control channel."
		elif [[ $CIPHER =~ GCM$ ]] || [[ $CIPHER == "CHACHA20-POLY1305" ]]; then
			log_prompt "The digest algorithm authenticates tls-auth packets from the control channel."
		fi
		log_prompt "Which digest algorithm do you want to use for HMAC?"
		log_menu "   1) SHA-256 (recommended)"
		log_menu "   2) SHA-384"
		log_menu "   3) SHA-512"
		until [[ $HMAC_ALG_CHOICE =~ ^[1-3]$ ]]; do
			read -rp "Digest algorithm [1-3]: " -e -i 1 HMAC_ALG_CHOICE
		done
		case $HMAC_ALG_CHOICE in
		1)
			HMAC_ALG="SHA256"
			;;
		2)
			HMAC_ALG="SHA384"
			;;
		3)
			HMAC_ALG="SHA512"
			;;
		esac
		log_menu ""
		log_prompt "You can add an additional layer of security to the control channel."
		local tls_sig_labels=("tls-crypt-v2 (recommended): Encrypts control channel, unique key per client" "tls-crypt: Encrypts control channel, shared key for all clients" "tls-auth: Authenticates control channel, no encryption")
		select_with_labels "Control channel security" tls_sig_labels TLS_SIG_MODES "crypt-v2" TLS_SIG
	fi
	log_menu ""
	log_prompt "Okay, that was all I needed. We are ready to setup your OpenVPN server now."
	log_prompt "You will be able to generate a client at the end of the installation."
	APPROVE_INSTALL=${APPROVE_INSTALL:-n}
	if [[ $APPROVE_INSTALL =~ n ]]; then
		read -n1 -r -p "Press any key to continue..."
	fi
}

function installOpenVPN() {
	if [[ $NON_INTERACTIVE_INSTALL == "y" ]]; then
		# Resolve public IP if ENDPOINT not set
		if [[ -z $ENDPOINT ]]; then
			ENDPOINT=$(resolvePublicIP)
		fi

		# Log non-interactive mode and parameters
		log_info "=== OpenVPN Non-Interactive Install ==="
		log_info "Running in non-interactive mode with the following settings:"
		log_info "  ENDPOINT=$ENDPOINT"
		log_info "  ENDPOINT_TYPE=$ENDPOINT_TYPE"
		log_info "  CLIENT_IPV4=$CLIENT_IPV4"
		log_info "  CLIENT_IPV6=$CLIENT_IPV6"
		log_info "  VPN_SUBNET_IPV4=$VPN_SUBNET_IPV4"
		log_info "  VPN_SUBNET_IPV6=$VPN_SUBNET_IPV6"
		log_info "  ROUTE_INTERNET=$ROUTE_INTERNET"
		log_info "  CLIENT_TO_CLIENT=$CLIENT_TO_CLIENT"
		log_info "  LOCAL_NETWORKS=${LOCAL_NETWORKS:-none}"
		log_info "  PORT=$PORT"
		log_info "  PROTOCOL=$PROTOCOL"
		log_info "  DNS=$DNS"
		[[ -n $MTU ]] && log_info "  MTU=$MTU"
		log_info "  MULTI_CLIENT=$MULTI_CLIENT"
		log_info "  AUTH_MODE=$AUTH_MODE"
		log_info "  CLIENT=$CLIENT"
		log_info "  CLIENT_CERT_DURATION_DAYS=$CLIENT_CERT_DURATION_DAYS"
		log_info "  SERVER_CERT_DURATION_DAYS=$SERVER_CERT_DURATION_DAYS"
	fi

	# Get the "public" interface from the default route
	NIC=$(ip -4 route ls | grep default | grep -Po '(?<=dev )(\S+)' | head -1)
	if [[ -z $NIC ]] && [[ $CLIENT_IPV6 == 'y' ]]; then
		NIC=$(ip -6 route show default | sed -ne 's/^default .* dev \([^ ]*\) .*$/\1/p')
	fi

	# $NIC can not be empty for script rm-openvpn-rules.sh
	if [[ -z $NIC ]]; then
		log_warn "Could not detect public interface."
		log_info "This needs for setup MASQUERADE."
		until [[ $CONTINUE =~ (y|n) ]]; do
			read -rp "Continue? [y/n]: " -e CONTINUE
		done
		if [[ $CONTINUE == "n" ]]; then
			exit 1
		fi
	fi

	# If OpenVPN isn't installed yet, install it. This script is more-or-less
	# idempotent on multiple runs, but will only install OpenVPN from upstream
	# the first time.
	if [[ ! -e /etc/openvpn/server/server.conf ]]; then
		log_header "Installing OpenVPN"

		# Setup official OpenVPN repository for latest versions
		installOpenVPNRepo

		log_info "Installing OpenVPN and dependencies..."
		# socat is used for communicating with the OpenVPN management interface (client disconnect on revoke)
		if [[ $OS =~ (debian|ubuntu) ]]; then
			run_cmd_fatal "Installing OpenVPN" apt-get install -y openvpn iptables openssl curl ca-certificates tar dnsutils socat
		elif [[ $OS == 'centos' ]]; then
			run_cmd_fatal "Installing OpenVPN" yum install -y openvpn iptables openssl ca-certificates curl tar bind-utils socat 'policycoreutils-python*'
		elif [[ $OS == 'oracle' ]]; then
			run_cmd_fatal "Installing OpenVPN" yum install -y openvpn iptables openssl ca-certificates curl tar bind-utils socat policycoreutils-python-utils
		elif [[ $OS == 'amzn2023' ]]; then
			run_cmd_fatal "Installing OpenVPN" dnf install -y openvpn iptables openssl ca-certificates curl tar bind-utils socat
		elif [[ $OS == 'fedora' ]]; then
			run_cmd_fatal "Installing OpenVPN" dnf install -y openvpn iptables openssl ca-certificates curl tar bind-utils socat policycoreutils-python-utils
		elif [[ $OS == 'opensuse' ]]; then
			run_cmd_fatal "Installing OpenVPN" zypper install -y openvpn iptables openssl ca-certificates curl tar bind-utils socat
		elif [[ $OS == 'arch' ]]; then
			run_cmd_fatal "Installing OpenVPN" pacman --needed --noconfirm -Syu openvpn iptables openssl ca-certificates curl tar bind socat
		fi

		# Verify ChaCha20-Poly1305 compatibility if selected
		if [[ $CIPHER == "CHACHA20-POLY1305" ]] || [[ $CC_CIPHER =~ CHACHA20 ]]; then
			local installed_version
			installed_version=$(openvpn --version 2>/dev/null | head -1 | awk '{print $2}')
			if ! openvpnVersionAtLeast "2.5"; then
				log_fatal "ChaCha20-Poly1305 requires OpenVPN 2.5 or later. Installed version: $installed_version"
			fi
			log_info "OpenVPN version supports ChaCha20-Poly1305"
		fi

		# Check Data Channel Offload (DCO) availability
		if isDCOAvailable; then
			# Check if configuration is DCO-compatible (udp or udp6)
			if [[ $PROTOCOL =~ ^udp ]] && [[ $CIPHER =~ (GCM|CHACHA20-POLY1305) ]]; then
				log_info "Data Channel Offload (DCO) is available and will be used for improved performance"
			else
				log_info "Data Channel Offload (DCO) is available but not enabled (requires UDP, AEAD cipher)"
			fi
		else
			log_info "Data Channel Offload (DCO) is not available (requires OpenVPN 2.6+ and kernel support)"
		fi

		# Create the server directory (OpenVPN 2.4+ directory structure)
		run_cmd_fatal "Creating server directory" mkdir -p /etc/openvpn/server
	fi

	# Determine which user/group OpenVPN should run as
	# - Fedora/RHEL/Amazon create 'openvpn' user with 'openvpn' group
	# - Arch creates 'openvpn' user with 'network' group
	# - Debian/Ubuntu/openSUSE don't create a dedicated user, use 'nobody'
	#
	# Also check if the systemd service file already handles user/group switching.
	# If so, we shouldn't add user/group to config (would cause double privilege drop).
	SYSTEMD_HANDLES_USER=false
	for service_file in /usr/lib/systemd/system/openvpn-server@.service /lib/systemd/system/openvpn-server@.service; do
		if [[ -f "$service_file" ]] && grep -q "^User=" "$service_file"; then
			SYSTEMD_HANDLES_USER=true
			break
		fi
	done

	if id openvpn &>/dev/null; then
		OPENVPN_USER=openvpn
		# Get the openvpn user's primary group (e.g., 'openvpn' on Fedora, 'network' on Arch)
		OPENVPN_GROUP=$(id -gn openvpn 2>/dev/null || echo openvpn)
	else
		OPENVPN_USER=nobody
		if grep -qs "^nogroup:" /etc/group; then
			OPENVPN_GROUP=nogroup
		else
			OPENVPN_GROUP=nobody
		fi
	fi

	# Install the latest version of easy-rsa from source, if not already installed.
	if [[ ! -d /etc/openvpn/server/easy-rsa/ ]]; then
		local easy_rsa_archive
		easy_rsa_archive=$(mktemp /tmp/easy-rsa.XXXXXX.tgz) || log_fatal "Failed to create temporary Easy-RSA archive"

		run_cmd_fatal "Downloading Easy-RSA v${EASYRSA_VERSION}" curl -fL --retry 5 -o "$easy_rsa_archive" "https://github.com/OpenVPN/easy-rsa/releases/download/v${EASYRSA_VERSION}/EasyRSA-${EASYRSA_VERSION}.tgz"
		log_info "Verifying Easy-RSA checksum..."
		CHECKSUM_OUTPUT=$(echo "${EASYRSA_SHA256}  $easy_rsa_archive" | sha256sum -c 2>&1) || {
			_log_to_file "[CHECKSUM] $CHECKSUM_OUTPUT"
			run_cmd "Cleaning up failed download" rm -f "$easy_rsa_archive"
			log_fatal "SHA256 checksum verification failed for easy-rsa download!"
		}
		_log_to_file "[CHECKSUM] $CHECKSUM_OUTPUT"
		run_cmd_fatal "Creating Easy-RSA directory" mkdir -p /etc/openvpn/server/easy-rsa
		run_cmd_fatal "Extracting Easy-RSA" tar xzf "$easy_rsa_archive" --strip-components=1 --no-same-owner --directory /etc/openvpn/server/easy-rsa
		run_cmd "Cleaning up archive" rm -f "$easy_rsa_archive"

		cd /etc/openvpn/server/easy-rsa/ || return
		case $CERT_TYPE in
		ecdsa)
			echo "set_var EASYRSA_ALGO ec" >vars
			echo "set_var EASYRSA_CURVE $CERT_CURVE" >>vars
			;;
		rsa)
			echo "set_var EASYRSA_KEY_SIZE $RSA_KEY_SIZE" >vars
			;;
		esac

		# Generate a random, alphanumeric identifier of 16 characters for CN and one for server name
		# Note: 2>/dev/null suppresses "Broken pipe" errors from fold when head exits early
		SERVER_CN="cn_$(head /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 16 2>/dev/null | head -n 1)"
		echo "$SERVER_CN" >SERVER_CN_GENERATED
		SERVER_NAME="server_$(head /dev/urandom | tr -dc 'a-zA-Z0-9' | fold -w 16 2>/dev/null | head -n 1)"
		echo "$SERVER_NAME" >SERVER_NAME_GENERATED

		# Create the PKI, set up the CA, the DH params and the server certificate
		log_info "Initializing PKI..."
		run_cmd_fatal "Initializing PKI" ./easyrsa init-pki

		if [[ $AUTH_MODE == "pki" ]]; then
			# Traditional PKI mode with CA
			export EASYRSA_CA_EXPIRE=$DEFAULT_CERT_VALIDITY_DURATION_DAYS
			log_info "Building CA..."
			run_cmd_fatal "Building CA" ./easyrsa --batch --req-cn="$SERVER_CN" build-ca nopass

			export EASYRSA_CERT_EXPIRE=${SERVER_CERT_DURATION_DAYS:-$DEFAULT_CERT_VALIDITY_DURATION_DAYS}
			log_info "Building server certificate..."
			run_cmd_fatal "Building server certificate" ./easyrsa --batch build-server-full "$SERVER_NAME" nopass
			export EASYRSA_CRL_DAYS=$DEFAULT_CRL_VALIDITY_DURATION_DAYS
			run_cmd_fatal "Generating CRL" ./easyrsa gen-crl
		else
			# Fingerprint mode with self-signed certificates (OpenVPN 2.6+)
			log_info "Building self-signed server certificate for fingerprint mode..."
			export EASYRSA_CERT_EXPIRE=${SERVER_CERT_DURATION_DAYS:-$DEFAULT_CERT_VALIDITY_DURATION_DAYS}
			run_cmd_fatal "Building self-signed server certificate" ./easyrsa --batch self-sign-server "$SERVER_NAME" nopass

			# Extract and store server fingerprint
			SERVER_FINGERPRINT=$(openssl x509 -in "pki/issued/$SERVER_NAME.crt" -fingerprint -sha256 -noout | cut -d'=' -f2)
			if [[ -z $SERVER_FINGERPRINT ]]; then
				log_error "Failed to extract server certificate fingerprint"
				exit 1
			fi
			mkdir -p /etc/openvpn/server
			echo "$SERVER_FINGERPRINT" >/etc/openvpn/server/server-fingerprint
			log_info "Server fingerprint: $SERVER_FINGERPRINT"
		fi

		log_info "Generating TLS key..."
		case $TLS_SIG in
		crypt-v2)
			# Generate tls-crypt-v2 server key
			run_cmd_fatal "Generating tls-crypt-v2 server key" openvpn --genkey tls-crypt-v2-server /etc/openvpn/server/tls-crypt-v2.key
			;;
		crypt)
			# Generate tls-crypt key
			run_cmd_fatal "Generating tls-crypt key" openvpn --genkey secret /etc/openvpn/server/tls-crypt.key
			;;
		auth)
			# Generate tls-auth key
			run_cmd_fatal "Generating tls-auth key" openvpn --genkey secret /etc/openvpn/server/tls-auth.key
			;;
		esac
		# Store auth mode for later use
		echo "$AUTH_MODE" >AUTH_MODE_GENERATED
	else
		# If easy-rsa is already installed, grab the generated SERVER_NAME
		# for client configs
		cd /etc/openvpn/server/easy-rsa/ || return
		SERVER_NAME=$(cat SERVER_NAME_GENERATED)
		# Read stored auth mode
		if [[ -f AUTH_MODE_GENERATED ]]; then
			AUTH_MODE=$(cat AUTH_MODE_GENERATED)
		else
			# Default to pki for existing installations
			AUTH_MODE="pki"
		fi
	fi

	# Move all the generated files
	log_info "Copying certificates..."
	if [[ $AUTH_MODE == "pki" ]]; then
		run_cmd_fatal "Copying certificates to /etc/openvpn/server" cp pki/ca.crt pki/private/ca.key "pki/issued/$SERVER_NAME.crt" "pki/private/$SERVER_NAME.key" /etc/openvpn/server/easy-rsa/pki/crl.pem /etc/openvpn/server
		# Make cert revocation list readable for non-root
		run_cmd "Setting CRL permissions" chmod 644 /etc/openvpn/server/crl.pem
	else
		# Fingerprint mode: only copy server cert and key (no CA or CRL)
		run_cmd_fatal "Copying certificates to /etc/openvpn/server" cp "pki/issued/$SERVER_NAME.crt" "pki/private/$SERVER_NAME.key" /etc/openvpn/server
	fi

	# Generate server.conf
	log_info "Generating server configuration..."
	echo "port $PORT" >/etc/openvpn/server/server.conf

	# Protocol selection: use proto6 variants if endpoint is IPv6
	if [[ $ENDPOINT_TYPE == "6" ]]; then
		echo "proto ${PROTOCOL}6" >>/etc/openvpn/server/server.conf
	else
		echo "proto $PROTOCOL" >>/etc/openvpn/server/server.conf
	fi

	if [[ $MULTI_CLIENT == "y" ]]; then
		echo "duplicate-cn" >>/etc/openvpn/server/server.conf
	fi
	if [[ $CLIENT_TO_CLIENT == "y" ]]; then
		echo "client-to-client" >>/etc/openvpn/server/server.conf
	fi

	echo "dev tun" >>/etc/openvpn/server/server.conf
	# Only add user/group if systemd doesn't handle it (avoids double privilege drop)
	if [[ $SYSTEMD_HANDLES_USER == "false" ]]; then
		echo "user $OPENVPN_USER
group $OPENVPN_GROUP" >>/etc/openvpn/server/server.conf
	fi
	echo "persist-key
persist-tun
keepalive 10 120
topology subnet" >>/etc/openvpn/server/server.conf

	# IPv4 server directive - always assign IPv4 to clients for proper routing
	# Even for IPv6-only mode, we need IPv4 addresses so redirect-gateway def1 can block IPv4 leaks
	echo "server $VPN_SUBNET_IPV4 255.255.255.0" >>/etc/openvpn/server/server.conf

	# IPv6 server directive (only if clients get IPv6)
	if [[ $CLIENT_IPV6 == "y" ]]; then
		{
			echo "server-ipv6 ${VPN_SUBNET_IPV6}/112"
			echo "tun-ipv6"
			echo "push tun-ipv6"
		} >>/etc/openvpn/server/server.conf
	fi

	# ifconfig-pool-persist is incompatible with duplicate-cn
	if [[ $MULTI_CLIENT != "y" ]]; then
		echo "ifconfig-pool-persist ipp.txt" >>/etc/openvpn/server/server.conf
	fi

	# DNS resolvers are only pushed when the VPN carries internet traffic.
	if [[ $ROUTE_INTERNET == "y" ]]; then
		case $DNS in
		system)
			# Locate the proper resolv.conf
			# Needed for systems running systemd-resolved
			if grep -q "127.0.0.53" "/etc/resolv.conf"; then
				RESOLVCONF='/run/systemd/resolve/resolv.conf'
			else
				RESOLVCONF='/etc/resolv.conf'
			fi
			# Obtain the resolvers from resolv.conf and use them for OpenVPN
			sed -ne 's/^nameserver[[:space:]]\+\([^[:space:]]\+\).*$/\1/p' $RESOLVCONF | while read -r line; do
				# Copy IPv4 resolvers if client has IPv4, or IPv6 resolvers if client has IPv6
				if [[ $line =~ ^[0-9.]*$ ]] && [[ $CLIENT_IPV4 == 'y' ]]; then
					echo "push \"dhcp-option DNS $line\"" >>/etc/openvpn/server/server.conf
				elif [[ $line =~ : ]] && [[ $CLIENT_IPV6 == 'y' ]]; then
					echo "push \"dhcp-option DNS $line\"" >>/etc/openvpn/server/server.conf
				fi
			done
			;;
		unbound)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo "push \"dhcp-option DNS $VPN_GATEWAY_IPV4\"" >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo "push \"dhcp-option DNS $VPN_GATEWAY_IPV6\"" >>/etc/openvpn/server/server.conf
			fi
			;;
		cloudflare)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 1.0.0.1"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 1.1.1.1"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2606:4700:4700::1001"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2606:4700:4700::1111"' >>/etc/openvpn/server/server.conf
			fi
			;;
		quad9)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 9.9.9.9"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 149.112.112.112"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2620:fe::fe"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2620:fe::9"' >>/etc/openvpn/server/server.conf
			fi
			;;
		quad9-uncensored)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 9.9.9.10"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 149.112.112.10"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2620:fe::10"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2620:fe::fe:10"' >>/etc/openvpn/server/server.conf
			fi
			;;
		fdn)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 80.67.169.40"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 80.67.169.12"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2001:910:800::40"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2001:910:800::12"' >>/etc/openvpn/server/server.conf
			fi
			;;
		dnswatch)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 84.200.69.80"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 84.200.70.40"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2001:1608:10:25::1c04:b12f"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2001:1608:10:25::9249:d69b"' >>/etc/openvpn/server/server.conf
			fi
			;;
		opendns)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 208.67.222.222"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 208.67.220.220"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2620:119:35::35"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2620:119:53::53"' >>/etc/openvpn/server/server.conf
			fi
			;;
		google)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 8.8.8.8"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 8.8.4.4"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2001:4860:4860::8888"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2001:4860:4860::8844"' >>/etc/openvpn/server/server.conf
			fi
			;;
		yandex)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 77.88.8.8"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 77.88.8.1"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2a02:6b8::feed:0ff"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2a02:6b8:0:1::feed:0ff"' >>/etc/openvpn/server/server.conf
			fi
			;;
		adguard)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 94.140.14.14"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 94.140.15.15"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2a10:50c0::ad1:ff"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2a10:50c0::ad2:ff"' >>/etc/openvpn/server/server.conf
			fi
			;;
		nextdns)
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				echo 'push "dhcp-option DNS 45.90.28.167"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 45.90.30.167"' >>/etc/openvpn/server/server.conf
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo 'push "dhcp-option DNS 2a07:a8c0::"' >>/etc/openvpn/server/server.conf
				echo 'push "dhcp-option DNS 2a07:a8c1::"' >>/etc/openvpn/server/server.conf
			fi
			;;
		custom)
			echo "push \"dhcp-option DNS $DNS1\"" >>/etc/openvpn/server/server.conf
			if [[ $DNS2 != "" ]]; then
				echo "push \"dhcp-option DNS $DNS2\"" >>/etc/openvpn/server/server.conf
			fi
			;;
		esac
	fi

	# Push explicit routes for server-side networks. These routes are independent
	# from internet routing and are protected by matching firewall rules.
	local local_network address prefix netmask
	while IFS= read -r local_network; do
		address="${local_network%/*}"
		prefix="${local_network##*/}"
		netmask=$(ipv4_prefix_to_netmask "$prefix")
		echo "push \"route $address $netmask\"" >>/etc/openvpn/server/server.conf
	done < <(local_networks_for_family 4)
	while IFS= read -r local_network; do
		echo "push \"route-ipv6 $local_network\"" >>/etc/openvpn/server/server.conf
	done < <(local_networks_for_family 6)

	# Full-tunnel mode redirects enabled address families and blocks leaks from
	# disabled families. Split-tunnel mode leaves normal client internet routes intact.
	if [[ $ROUTE_INTERNET == "y" ]]; then
		echo 'push "redirect-gateway def1 bypass-dhcp"' >>/etc/openvpn/server/server.conf
		if [[ $CLIENT_IPV6 == "y" ]]; then
			echo 'push "route-ipv6 2000::/3"' >>/etc/openvpn/server/server.conf
			echo 'push "redirect-gateway ipv6"' >>/etc/openvpn/server/server.conf
		else
			# Block IPv6 on clients to prevent IPv6 leaks when VPN only handles IPv4.
			echo 'push "block-ipv6"' >>/etc/openvpn/server/server.conf
		fi
	fi

	if [[ -n $MTU ]]; then
		echo "tun-mtu $MTU" >>/etc/openvpn/server/server.conf
	fi

	# Use ECDH key exchange (dh none) with tls-groups for curve negotiation
	echo "dh none" >>/etc/openvpn/server/server.conf
	echo "tls-groups $TLS_GROUPS" >>/etc/openvpn/server/server.conf

	case $TLS_SIG in
	crypt-v2)
		echo "tls-crypt-v2 tls-crypt-v2.key" >>/etc/openvpn/server/server.conf
		;;
	crypt)
		echo "tls-crypt tls-crypt.key" >>/etc/openvpn/server/server.conf
		;;
	auth)
		echo "tls-auth tls-auth.key 0" >>/etc/openvpn/server/server.conf
		;;
	esac

	# Common server config options
	# PKI mode adds crl-verify, ca, and remote-cert-tls
	# Fingerprint mode: <peer-fingerprint> block is added when first client is created
	{
		[[ $AUTH_MODE == "pki" ]] && echo "crl-verify crl.pem
ca ca.crt"
		echo "cert $SERVER_NAME.crt
key $SERVER_NAME.key
auth $HMAC_ALG
cipher $CIPHER
ignore-unknown-option data-ciphers
data-ciphers $CIPHER
ncp-ciphers $CIPHER
tls-server
tls-version-min $TLS_VERSION_MIN"
		[[ $AUTH_MODE == "pki" ]] && echo "remote-cert-tls client"
		echo "tls-cipher $CC_CIPHER
tls-ciphersuites $TLS13_CIPHERSUITES
client-config-dir ccd
status /var/log/openvpn/status.log
management /var/run/openvpn-server/server.sock unix
verb 3"
	} >>/etc/openvpn/server/server.conf

	# Record installer-owned policy so firewall rules can be removed exactly.
	if systemctl is-active --quiet firewalld; then
		FIREWALL_BACKEND=firewalld
	elif systemctl is-active --quiet nftables; then
		FIREWALL_BACKEND=nftables
	else
		FIREWALL_BACKEND=iptables
	fi
	{
		echo "FIREWALL_BACKEND=$FIREWALL_BACKEND"
		echo "ROUTE_INTERNET=$ROUTE_INTERNET"
		echo "CLIENT_TO_CLIENT=$CLIENT_TO_CLIENT"
		echo "LOCAL_NETWORKS=$LOCAL_NETWORKS"
		echo "CLIENT_IPV4=$CLIENT_IPV4"
		echo "CLIENT_IPV6=$CLIENT_IPV6"
	} >/etc/openvpn/server/openvpn-install.conf
	chmod 600 /etc/openvpn/server/openvpn-install.conf

	# Create client-config-dir dir
	run_cmd_fatal "Creating client config directory" mkdir -p /etc/openvpn/server/ccd
	# Create log dir
	run_cmd_fatal "Creating log directory" mkdir -p /var/log/openvpn

	# On distros that use a dedicated OpenVPN user (not "nobody"), e.g., Fedora, RHEL, Arch,
	# set ownership so OpenVPN can read config/certs and write to log directory
	if [[ $OPENVPN_USER != "nobody" ]]; then
		log_info "Setting ownership for OpenVPN user..."
		chown -R "$OPENVPN_USER:$OPENVPN_GROUP" /etc/openvpn/server
		chown "$OPENVPN_USER:$OPENVPN_GROUP" /var/log/openvpn
	fi
	chown root:root /etc/openvpn/server/openvpn-install.conf
	chmod 600 /etc/openvpn/server/openvpn-install.conf

	# Enable routing
	log_info "Enabling IP forwarding..."
	run_cmd_fatal "Creating sysctl.d directory" mkdir -p /etc/sysctl.d

	# Forwarding is needed for internet or server-side network access. OpenVPN
	# handles non-DCO client-to-client traffic internally, while DCO traffic is
	# still constrained by the firewall rules below.
	if [[ $CLIENT_IPV4 == 'y' ]] && { [[ $ROUTE_INTERNET == 'y' ]] || has_local_network_family 4 || [[ $CLIENT_TO_CLIENT == 'y' ]]; }; then
		echo 'net.ipv4.ip_forward=1' >/etc/sysctl.d/99-openvpn.conf
	else
		echo '# IPv4 forwarding not required by the selected access policy' >/etc/sysctl.d/99-openvpn.conf
	fi
	if [[ $CLIENT_IPV6 == 'y' ]] && { [[ $ROUTE_INTERNET == 'y' ]] || has_local_network_family 6 || [[ $CLIENT_TO_CLIENT == 'y' ]]; }; then
		echo 'net.ipv6.conf.all.forwarding=1' >>/etc/sysctl.d/99-openvpn.conf
	fi
	# Apply sysctl rules
	run_cmd "Applying sysctl rules" sysctl --system

	# If SELinux is enabled and a custom port was selected, we need this
	if hash sestatus 2>/dev/null; then
		if sestatus | grep "Current mode" | grep -qs "enforcing"; then
			if [[ $PORT != '1194' ]]; then
				# Strip "6" suffix from protocol (semanage expects "udp" or "tcp", not "udp6"/"tcp6")
				SELINUX_PROTOCOL="${PROTOCOL%6}"
				run_cmd "Configuring SELinux port" semanage port -a -t openvpn_port_t -p "$SELINUX_PROTOCOL" "$PORT"
			fi
		fi
	fi

	# Finally, restart and enable OpenVPN
	# OpenVPN 2.4+ uses openvpn-server@.service with config in /etc/openvpn/server/
	log_info "Configuring OpenVPN service..."

	# Find the service file (location and name vary by distro)
	# Modern distros: openvpn-server@.service in /usr/lib/systemd/system/ or /lib/systemd/system/
	# openSUSE: openvpn@.service (old-style) that we need to adapt
	if [[ -f /usr/lib/systemd/system/openvpn-server@.service ]]; then
		SERVICE_SOURCE="/usr/lib/systemd/system/openvpn-server@.service"
	elif [[ -f /lib/systemd/system/openvpn-server@.service ]]; then
		SERVICE_SOURCE="/lib/systemd/system/openvpn-server@.service"
	elif [[ -f /usr/lib/systemd/system/openvpn@.service ]]; then
		# openSUSE uses old-style service, we'll create our own openvpn-server@.service
		SERVICE_SOURCE="/usr/lib/systemd/system/openvpn@.service"
	elif [[ -f /lib/systemd/system/openvpn@.service ]]; then
		SERVICE_SOURCE="/lib/systemd/system/openvpn@.service"
	else
		log_fatal "Could not find openvpn-server@.service or openvpn@.service file"
	fi

	# Don't modify package-provided service, copy to /etc/systemd/system/
	run_cmd_fatal "Copying OpenVPN service file" cp "$SERVICE_SOURCE" /etc/systemd/system/openvpn-server@.service

	# Workaround to fix OpenVPN service on OpenVZ
	run_cmd "Patching service file (LimitNPROC)" sed -i 's|LimitNPROC|#LimitNPROC|' /etc/systemd/system/openvpn-server@.service

	# Ensure the service uses /etc/openvpn/server/ as working directory
	# This is needed for openSUSE which uses old-style paths by default
	if grep -q "cd /etc/openvpn/" /etc/systemd/system/openvpn-server@.service; then
		run_cmd "Patching service file (paths)" sed -i 's|/etc/openvpn/|/etc/openvpn/server/|g' /etc/systemd/system/openvpn-server@.service
	fi

	# Ensure RuntimeDirectory is set for the management socket
	# Some distros (e.g., openSUSE) don't include this in their service file
	if ! grep -q "RuntimeDirectory=" /etc/systemd/system/openvpn-server@.service; then
		run_cmd "Patching service file (RuntimeDirectory)" sed -i '/\[Service\]/a RuntimeDirectory=openvpn-server' /etc/systemd/system/openvpn-server@.service
	fi

	# AppArmor: Ubuntu 25.04+ ships an enforcing profile for OpenVPN
	# (/etc/apparmor.d/openvpn) that doesn't allow the management unix socket
	# in /run/openvpn-server/. Add a local override to permit this.
	if [[ -f /etc/apparmor.d/openvpn ]]; then
		log_info "Configuring AppArmor for OpenVPN..."
		mkdir -p /etc/apparmor.d/local
		if [[ ! -f /etc/apparmor.d/local/openvpn ]] || ! grep -q "openvpn-server" /etc/apparmor.d/local/openvpn; then
			{
				echo "# Allow OpenVPN management socket and status files in openvpn-server directory"
				echo "/{,var/}run/openvpn-server/** rw,"
			} >>/etc/apparmor.d/local/openvpn
		fi
		run_cmd "Reloading AppArmor profile" apparmor_parser -r /etc/apparmor.d/openvpn
	fi

	run_cmd "Reloading systemd" systemctl daemon-reload
	run_cmd "Enabling OpenVPN service" systemctl enable openvpn-server@server
	# In fingerprint mode, delay service start until first client is created
	# (OpenVPN requires at least one fingerprint or a CA to start)
	if [[ $AUTH_MODE == "pki" ]]; then
		run_cmd "Starting OpenVPN service" systemctl restart openvpn-server@server
	fi

	if [[ $ROUTE_INTERNET == "y" && $DNS == "unbound" ]]; then
		installUnbound
	fi

	# Configure firewall rules
	# Use source-based rules for VPN traffic (works reliably regardless of which tun interface OpenVPN uses)
	log_info "Configuring firewall rules..."

	if [[ $FIREWALL_BACKEND == 'firewalld' ]]; then
		# A dedicated source zone identifies VPN traffic. A policy object applies
		# destination rules to forwarded traffic; zone rich rules alone only
		# govern traffic addressed to the server.
		log_info "firewalld detected, using firewall-cmd..."
		run_cmd_fatal "Adding OpenVPN port to firewalld" firewall-cmd --permanent --add-port="$PORT/$PROTOCOL"
		run_cmd_fatal "Creating OpenVPN firewalld zone" firewall-cmd --permanent --new-zone=openvpn-install
		run_cmd_fatal "Creating OpenVPN firewalld policy" firewall-cmd --permanent --new-policy=openvpn-egress
		run_cmd_fatal "Setting OpenVPN policy ingress" firewall-cmd --permanent --policy=openvpn-egress --add-ingress-zone=openvpn-install
		run_cmd_fatal "Setting OpenVPN policy egress" firewall-cmd --permanent --policy=openvpn-egress --add-egress-zone=ANY
		run_cmd_fatal "Setting OpenVPN policy default" firewall-cmd --permanent --policy=openvpn-egress --set-target=DROP

		if [[ -n $VPN_SUBNET_IPV4 ]]; then
			run_cmd_fatal "Adding IPv4 VPN source to firewalld" firewall-cmd --permanent --zone=openvpn-install --add-source="$VPN_SUBNET_IPV4/24"
			run_cmd_fatal "Allowing the IPv4 VPN gateway" firewall-cmd --permanent --zone=openvpn-install --add-rich-rule="rule priority=\"-400\" family=\"ipv4\" destination address=\"$VPN_GATEWAY_IPV4/32\" accept"
			if [[ $CLIENT_IPV4 == 'y' ]]; then
				while IFS= read -r local_network; do
					run_cmd_fatal "Allowing local IPv4 network $local_network" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule priority=\"-300\" family=\"ipv4\" destination address=\"$local_network\" accept"
					run_cmd_fatal "Adding NAT for local IPv4 network $local_network" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule family=\"ipv4\" destination address=\"$local_network\" masquerade"
				done < <(local_networks_for_family 4)
				if [[ $ROUTE_INTERNET == 'y' ]]; then
					for protected_network in "${PROTECTED_IPV4_NETWORKS[@]}"; do
						run_cmd_fatal "Protecting IPv4 network $protected_network" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule priority=\"-200\" family=\"ipv4\" destination address=\"$protected_network\" reject"
					done
					run_cmd_fatal "Allowing IPv4 internet access" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule priority=\"-100\" family=\"ipv4\" accept"
					run_cmd_fatal "Adding IPv4 internet NAT" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule family=\"ipv4\" masquerade"
				fi
			fi
		fi

		if [[ $CLIENT_IPV6 == 'y' ]]; then
			run_cmd_fatal "Adding IPv6 VPN source to firewalld" firewall-cmd --permanent --zone=openvpn-install --add-source="${VPN_SUBNET_IPV6}/112"
			run_cmd_fatal "Allowing the IPv6 VPN gateway" firewall-cmd --permanent --zone=openvpn-install --add-rich-rule="rule priority=\"-400\" family=\"ipv6\" destination address=\"$VPN_GATEWAY_IPV6/128\" accept"
			while IFS= read -r local_network; do
				run_cmd_fatal "Allowing local IPv6 network $local_network" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule priority=\"-300\" family=\"ipv6\" destination address=\"$local_network\" accept"
				run_cmd_fatal "Adding NAT for local IPv6 network $local_network" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule family=\"ipv6\" destination address=\"$local_network\" masquerade"
			done < <(local_networks_for_family 6)
			if [[ $ROUTE_INTERNET == 'y' ]]; then
				for protected_network in "${PROTECTED_IPV6_NETWORKS[@]}"; do
					run_cmd_fatal "Protecting IPv6 network $protected_network" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule priority=\"-200\" family=\"ipv6\" destination address=\"$protected_network\" reject"
				done
				run_cmd_fatal "Allowing IPv6 internet access" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule priority=\"-100\" family=\"ipv6\" accept"
				run_cmd_fatal "Adding IPv6 internet NAT" firewall-cmd --permanent --policy=openvpn-egress --add-rich-rule="rule family=\"ipv6\" masquerade"
			fi
		fi

		if [[ $CLIENT_TO_CLIENT == 'y' ]]; then
			run_cmd_fatal "Allowing firewalld intra-zone forwarding" firewall-cmd --permanent --zone=openvpn-install --add-forward
		fi

		run_cmd_fatal "Reloading firewalld" firewall-cmd --reload
	elif [[ $FIREWALL_BACKEND == 'nftables' ]]; then
		log_info "nftables detected, configuring nftables rules..."
		run_cmd_fatal "Creating nftables directory" mkdir -p /etc/nftables

		{
			echo "table inet openvpn {"
			echo "	chain input {"
			echo "		type filter hook input priority 0; policy accept;"
			if [[ -n $VPN_SUBNET_IPV4 ]]; then
				echo "		iifname \"tun*\" ip saddr $VPN_SUBNET_IPV4/24 accept"
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo "		iifname \"tun*\" ip6 saddr ${VPN_SUBNET_IPV6}/112 accept"
			fi
			echo "		iifname \"$NIC\" $PROTOCOL dport $PORT accept"
			echo "	}"
			echo ""
			echo "	chain forward {"
			echo "		type filter hook forward priority -10; policy accept;"
			if [[ -n $VPN_SUBNET_IPV4 ]]; then
				echo "		oifname \"tun*\" ip daddr $VPN_SUBNET_IPV4/24 ct state established,related accept"
				if [[ $CLIENT_IPV4 == 'y' ]]; then
					while IFS= read -r local_network; do
						echo "		iifname \"tun*\" ip saddr $VPN_SUBNET_IPV4/24 ip daddr $local_network accept"
					done < <(local_networks_for_family 4)
				fi
				if [[ $CLIENT_IPV4 == 'y' && $CLIENT_TO_CLIENT == 'y' ]]; then
					echo "		iifname \"tun*\" ip saddr $VPN_SUBNET_IPV4/24 ip daddr $VPN_SUBNET_IPV4/24 accept"
				fi
				if [[ $CLIENT_IPV4 == 'y' && $ROUTE_INTERNET == 'y' ]]; then
					for protected_network in "${PROTECTED_IPV4_NETWORKS[@]}"; do
						echo "		iifname \"tun*\" ip saddr $VPN_SUBNET_IPV4/24 ip daddr $protected_network drop"
					done
					echo "		iifname \"tun*\" ip saddr $VPN_SUBNET_IPV4/24 accept"
				else
					echo "		iifname \"tun*\" ip saddr $VPN_SUBNET_IPV4/24 drop"
				fi
			fi
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo "		oifname \"tun*\" ip6 daddr ${VPN_SUBNET_IPV6}/112 ct state established,related accept"
				while IFS= read -r local_network; do
					echo "		iifname \"tun*\" ip6 saddr ${VPN_SUBNET_IPV6}/112 ip6 daddr $local_network accept"
				done < <(local_networks_for_family 6)
				if [[ $CLIENT_TO_CLIENT == 'y' ]]; then
					echo "		iifname \"tun*\" ip6 saddr ${VPN_SUBNET_IPV6}/112 ip6 daddr ${VPN_SUBNET_IPV6}/112 accept"
				fi
				if [[ $ROUTE_INTERNET == 'y' ]]; then
					for protected_network in "${PROTECTED_IPV6_NETWORKS[@]}"; do
						echo "		iifname \"tun*\" ip6 saddr ${VPN_SUBNET_IPV6}/112 ip6 daddr $protected_network drop"
					done
					echo "		iifname \"tun*\" ip6 saddr ${VPN_SUBNET_IPV6}/112 accept"
				else
					echo "		iifname \"tun*\" ip6 saddr ${VPN_SUBNET_IPV6}/112 drop"
				fi
			fi
			echo "	}"
			echo "}"
		} >/etc/nftables/openvpn.nft

		if [[ $CLIENT_IPV4 == 'y' ]] && { [[ $ROUTE_INTERNET == 'y' ]] || has_local_network_family 4; }; then
			{
				echo ""
				echo "table ip openvpn-nat {"
				echo "	chain postrouting {"
				echo "		type nat hook postrouting priority 100; policy accept;"
				while IFS= read -r local_network; do
					echo "		ip saddr $VPN_SUBNET_IPV4/24 ip daddr $local_network masquerade"
				done < <(local_networks_for_family 4)
				if [[ $ROUTE_INTERNET == 'y' ]]; then
					echo "		ip saddr $VPN_SUBNET_IPV4/24 oifname \"$NIC\" masquerade"
				fi
				echo "	}"
				echo "}"
			} >>/etc/nftables/openvpn.nft
		fi

		if [[ $CLIENT_IPV6 == 'y' ]] && { [[ $ROUTE_INTERNET == 'y' ]] || has_local_network_family 6; }; then
			{
				echo ""
				echo "table ip6 openvpn-nat {"
				echo "	chain postrouting {"
				echo "		type nat hook postrouting priority 100; policy accept;"
				while IFS= read -r local_network; do
					echo "		ip6 saddr ${VPN_SUBNET_IPV6}/112 ip6 daddr $local_network masquerade"
				done < <(local_networks_for_family 6)
				if [[ $ROUTE_INTERNET == 'y' ]]; then
					echo "		ip6 saddr ${VPN_SUBNET_IPV6}/112 oifname \"$NIC\" masquerade"
				fi
				echo "	}"
				echo "}"
			} >>/etc/nftables/openvpn.nft
		fi

		if ! grep -q 'include.*/etc/nftables/openvpn.nft' /etc/nftables.conf; then
			run_cmd_fatal "Adding include to nftables.conf" sh -c 'echo "include \"/etc/nftables/openvpn.nft\"" >> /etc/nftables.conf'
		fi
		run_cmd_fatal "Reloading nftables" systemctl reload nftables
	else
		# Use iptables for systems without firewalld or nftables
		run_cmd_fatal "Creating iptables directory" mkdir -p /etc/iptables

		# Dedicated chains enforce the same policy for userspace and DCO traffic.
		{
			echo "#!/bin/sh"
			echo "set -eu"
			echo "if iptables -nL OPENVPN_INSTALL_FORWARD >/dev/null 2>&1; then"
			echo "  echo 'iptables chain OPENVPN_INSTALL_FORWARD already exists' >&2"
			echo "  exit 1"
			echo "fi"
			if [[ $CLIENT_IPV6 == 'y' ]]; then
				echo "if ip6tables -nL OPENVPN_INSTALL_FORWARD >/dev/null 2>&1; then"
				echo "  echo 'ip6tables chain OPENVPN_INSTALL_FORWARD already exists' >&2"
				echo "  exit 1"
				echo "fi"
			fi
			echo "cleanup() { /etc/iptables/rm-openvpn-rules.sh >/dev/null 2>&1 || true; }"
			echo "trap cleanup EXIT HUP INT TERM"
		} >/etc/iptables/add-openvpn-rules.sh
		{
			echo "#!/bin/sh"
			echo "set -u"
			echo 'remove_rule() { "$@" 2>/dev/null || true; }'
		} >/etc/iptables/rm-openvpn-rules.sh

		if [[ $ENDPOINT_TYPE == '4' ]]; then
			echo "iptables -I INPUT 1 -i $NIC -p $PROTOCOL --dport $PORT -j ACCEPT" >>/etc/iptables/add-openvpn-rules.sh
			echo "remove_rule iptables -D INPUT -i $NIC -p $PROTOCOL --dport $PORT -j ACCEPT" >>/etc/iptables/rm-openvpn-rules.sh
		else
			echo "ip6tables -I INPUT 1 -i $NIC -p $PROTOCOL --dport $PORT -j ACCEPT" >>/etc/iptables/add-openvpn-rules.sh
			echo "remove_rule ip6tables -D INPUT -i $NIC -p $PROTOCOL --dport $PORT -j ACCEPT" >>/etc/iptables/rm-openvpn-rules.sh
		fi

		if [[ -n $VPN_SUBNET_IPV4 ]]; then
			{
				echo "iptables -N OPENVPN_INSTALL_FORWARD"
				echo "iptables -I INPUT 1 -i tun+ -s $VPN_SUBNET_IPV4/24 -j ACCEPT"
				echo "iptables -I FORWARD 1 -o tun+ -d $VPN_SUBNET_IPV4/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
				echo "iptables -I FORWARD 1 -i tun+ -s $VPN_SUBNET_IPV4/24 -j OPENVPN_INSTALL_FORWARD"
				if [[ $CLIENT_IPV4 == 'y' ]]; then
					while IFS= read -r local_network; do
						echo "iptables -A OPENVPN_INSTALL_FORWARD -d $local_network -j ACCEPT"
						echo "iptables -t nat -I POSTROUTING 1 -s $VPN_SUBNET_IPV4/24 -d $local_network -j MASQUERADE"
					done < <(local_networks_for_family 4)
				fi
				if [[ $CLIENT_IPV4 == 'y' && $CLIENT_TO_CLIENT == 'y' ]]; then
					echo "iptables -A OPENVPN_INSTALL_FORWARD -d $VPN_SUBNET_IPV4/24 -j ACCEPT"
				fi
				if [[ $CLIENT_IPV4 == 'y' && $ROUTE_INTERNET == 'y' ]]; then
					for protected_network in "${PROTECTED_IPV4_NETWORKS[@]}"; do
						echo "iptables -A OPENVPN_INSTALL_FORWARD -d $protected_network -j REJECT"
					done
					echo "iptables -A OPENVPN_INSTALL_FORWARD -j ACCEPT"
					echo "iptables -t nat -I POSTROUTING 1 -s $VPN_SUBNET_IPV4/24 -o $NIC -j MASQUERADE"
				else
					echo "iptables -A OPENVPN_INSTALL_FORWARD -j REJECT"
				fi
			} >>/etc/iptables/add-openvpn-rules.sh

			{
				echo "remove_rule iptables -D FORWARD -i tun+ -s $VPN_SUBNET_IPV4/24 -j OPENVPN_INSTALL_FORWARD"
				echo "remove_rule iptables -D FORWARD -o tun+ -d $VPN_SUBNET_IPV4/24 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
				echo "remove_rule iptables -D INPUT -i tun+ -s $VPN_SUBNET_IPV4/24 -j ACCEPT"
				if [[ $CLIENT_IPV4 == 'y' && $ROUTE_INTERNET == 'y' ]]; then
					echo "remove_rule iptables -t nat -D POSTROUTING -s $VPN_SUBNET_IPV4/24 -o $NIC -j MASQUERADE"
				fi
				if [[ $CLIENT_IPV4 == 'y' ]]; then
					while IFS= read -r local_network; do
						echo "remove_rule iptables -t nat -D POSTROUTING -s $VPN_SUBNET_IPV4/24 -d $local_network -j MASQUERADE"
					done < <(local_networks_for_family 4)
				fi
				echo "remove_rule iptables -F OPENVPN_INSTALL_FORWARD"
				echo "remove_rule iptables -X OPENVPN_INSTALL_FORWARD"
			} >>/etc/iptables/rm-openvpn-rules.sh
		fi

		if [[ $CLIENT_IPV6 == 'y' ]]; then
			{
				echo "ip6tables -N OPENVPN_INSTALL_FORWARD"
				echo "ip6tables -I INPUT 1 -i tun+ -s ${VPN_SUBNET_IPV6}/112 -j ACCEPT"
				echo "ip6tables -I FORWARD 1 -o tun+ -d ${VPN_SUBNET_IPV6}/112 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
				echo "ip6tables -I FORWARD 1 -i tun+ -s ${VPN_SUBNET_IPV6}/112 -j OPENVPN_INSTALL_FORWARD"
				while IFS= read -r local_network; do
					echo "ip6tables -A OPENVPN_INSTALL_FORWARD -d $local_network -j ACCEPT"
					echo "ip6tables -t nat -I POSTROUTING 1 -s ${VPN_SUBNET_IPV6}/112 -d $local_network -j MASQUERADE"
				done < <(local_networks_for_family 6)
				if [[ $CLIENT_TO_CLIENT == 'y' ]]; then
					echo "ip6tables -A OPENVPN_INSTALL_FORWARD -d ${VPN_SUBNET_IPV6}/112 -j ACCEPT"
				fi
				if [[ $ROUTE_INTERNET == 'y' ]]; then
					for protected_network in "${PROTECTED_IPV6_NETWORKS[@]}"; do
						echo "ip6tables -A OPENVPN_INSTALL_FORWARD -d $protected_network -j REJECT"
					done
					echo "ip6tables -A OPENVPN_INSTALL_FORWARD -j ACCEPT"
					echo "ip6tables -t nat -I POSTROUTING 1 -s ${VPN_SUBNET_IPV6}/112 -o $NIC -j MASQUERADE"
				else
					echo "ip6tables -A OPENVPN_INSTALL_FORWARD -j REJECT"
				fi
			} >>/etc/iptables/add-openvpn-rules.sh

			{
				echo "remove_rule ip6tables -D FORWARD -i tun+ -s ${VPN_SUBNET_IPV6}/112 -j OPENVPN_INSTALL_FORWARD"
				echo "remove_rule ip6tables -D FORWARD -o tun+ -d ${VPN_SUBNET_IPV6}/112 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
				echo "remove_rule ip6tables -D INPUT -i tun+ -s ${VPN_SUBNET_IPV6}/112 -j ACCEPT"
				if [[ $ROUTE_INTERNET == 'y' ]]; then
					echo "remove_rule ip6tables -t nat -D POSTROUTING -s ${VPN_SUBNET_IPV6}/112 -o $NIC -j MASQUERADE"
				fi
				while IFS= read -r local_network; do
					echo "remove_rule ip6tables -t nat -D POSTROUTING -s ${VPN_SUBNET_IPV6}/112 -d $local_network -j MASQUERADE"
				done < <(local_networks_for_family 6)
				echo "remove_rule ip6tables -F OPENVPN_INSTALL_FORWARD"
				echo "remove_rule ip6tables -X OPENVPN_INSTALL_FORWARD"
			} >>/etc/iptables/rm-openvpn-rules.sh
		fi

		echo "trap - EXIT HUP INT TERM" >>/etc/iptables/add-openvpn-rules.sh

		run_cmd "Making add-openvpn-rules.sh executable" chmod +x /etc/iptables/add-openvpn-rules.sh
		run_cmd "Making rm-openvpn-rules.sh executable" chmod +x /etc/iptables/rm-openvpn-rules.sh

		# Handle the rules via a systemd script
		echo "[Unit]
Description=iptables rules for OpenVPN
After=firewalld.service
Before=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/etc/iptables/add-openvpn-rules.sh
ExecStop=/etc/iptables/rm-openvpn-rules.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target" >/etc/systemd/system/iptables-openvpn.service

		# Enable service and apply rules
		run_cmd "Reloading systemd" systemctl daemon-reload
		run_cmd "Enabling iptables service" systemctl enable iptables-openvpn
		run_cmd_fatal "Starting iptables service" systemctl start iptables-openvpn
	fi

	# If the server is behind a NAT, use the correct IP address for the clients to connect to
	if [[ $ENDPOINT != "" ]]; then
		IP=$ENDPOINT
	fi

	# client-template.txt is created so we have a template to add further users later
	log_info "Creating client template..."
	echo "client" >/etc/openvpn/server/client-template.txt
	if [[ $PROTOCOL == 'udp' ]]; then
		echo "proto udp" >>/etc/openvpn/server/client-template.txt
		echo "explicit-exit-notify" >>/etc/openvpn/server/client-template.txt
	elif [[ $PROTOCOL == 'udp6' ]]; then
		echo "proto udp6" >>/etc/openvpn/server/client-template.txt
		echo "explicit-exit-notify" >>/etc/openvpn/server/client-template.txt
	elif [[ $PROTOCOL == 'tcp' ]]; then
		echo "proto tcp-client" >>/etc/openvpn/server/client-template.txt
	elif [[ $PROTOCOL == 'tcp6' ]]; then
		echo "proto tcp6-client" >>/etc/openvpn/server/client-template.txt
	fi
	# Common client template options
	# PKI mode adds remote-cert-tls and verify-x509-name
	# Fingerprint mode adds peer-fingerprint when generating client config
	{
		echo "remote $IP $PORT
dev tun
resolv-retry infinite
nobind
persist-key
persist-tun"
		[[ $AUTH_MODE == "pki" ]] && echo "remote-cert-tls server
verify-x509-name $SERVER_NAME name"
		echo "auth $HMAC_ALG
auth-nocache
cipher $CIPHER
ignore-unknown-option data-ciphers
data-ciphers $CIPHER
ncp-ciphers $CIPHER
tls-client
tls-version-min $TLS_VERSION_MIN
tls-cipher $CC_CIPHER
tls-ciphersuites $TLS13_CIPHERSUITES
ignore-unknown-option block-outside-dns
setenv opt block-outside-dns # Prevent Windows 10 DNS leak
verb 3"
	} >>/etc/openvpn/server/client-template.txt

	if [[ -n $MTU ]]; then
		echo "tun-mtu $MTU" >>/etc/openvpn/server/client-template.txt
	fi

	# Generate the custom client.ovpn
	if [[ $NEW_CLIENT == "n" ]]; then
		if [[ $AUTH_MODE == "fingerprint" ]]; then
			log_info "No clients added. OpenVPN will not start until you add at least one client."
		else
			log_info "No clients added. To add clients, simply run the script again."
		fi
	else
		log_info "Generating first client certificate..."
		newClient
		# In fingerprint mode, start service now that we have at least one fingerprint
		if [[ $AUTH_MODE == "fingerprint" ]]; then
			run_cmd "Starting OpenVPN service" systemctl restart openvpn-server@server
		fi
		log_success "If you want to add more clients, you simply need to run this script another time!"
	fi
}

# Helper function to get the home directory for storing client configs
function getHomeDir() {
	local client="$1"
	if [ -d "/home/${client}" ]; then
		echo "/home/${client}"
	elif [ "${SUDO_USER}" ]; then
		if [ "${SUDO_USER}" == "root" ]; then
			echo "/root"
		else
			echo "/home/${SUDO_USER}"
		fi
	else
		echo "/root"
	fi
}

# Helper function to get the owner of a client config file (if client matches a system user)
function getClientOwner() {
	local client="$1"
	# Check if client name corresponds to an existing system user with a home directory
	if id "$client" &>/dev/null && [ -d "/home/${client}" ]; then
		echo "${client}"
	elif [ "${SUDO_USER}" ] && [ "${SUDO_USER}" != "root" ]; then
		echo "${SUDO_USER}"
	fi
}

# Helper function to set proper ownership and permissions on client config file
function setClientConfigPermissions() {
	local filepath="$1"
	local owner="$2"

	if [[ -n "$owner" ]]; then
		local owner_group
		owner_group=$(id -gn "$owner")
		chmod go-rw "$filepath"
		chown "$owner:$owner_group" "$filepath"
	fi
}

# Helper function to write client config file with proper path and permissions
# Usage: writeClientConfig <client_name>
# Uses CLIENT_FILEPATH env var if set, otherwise defaults to home directory
# Side effects: sets GENERATED_CONFIG_PATH global variable with the final path
function writeClientConfig() {
	local client="$1"
	local clientFilePath

	# Determine output file path
	if [[ -n "$CLIENT_FILEPATH" ]]; then
		clientFilePath="$CLIENT_FILEPATH"
		# Ensure parent directory exists for custom paths
		local parentDir
		parentDir=$(dirname "$clientFilePath")
		if [[ ! -d "$parentDir" ]]; then
			run_cmd_fatal "Creating directory $parentDir" mkdir -p "$parentDir"
		fi
	else
		local homeDir
		homeDir=$(getHomeDir "$client")
		clientFilePath="$homeDir/$client.ovpn"
	fi

	# Generate the .ovpn config file
	generateClientConfig "$client" "$clientFilePath"

	# Set proper ownership and permissions if client matches a system user
	local clientOwner
	clientOwner=$(getClientOwner "$client")
	setClientConfigPermissions "$clientFilePath" "$clientOwner"

	# Export path for caller to use
	GENERATED_CONFIG_PATH="$clientFilePath"
}

# Helper function to regenerate the CRL after certificate changes
function regenerateCRL() {
	export EASYRSA_CRL_DAYS=$DEFAULT_CRL_VALIDITY_DURATION_DAYS
	run_cmd_fatal "Regenerating CRL" ./easyrsa gen-crl
	run_cmd "Removing old CRL" rm -f /etc/openvpn/server/crl.pem
	run_cmd_fatal "Copying new CRL" cp /etc/openvpn/server/easy-rsa/pki/crl.pem /etc/openvpn/server/crl.pem
	run_cmd "Setting CRL permissions" chmod 644 /etc/openvpn/server/crl.pem
}

# Helper function to generate .ovpn client config file
# Usage: generateClientConfig <client_name> <filepath>
function generateClientConfig() {
	local client="$1"
	local filepath="$2"

	# Read auth mode
	local auth_mode="pki"
	if [[ -f /etc/openvpn/server/easy-rsa/AUTH_MODE_GENERATED ]]; then
		auth_mode=$(cat /etc/openvpn/server/easy-rsa/AUTH_MODE_GENERATED)
	fi

	# Determine if we use tls-crypt-v2, tls-crypt, or tls-auth
	local tls_sig=""
	if grep -qs "^tls-crypt-v2" /etc/openvpn/server/server.conf; then
		tls_sig="1"
	elif grep -qs "^tls-crypt" /etc/openvpn/server/server.conf; then
		tls_sig="2"
	elif grep -qs "^tls-auth" /etc/openvpn/server/server.conf; then
		tls_sig="3"
	fi

	# Generate the custom client.ovpn
	run_cmd "Creating client config" cp /etc/openvpn/server/client-template.txt "$filepath"
	{
		if [[ $auth_mode == "pki" ]]; then
			# PKI mode: include CA certificate
			echo "<ca>"
			cat "/etc/openvpn/server/easy-rsa/pki/ca.crt"
			echo "</ca>"
		else
			# Fingerprint mode: use server fingerprint instead of CA
			local server_fingerprint
			if [[ ! -f /etc/openvpn/server/server-fingerprint ]]; then
				log_error "Server fingerprint file not found"
				exit 1
			fi
			server_fingerprint=$(cat /etc/openvpn/server/server-fingerprint)
			if [[ -z $server_fingerprint ]]; then
				log_error "Server fingerprint is empty"
				exit 1
			fi
			echo "peer-fingerprint $server_fingerprint"
		fi

		echo "<cert>"
		awk '/BEGIN/,/END CERTIFICATE/' "/etc/openvpn/server/easy-rsa/pki/issued/$client.crt"
		echo "</cert>"

		echo "<key>"
		cat "/etc/openvpn/server/easy-rsa/pki/private/$client.key"
		echo "</key>"

		case $tls_sig in
		1)
			# Generate per-client tls-crypt-v2 key in /etc/openvpn/server/
			# Using /tmp would fail on Ubuntu 25.04+ due to AppArmor restrictions
			tls_crypt_v2_tmpfile=$(mktemp /etc/openvpn/server/tls-crypt-v2-client.XXXXXX)
			if [[ -z "$tls_crypt_v2_tmpfile" ]] || [[ ! -f "$tls_crypt_v2_tmpfile" ]]; then
				log_error "Failed to create temporary file for tls-crypt-v2 client key"
				exit 1
			fi
			if ! openvpn --tls-crypt-v2 /etc/openvpn/server/tls-crypt-v2.key \
				--genkey tls-crypt-v2-client "$tls_crypt_v2_tmpfile"; then
				rm -f "$tls_crypt_v2_tmpfile"
				log_error "Failed to generate tls-crypt-v2 client key"
				exit 1
			fi
			echo "<tls-crypt-v2>"
			cat "$tls_crypt_v2_tmpfile"
			echo "</tls-crypt-v2>"
			rm -f "$tls_crypt_v2_tmpfile"
			;;
		2)
			echo "<tls-crypt>"
			cat /etc/openvpn/server/tls-crypt.key
			echo "</tls-crypt>"
			;;
		3)
			echo "key-direction 1"
			echo "<tls-auth>"
			cat /etc/openvpn/server/tls-auth.key
			echo "</tls-auth>"
			;;
		esac
	} >>"$filepath"
}

# Helper function to get the current auth mode
# Returns: "pki" or "fingerprint"
function getAuthMode() {
	if [[ -f /etc/openvpn/server/easy-rsa/AUTH_MODE_GENERATED ]]; then
		cat /etc/openvpn/server/easy-rsa/AUTH_MODE_GENERATED
	else
		echo "pki"
	fi
}

# Helper function to get valid client names from server.conf fingerprint block
# In fingerprint mode, clients are tracked via comments in the <peer-fingerprint> block
# Format in server.conf:
#   <peer-fingerprint>
#   # client_name
#   SHA256:fingerprint
#   </peer-fingerprint>
# Returns: newline-separated list of client names
function getClientsFromFingerprints() {
	local server_conf="/etc/openvpn/server/server.conf"
	if [[ ! -f "$server_conf" ]]; then
		return
	fi
	# Extract client names from comments in peer-fingerprint block
	# Comments are in format "# client_name" on lines before fingerprints
	sed -n '/<peer-fingerprint>/,/<\/peer-fingerprint>/p' "$server_conf" | grep "^# " | sed 's/^# //'
}

# Helper function to check if a client exists in fingerprint mode
# Arguments: client_name
# Returns: 0 if exists, 1 if not
function clientExistsInFingerprints() {
	local client_name="$1"
	getClientsFromFingerprints | grep -qx "$client_name"
}

# Helper function to get certificate expiry info
# Arguments: cert_file_path
# Outputs: expiry_date|days_remaining (pipe-separated)
function getCertExpiry() {
	local cert_file="$1"
	local expiry_date="unknown"
	local days_remaining="null"

	if [[ -f "$cert_file" ]]; then
		local enddate
		enddate=$(openssl x509 -enddate -noout -in "$cert_file" 2>/dev/null | cut -d= -f2)
		if [[ -n "$enddate" ]]; then
			local expiry_epoch
			expiry_epoch=$(date -d "$enddate" +%s 2>/dev/null || date -j -f "%b %d %H:%M:%S %Y %Z" "$enddate" +%s 2>/dev/null)
			if [[ -n "$expiry_epoch" ]]; then
				expiry_date=$(date -d "@$expiry_epoch" +%Y-%m-%d 2>/dev/null || date -r "$expiry_epoch" +%Y-%m-%d 2>/dev/null)
				local now_epoch
				now_epoch=$(date +%s)
				days_remaining=$(((expiry_epoch - now_epoch) / 86400))
			fi
		fi
	fi
	echo "$expiry_date|$days_remaining"
}

# Helper function to remove certificate files for regeneration
# Arguments: name (client or server name)
# Must be called from easy-rsa directory
function removeCertFiles() {
	local name="$1"
	rm -f "pki/issued/$name.crt" "pki/private/$name.key" "pki/reqs/$name.req"
}

# Helper function to extract SHA256 fingerprint from certificate
# Arguments: cert_file_path
# Outputs: fingerprint string or empty on failure
function extractFingerprint() {
	local cert_file="$1"
	openssl x509 -in "$cert_file" -fingerprint -sha256 -noout 2>/dev/null | cut -d'=' -f2
}

# Helper function to list valid clients and select one
# Arguments: show_expiry (optional, "true" to show expiry info)
# Sets global variables:
#   CLIENT - the selected client name
#   CLIENTNUMBER - the selected client number (1-based index)
#   NUMBEROFCLIENTS - total count of valid clients
function selectClient() {
	local show_expiry="${1:-false}"
	local client_number
	local auth_mode
	local clients_list

	auth_mode=$(getAuthMode)

	# Get list of valid clients based on auth mode
	if [[ $auth_mode == "fingerprint" ]]; then
		# Fingerprint mode: get clients from server.conf peer-fingerprint block
		clients_list=$(getClientsFromFingerprints)
		NUMBEROFCLIENTS=$(echo "$clients_list" | grep -c . || echo 0)
	else
		# PKI mode: get valid clients from index.txt
		clients_list=$(tail -n +2 /etc/openvpn/server/easy-rsa/pki/index.txt 2>/dev/null | grep "^V" | cut -d '=' -f 2)
		NUMBEROFCLIENTS=$(echo "$clients_list" | grep -c . || echo 0)
	fi

	if [[ $NUMBEROFCLIENTS == '0' ]]; then
		log_fatal "You have no existing clients!"
	fi

	# If CLIENT is set, validate it exists as a valid client
	if [[ -n $CLIENT ]]; then
		if echo "$clients_list" | grep -qx "$CLIENT"; then
			return
		else
			log_fatal "Client '$CLIENT' not found or not valid"
		fi
	fi

	# Display client list
	if [[ $show_expiry == "true" ]]; then
		local i=1
		while read -r client; do
			local client_cert="/etc/openvpn/server/easy-rsa/pki/issued/$client.crt"
			local days
			days=$(getDaysUntilExpiry "$client_cert")
			local expiry
			expiry=$(formatExpiry "$days")
			echo "     $i) $client $expiry"
			((i++))
		done <<<"$clients_list"
	else
		echo "$clients_list" | nl -s ') '
	fi

	# Prompt for selection
	until [[ ${CLIENTNUMBER:-$client_number} -ge 1 && ${CLIENTNUMBER:-$client_number} -le $NUMBEROFCLIENTS ]]; do
		if [[ $NUMBEROFCLIENTS == '1' ]]; then
			read -rp "Select one client [1]: " client_number
		else
			read -rp "Select one client [1-$NUMBEROFCLIENTS]: " client_number
		fi
	done
	CLIENTNUMBER="${CLIENTNUMBER:-$client_number}"
	CLIENT=$(echo "$clients_list" | sed -n "${CLIENTNUMBER}p")
}

# Escape a string for JSON output
function json_escape() {
	local str="$1"
	# Escape backslashes first, then quotes, then control characters
	str="${str//\\/\\\\}"
	str="${str//\"/\\\"}"
	str="${str//$'\n'/\\n}"
	str="${str//$'\r'/\\r}"
	str="${str//$'\t'/\\t}"
	printf '%s' "$str"
}

function listClients() {
	local index_file="/etc/openvpn/server/easy-rsa/pki/index.txt"
	local cert_dir="/etc/openvpn/server/easy-rsa/pki/issued"
	local number_of_clients
	local format="${OUTPUT_FORMAT:-table}"
	local auth_mode

	auth_mode=$(getAuthMode)

	# Collect client data based on auth mode
	local clients_data=()

	if [[ $auth_mode == "fingerprint" ]]; then
		# Fingerprint mode: get clients from certificates in pki/issued/
		# Valid clients have their fingerprint in server.conf, revoked ones don't
		local valid_clients
		valid_clients=$(getClientsFromFingerprints)

		# Get all client certificates (exclude server certs)
		local all_clients=()
		for cert_file in "$cert_dir"/*.crt; do
			[[ ! -f "$cert_file" ]] && continue
			local client_name
			client_name=$(basename "$cert_file" .crt)
			# Skip server certificates and backup files
			[[ "$client_name" == server_* ]] && continue
			[[ "$client_name" == *.bak ]] && continue
			all_clients+=("$client_name")
		done

		number_of_clients=${#all_clients[@]}

		if [[ $number_of_clients == '0' ]]; then
			if [[ $format == "json" ]]; then
				echo '{"clients":[]}'
			else
				log_warn "You have no existing client certificates!"
			fi
			return
		fi

		for client_name in "${all_clients[@]}"; do
			[[ -z "$client_name" ]] && continue
			local status_text
			# Check if client is in the valid fingerprints list
			if echo "$valid_clients" | grep -qx "$client_name"; then
				status_text="valid"
			else
				status_text="revoked"
			fi
			local expiry_info
			expiry_info=$(getCertExpiry "$cert_dir/$client_name.crt")
			clients_data+=("$client_name|$status_text|$expiry_info")
		done
	else
		# PKI mode: get clients from index.txt
		# Exclude server certificates (CN starting with server_)
		number_of_clients=$(tail -n +2 "$index_file" 2>/dev/null | grep "^[VR]" | grep -cv "/CN=server_" || echo 0)

		if [[ $number_of_clients == '0' ]]; then
			if [[ $format == "json" ]]; then
				echo '{"clients":[]}'
			else
				log_warn "You have no existing client certificates!"
			fi
			return
		fi

		while read -r line; do
			local status="${line:0:1}"
			local client_name
			client_name=$(echo "$line" | sed 's/.*\/CN=//')

			local status_text
			if [[ "$status" == "V" ]]; then
				status_text="valid"
			elif [[ "$status" == "R" ]]; then
				status_text="revoked"
			else
				status_text="unknown"
			fi

			local expiry_info
			expiry_info=$(getCertExpiry "$cert_dir/$client_name.crt")
			clients_data+=("$client_name|$status_text|$expiry_info")
		done < <(tail -n +2 "$index_file" | grep "^[VR]" | grep -v "/CN=server_" | sort -t$'\t' -k2)
	fi

	if [[ $format == "json" ]]; then
		# Output JSON
		echo '{"clients":['
		local first=true
		for client_entry in "${clients_data[@]}"; do
			IFS='|' read -r name status expiry days <<<"$client_entry"
			[[ $first == true ]] && first=false || printf ','
			# Handle null for days_remaining (no quotes for JSON null)
			local days_json
			if [[ "$days" == "null" || -z "$days" ]]; then
				days_json="null"
			else
				days_json="$days"
			fi
			printf '{"name":"%s","status":"%s","expiry":"%s","days_remaining":%s}\n' \
				"$(json_escape "$name")" "$(json_escape "$status")" "$(json_escape "$expiry")" "$days_json"
		done
		echo ']}'
	else
		# Output table
		log_header "Client Certificates"
		log_info "Found $number_of_clients client certificate(s)"
		log_menu ""
		printf "   %-25s %-10s %-12s %s\n" "Name" "Status" "Expiry" "Remaining"
		printf "   %-25s %-10s %-12s %s\n" "----" "------" "------" "---------"

		for client_entry in "${clients_data[@]}"; do
			IFS='|' read -r name status expiry days <<<"$client_entry"
			local relative
			if [[ $days == "null" ]]; then
				relative="unknown"
			elif [[ $days -lt 0 ]]; then
				relative="$((-days)) days ago"
			elif [[ $days -eq 0 ]]; then
				relative="today"
			elif [[ $days -eq 1 ]]; then
				relative="1 day"
			else
				relative="$days days"
			fi
			# Capitalize status for table display
			local status_display="${status^}"
			printf "   %-25s %-10s %-12s %s\n" "$name" "$status_display" "$expiry" "$relative"
		done
		log_menu ""
	fi
}

function formatBytes() {
	local bytes=$1
	# Validate input is numeric
	if ! [[ "$bytes" =~ ^[0-9]+$ ]]; then
		echo "N/A"
		return
	fi
	if [[ $bytes -ge 1073741824 ]]; then
		awk "BEGIN {printf \"%.1fG\", $bytes/1073741824}"
	elif [[ $bytes -ge 1048576 ]]; then
		awk "BEGIN {printf \"%.1fM\", $bytes/1048576}"
	elif [[ $bytes -ge 1024 ]]; then
		awk "BEGIN {printf \"%.1fK\", $bytes/1024}"
	else
		echo "${bytes}B"
	fi
}

function listConnectedClients() {
	local status_file="/var/log/openvpn/status.log"
	local format="${OUTPUT_FORMAT:-table}"

	if [[ ! -f "$status_file" ]]; then
		if [[ $format == "json" ]]; then
			echo '{"error":"Status file not found","clients":[]}'
		else
			log_warn "Status file not found: $status_file"
			log_info "Make sure OpenVPN is running."
		fi
		return
	fi

	local client_count
	client_count=$(grep -c "^CLIENT_LIST" "$status_file" 2>/dev/null) || client_count=0

	if [[ "$client_count" -eq 0 ]]; then
		if [[ $format == "json" ]]; then
			echo '{"clients":[]}'
		else
			log_header "Connected Clients"
			log_info "No clients currently connected."
			log_info "Note: Data refreshes every 60 seconds."
		fi
		return
	fi

	# Collect client data
	local clients_data=()
	while IFS=',' read -r _ name real_addr vpn_ip _ bytes_recv bytes_sent connected_since _; do
		clients_data+=("$name|$real_addr|$vpn_ip|$bytes_recv|$bytes_sent|$connected_since")
	done < <(grep "^CLIENT_LIST" "$status_file")

	if [[ $format == "json" ]]; then
		echo '{"clients":['
		local first=true
		for client_entry in "${clients_data[@]}"; do
			IFS='|' read -r name real_addr vpn_ip bytes_recv bytes_sent connected_since <<<"$client_entry"
			[[ $first == true ]] && first=false || printf ','
			printf '{"name":"%s","real_address":"%s","vpn_ip":"%s","bytes_received":%s,"bytes_sent":%s,"connected_since":"%s"}\n' \
				"$(json_escape "$name")" "$(json_escape "$real_addr")" "$(json_escape "$vpn_ip")" \
				"${bytes_recv:-0}" "${bytes_sent:-0}" "$(json_escape "$connected_since")"
		done
		echo ']}'
	else
		log_header "Connected Clients"
		log_info "Found $client_count connected client(s)"
		log_menu ""
		printf "   %-20s %-22s %-16s %-20s %s\n" "Name" "Real Address" "VPN IP" "Connected Since" "Transfer"
		printf "   %-20s %-22s %-16s %-20s %s\n" "----" "------------" "------" "---------------" "--------"

		for client_entry in "${clients_data[@]}"; do
			IFS='|' read -r name real_addr vpn_ip bytes_recv bytes_sent connected_since <<<"$client_entry"
			local recv_human sent_human
			recv_human=$(formatBytes "$bytes_recv")
			sent_human=$(formatBytes "$bytes_sent")
			local transfer="↓${recv_human} ↑${sent_human}"
			printf "   %-20s %-22s %-16s %-20s %s\n" "$name" "$real_addr" "$vpn_ip" "$connected_since" "$transfer"
		done
		log_menu ""
		log_info "Note: Data refreshes every 60 seconds."
	fi
}

function newClient() {
	log_header "New Client Setup"

	# Only prompt for client name if not already set or invalid
	if ! is_valid_client_name "$CLIENT"; then
		log_prompt "Tell me a name for the client."
		log_prompt "The name must consist of alphanumeric characters, underscores, or dashes (max $MAX_CLIENT_NAME_LENGTH characters)."
		until is_valid_client_name "$CLIENT"; do
			read -rp "Client name: " -e CLIENT
		done
	fi

	# Only prompt for cert duration if not already set
	if [[ -z $CLIENT_CERT_DURATION_DAYS ]] || ! [[ $CLIENT_CERT_DURATION_DAYS =~ ^[0-9]+$ ]] || [[ $CLIENT_CERT_DURATION_DAYS -lt 1 ]]; then
		log_menu ""
		log_prompt "How many days should the client certificate be valid for?"
		until [[ $CLIENT_CERT_DURATION_DAYS =~ ^[0-9]+$ ]] && [[ $CLIENT_CERT_DURATION_DAYS -ge 1 ]]; do
			read -rp "Certificate validity (days): " -e -i $DEFAULT_CERT_VALIDITY_DURATION_DAYS CLIENT_CERT_DURATION_DAYS
		done
	fi

	# Only prompt for password if not already set
	if ! [[ $PASS =~ ^[1-2]$ ]]; then
		log_menu ""
		log_prompt "Do you want to protect the configuration file with a password?"
		log_prompt "(e.g. encrypt the private key with a password)"
		log_menu "   1) Add a passwordless client"
		log_menu "   2) Use a password for the client"
		until [[ $PASS =~ ^[1-2]$ ]]; do
			read -rp "Select an option [1-2]: " -e -i 1 PASS
		done
	fi

	cd /etc/openvpn/server/easy-rsa/ || return

	# Read auth mode
	if [[ -f AUTH_MODE_GENERATED ]]; then
		AUTH_MODE=$(cat AUTH_MODE_GENERATED)
	else
		AUTH_MODE="pki"
	fi

	# Check if client already exists
	local CLIENTEXISTS=0
	if [[ $AUTH_MODE == "fingerprint" ]]; then
		# Fingerprint mode: check server.conf peer-fingerprint block
		if clientExistsInFingerprints "$CLIENT"; then
			CLIENTEXISTS=1
		fi
	else
		# PKI mode: check index.txt
		if [[ -f pki/index.txt ]]; then
			CLIENTEXISTS=$(tail -n +2 /etc/openvpn/server/easy-rsa/pki/index.txt | grep -E "^V" | grep -c -E "/CN=$CLIENT\$")
		fi
	fi

	if [[ $CLIENTEXISTS != '0' ]]; then
		log_error "The specified client CN was already found, please choose another name."
		exit 1
	fi

	# In fingerprint mode, clean up any revoked cert files so we can reuse the name
	if [[ $AUTH_MODE == "fingerprint" ]] && [[ -f "pki/issued/$CLIENT.crt" ]]; then
		log_info "Removing old revoked certificate files for $CLIENT..."
		removeCertFiles "$CLIENT"
	fi

	log_info "Generating client certificate..."
	export EASYRSA_CERT_EXPIRE=$CLIENT_CERT_DURATION_DAYS

	# Determine easyrsa command based on auth mode
	local easyrsa_cmd cert_desc
	if [[ $AUTH_MODE == "pki" ]]; then
		easyrsa_cmd="build-client-full"
		cert_desc="client certificate"
	else
		easyrsa_cmd="self-sign-client"
		cert_desc="self-signed client certificate"
	fi

	case $PASS in
	1)
		run_cmd_fatal "Building $cert_desc" ./easyrsa --batch "$easyrsa_cmd" "$CLIENT" nopass
		;;
	2)
		if [[ -z "$PASSPHRASE" ]]; then
			log_warn "You will be asked for the client password below"
			if ! ./easyrsa --batch "$easyrsa_cmd" "$CLIENT"; then
				log_fatal "Building $cert_desc failed"
			fi
		else
			log_info "Using provided passphrase for client certificate"
			export EASYRSA_PASSPHRASE="$PASSPHRASE"
			run_cmd_fatal "Building $cert_desc" ./easyrsa --batch --passin=env:EASYRSA_PASSPHRASE --passout=env:EASYRSA_PASSPHRASE "$easyrsa_cmd" "$CLIENT"
			unset EASYRSA_PASSPHRASE
		fi
		;;
	esac

	# Fingerprint mode: register client fingerprint with server
	if [[ $AUTH_MODE == "fingerprint" ]]; then
		CLIENT_FINGERPRINT=$(openssl x509 -in "pki/issued/$CLIENT.crt" -fingerprint -sha256 -noout | cut -d'=' -f2)
		if [[ -z $CLIENT_FINGERPRINT ]]; then
			log_error "Failed to extract client certificate fingerprint"
			exit 1
		fi
		log_info "Client fingerprint: $CLIENT_FINGERPRINT"

		# Add fingerprint to server.conf's <peer-fingerprint> block
		# Create the block if this is the first client
		if ! grep -q '<peer-fingerprint>' /etc/openvpn/server/server.conf; then
			echo "# Client fingerprints are listed below
<peer-fingerprint>
# $CLIENT
$CLIENT_FINGERPRINT
</peer-fingerprint>" >>/etc/openvpn/server/server.conf
		else
			# Insert comment and fingerprint before closing tag
			sed -i "/<\/peer-fingerprint>/i # $CLIENT\n$CLIENT_FINGERPRINT" /etc/openvpn/server/server.conf
		fi

		# Reload OpenVPN to pick up new fingerprint
		log_info "Reloading OpenVPN to apply new fingerprint..."
		if systemctl is-active --quiet openvpn-server@server; then
			systemctl reload openvpn-server@server 2>/dev/null || systemctl restart openvpn-server@server
		fi
	fi

	log_success "Client $CLIENT added and is valid for $CLIENT_CERT_DURATION_DAYS days."

	# Write the .ovpn config file with proper path and permissions
	writeClientConfig "$CLIENT"

	log_menu ""
	log_success "The configuration file has been written to $GENERATED_CONFIG_PATH."
	log_info "Download the .ovpn file and import it in your OpenVPN client."
}

function revokeClient() {
	log_header "Revoke Client"
	log_prompt "Select the existing client certificate you want to revoke"
	selectClient

	cd /etc/openvpn/server/easy-rsa/ || return

	# Read auth mode
	local auth_mode="pki"
	if [[ -f AUTH_MODE_GENERATED ]]; then
		auth_mode=$(cat AUTH_MODE_GENERATED)
	fi

	log_info "Revoking certificate for $CLIENT..."

	if [[ $auth_mode == "pki" ]]; then
		# PKI mode: use Easy-RSA revocation and CRL
		run_cmd_fatal "Revoking certificate" ./easyrsa --batch revoke-issued "$CLIENT"
		regenerateCRL
		run_cmd "Backing up index" cp /etc/openvpn/server/easy-rsa/pki/index.txt{,.bk}
	else
		# Fingerprint mode: remove fingerprint from server.conf
		# Keep cert files so revoked clients appear in client list
		log_info "Removing client fingerprint from server configuration..."

		# Remove comment line and fingerprint line below it from server.conf
		sed -i "/^# $CLIENT\$/{N;d;}" /etc/openvpn/server/server.conf

		# Reload OpenVPN to apply fingerprint removal
		log_info "Reloading OpenVPN to apply fingerprint removal..."
		if systemctl is-active --quiet openvpn-server@server; then
			systemctl reload openvpn-server@server 2>/dev/null || systemctl restart openvpn-server@server
		fi
	fi

	run_cmd "Removing client config from /home" find /home/ -maxdepth 2 -name "$CLIENT.ovpn" -delete
	run_cmd "Removing client config from /root" rm -f "/root/$CLIENT.ovpn"
	run_cmd "Removing IP assignment" sed -i "/^$CLIENT,.*/d" /etc/openvpn/server/ipp.txt

	# Disconnect the client if currently connected
	disconnectClient "$CLIENT"

	log_success "Certificate for client $CLIENT revoked."
}

# Disconnect a client via the management interface
function disconnectClient() {
	local client_name="$1"
	local mgmt_socket="/var/run/openvpn-server/server.sock"

	if [[ ! -S "$mgmt_socket" ]]; then
		log_warn "Management socket not found. Client may still be connected until they reconnect."
		return 0
	fi

	log_info "Disconnecting client $client_name..."
	if echo "kill $client_name" | socat - UNIX-CONNECT:"$mgmt_socket" >/dev/null 2>&1; then
		log_success "Client $client_name disconnected."
	else
		log_warn "Could not disconnect client (they may not be connected)."
	fi
}

function renewClient() {
	local client_cert_duration_days
	local auth_mode

	log_header "Renew Client Certificate"
	log_prompt "Select the existing client certificate you want to renew"
	selectClient "true"

	# Allow user to specify renewal duration (use CLIENT_CERT_DURATION_DAYS env var for headless mode)
	if [[ -z $CLIENT_CERT_DURATION_DAYS ]] || ! [[ $CLIENT_CERT_DURATION_DAYS =~ ^[0-9]+$ ]] || [[ $CLIENT_CERT_DURATION_DAYS -lt 1 ]]; then
		log_menu ""
		log_prompt "How many days should the renewed certificate be valid for?"
		until [[ $client_cert_duration_days =~ ^[0-9]+$ ]] && [[ $client_cert_duration_days -ge 1 ]]; do
			read -rp "Certificate validity (days): " -e -i $DEFAULT_CERT_VALIDITY_DURATION_DAYS client_cert_duration_days
		done
	else
		client_cert_duration_days=$CLIENT_CERT_DURATION_DAYS
	fi

	cd /etc/openvpn/server/easy-rsa/ || return
	auth_mode=$(getAuthMode)
	log_info "Renewing certificate for $CLIENT..."

	# Backup the old certificate before renewal
	run_cmd "Backing up old certificate" cp "/etc/openvpn/server/easy-rsa/pki/issued/$CLIENT.crt" "/etc/openvpn/server/easy-rsa/pki/issued/$CLIENT.crt.bak"

	export EASYRSA_CERT_EXPIRE=$client_cert_duration_days

	if [[ $auth_mode == "fingerprint" ]]; then
		# Fingerprint mode: delete old cert, generate new self-signed, update fingerprint
		removeCertFiles "$CLIENT"
		run_cmd_fatal "Generating new certificate" ./easyrsa --batch self-sign-client "$CLIENT" nopass

		local new_fingerprint
		new_fingerprint=$(extractFingerprint "pki/issued/$CLIENT.crt")
		if [[ -z "$new_fingerprint" ]]; then
			log_fatal "Failed to extract new certificate fingerprint"
		fi
		log_info "New fingerprint: $new_fingerprint"

		# Update fingerprint in server.conf (comment line followed by fingerprint)
		if grep -q "^# $CLIENT\$" /etc/openvpn/server/server.conf; then
			sed -i "/^# $CLIENT\$/{n;s/.*/$new_fingerprint/}" /etc/openvpn/server/server.conf
		else
			log_fatal "Client fingerprint entry not found in server.conf"
		fi

		# Reload OpenVPN to apply new fingerprint
		if systemctl is-active --quiet openvpn-server@server; then
			systemctl reload openvpn-server@server 2>/dev/null || systemctl restart openvpn-server@server
		fi
	else
		# PKI mode: use easyrsa renew
		run_cmd_fatal "Renewing certificate" ./easyrsa --batch renew "$CLIENT"

		# Revoke the old certificate
		run_cmd_fatal "Revoking old certificate" ./easyrsa --batch revoke-renewed "$CLIENT"

		# Regenerate the CRL
		regenerateCRL
	fi

	# Write the .ovpn config file with proper path and permissions
	writeClientConfig "$CLIENT"

	log_menu ""
	log_success "Certificate for client $CLIENT renewed and is valid for $client_cert_duration_days days."
	log_info "The new configuration file has been written to $GENERATED_CONFIG_PATH."
	log_info "Download the new .ovpn file and import it in your OpenVPN client."
}

function renewServer() {
	local server_name server_cert_duration_days auth_mode

	log_header "Renew Server Certificate"

	# Determine auth mode
	auth_mode=$(getAuthMode)

	# Get the server name from the config (extract basename since path may be relative)
	server_name=$(basename "$(grep '^cert ' /etc/openvpn/server/server.conf | cut -d ' ' -f 2)" .crt)
	if [[ -z "$server_name" ]]; then
		log_fatal "Could not determine server certificate name from /etc/openvpn/server/server.conf"
	fi

	log_prompt "This will renew the server certificate: $server_name"
	log_warn "The OpenVPN service will be restarted after renewal."
	if [[ "$auth_mode" == "fingerprint" ]]; then
		log_warn "All client configurations will be regenerated with the new server fingerprint."
	fi
	if [[ -z $CONTINUE ]]; then
		read -rp "Do you want to continue? [y/n]: " -e -i n CONTINUE
	fi
	if [[ $CONTINUE != "y" ]]; then
		log_info "Renewal aborted."
		return
	fi

	# Allow user to specify renewal duration (use SERVER_CERT_DURATION_DAYS env var for headless mode)
	if [[ -z $SERVER_CERT_DURATION_DAYS ]] || ! [[ $SERVER_CERT_DURATION_DAYS =~ ^[0-9]+$ ]] || [[ $SERVER_CERT_DURATION_DAYS -lt 1 ]]; then
		log_menu ""
		log_prompt "How many days should the renewed certificate be valid for?"
		until [[ $server_cert_duration_days =~ ^[0-9]+$ ]] && [[ $server_cert_duration_days -ge 1 ]]; do
			read -rp "Certificate validity (days): " -e -i $DEFAULT_CERT_VALIDITY_DURATION_DAYS server_cert_duration_days
		done
	else
		server_cert_duration_days=$SERVER_CERT_DURATION_DAYS
	fi

	cd /etc/openvpn/server/easy-rsa/ || return
	log_info "Renewing server certificate..."

	export EASYRSA_CERT_EXPIRE=$server_cert_duration_days

	if [[ "$auth_mode" == "fingerprint" ]]; then
		# Fingerprint mode: delete old cert, generate new self-signed, update fingerprint
		run_cmd "Backing up old certificate" cp "pki/issued/$server_name.crt" "pki/issued/$server_name.crt.bak"
		removeCertFiles "$server_name"
		run_cmd_fatal "Generating new server certificate" ./easyrsa --batch self-sign-server "$server_name" nopass

		local new_fingerprint
		new_fingerprint=$(extractFingerprint "pki/issued/$server_name.crt")
		if [[ -z "$new_fingerprint" ]]; then
			log_fatal "Failed to extract new server certificate fingerprint"
		fi
		echo "$new_fingerprint" >/etc/openvpn/server/server-fingerprint
		log_info "New server fingerprint: $new_fingerprint"

		# Copy new cert and key, then regenerate client configs (they embed server fingerprint)
		cp "pki/issued/$server_name.crt" "pki/private/$server_name.key" /etc/openvpn/server/
		local client
		for client in $(getClientsFromFingerprints); do
			[[ -f "pki/issued/$client.crt" ]] && CLIENT="$client" writeClientConfig "$client"
		done
	else
		# PKI mode: use standard easyrsa renew

		# Backup the old certificate before renewal
		run_cmd "Backing up old certificate" cp "/etc/openvpn/server/easy-rsa/pki/issued/$server_name.crt" "/etc/openvpn/server/easy-rsa/pki/issued/$server_name.crt.bak"

		# Renew the certificate (keeps the same private key)
		export EASYRSA_CERT_EXPIRE=$server_cert_duration_days
		run_cmd_fatal "Renewing certificate" ./easyrsa --batch renew "$server_name"

		# Revoke the old certificate
		run_cmd_fatal "Revoking old certificate" ./easyrsa --batch revoke-renewed "$server_name"

		# Regenerate the CRL
		regenerateCRL

		# Copy the new certificate to /etc/openvpn/server/
		run_cmd_fatal "Copying new certificate" cp "/etc/openvpn/server/easy-rsa/pki/issued/$server_name.crt" /etc/openvpn/server/
	fi

	# Restart OpenVPN
	log_info "Restarting OpenVPN service..."
	run_cmd "Restarting OpenVPN" systemctl restart openvpn-server@server

	log_success "Server certificate renewed successfully and is valid for $server_cert_duration_days days."
}

function getDaysUntilExpiry() {
	local cert_file="$1"
	if [[ -f "$cert_file" ]]; then
		local expiry_date
		expiry_date=$(openssl x509 -in "$cert_file" -noout -enddate | cut -d= -f2)
		local expiry_epoch
		expiry_epoch=$(date -d "$expiry_date" +%s 2>/dev/null || date -j -f "%b %d %T %Y %Z" "$expiry_date" +%s 2>/dev/null)
		if [[ -z "$expiry_epoch" ]]; then
			echo "?"
			return
		fi
		local now_epoch
		now_epoch=$(date +%s)
		echo $(((expiry_epoch - now_epoch) / 86400))
	else
		echo "?"
	fi
}

function formatExpiry() {
	local days="$1"
	if [[ "$days" == "?" ]]; then
		echo "(unknown expiry)"
	elif [[ $days -lt 0 ]]; then
		echo "(EXPIRED $((-days)) days ago)"
	elif [[ $days -eq 0 ]]; then
		echo "(expires today)"
	elif [[ $days -eq 1 ]]; then
		echo "(expires in 1 day)"
	else
		echo "(expires in $days days)"
	fi
}

function renewMenu() {
	local server_name server_cert server_days server_expiry renew_option

	log_header "Certificate Renewal"

	# Get server certificate expiry for menu display (extract basename since path may be relative)
	server_name=$(basename "$(grep '^cert ' /etc/openvpn/server/server.conf | cut -d ' ' -f 2)" .crt)
	if [[ -z "$server_name" ]]; then
		server_expiry="(unknown expiry)"
	else
		server_cert="/etc/openvpn/server/easy-rsa/pki/issued/$server_name.crt"
		server_days=$(getDaysUntilExpiry "$server_cert")
		server_expiry=$(formatExpiry "$server_days")
	fi

	log_menu ""
	log_prompt "What do you want to renew?"
	log_menu "   1) Renew a client certificate"
	log_menu "   2) Renew the server certificate $server_expiry"
	log_menu "   3) Back to main menu"
	until [[ ${RENEW_OPTION:-$renew_option} =~ ^[1-3]$ ]]; do
		read -rp "Select an option [1-3]: " renew_option
	done
	renew_option="${RENEW_OPTION:-$renew_option}"

	case $renew_option in
	1)
		renewClient
		;;
	2)
		renewServer
		;;
	3)
		manageMenu
		;;
	esac
}

function removeUnbound() {
	run_cmd "Removing OpenVPN Unbound config" rm -f /etc/unbound/unbound.conf.d/openvpn.conf

	# Clean up include directive if conf.d directory is now empty
	if [[ -d /etc/unbound/unbound.conf.d ]] && [[ -z "$(ls -A /etc/unbound/unbound.conf.d)" ]]; then
		run_cmd "Cleaning up Unbound include directive" \
			sed -i '/^include: "\/etc\/unbound\/unbound\.conf\.d\/\*\.conf"$/d' /etc/unbound/unbound.conf
	fi

	until [[ $REMOVE_UNBOUND =~ (y|n) ]]; do
		log_info "If you were already using Unbound before installing OpenVPN, I removed the configuration related to OpenVPN."
		read -rp "Do you want to completely remove Unbound? [y/n]: " -e REMOVE_UNBOUND
	done

	if [[ $REMOVE_UNBOUND == 'y' ]]; then
		log_info "Removing Unbound..."
		run_cmd "Stopping Unbound" systemctl stop unbound

		if [[ $OS =~ (debian|ubuntu) ]]; then
			run_cmd "Removing Unbound" apt-get remove --purge -y unbound
		elif [[ $OS == 'arch' ]]; then
			run_cmd "Removing Unbound" pacman --noconfirm -R unbound
		elif [[ $OS =~ (centos|oracle) ]]; then
			run_cmd "Removing Unbound" yum remove -y unbound
		elif [[ $OS =~ (fedora|amzn2023) ]]; then
			run_cmd "Removing Unbound" dnf remove -y unbound
		elif [[ $OS == 'opensuse' ]]; then
			run_cmd "Removing Unbound" zypper remove -y unbound
		fi

		run_cmd "Removing Unbound config" rm -rf /etc/unbound/
		log_success "Unbound removed!"
	else
		run_cmd "Restarting Unbound" systemctl restart unbound
		log_info "Unbound wasn't removed."
	fi
}

function removeOpenVPN() {
	log_header "Remove OpenVPN"
	if [[ -z $REMOVE ]]; then
		read -rp "Do you really want to remove OpenVPN? [y/n]: " -e -i n REMOVE
	fi
	if [[ $REMOVE == 'y' ]]; then
		# Get OpenVPN configuration
		PORT=$(grep '^port ' /etc/openvpn/server/server.conf | cut -d " " -f 2)
		PROTOCOL=$(grep '^proto ' /etc/openvpn/server/server.conf | cut -d " " -f 2)
		# Strip "6" suffix for firewall/SELinux commands (they expect "udp"/"tcp", not "udp6"/"tcp6")
		PROTOCOL_BASE="${PROTOCOL%6}"
		# Extract IPv4 subnet (may be empty if IPv4 not enabled)
		VPN_SUBNET_IPV4=$(grep '^server ' /etc/openvpn/server/server.conf | cut -d " " -f 2)
		# Extract IPv6 subnet (may be empty if IPv6 not enabled)
		VPN_SUBNET_IPV6=$(grep '^server-ipv6 ' /etc/openvpn/server/server.conf | cut -d " " -f 2 | sed 's|/.*||')

		local install_config=/etc/openvpn/server/openvpn-install.conf
		local has_policy_manifest=n
		if [[ -f $install_config ]]; then
			has_policy_manifest=y
			FIREWALL_BACKEND=$(grep '^FIREWALL_BACKEND=' "$install_config" | cut -d= -f2-)
			ROUTE_INTERNET=$(grep '^ROUTE_INTERNET=' "$install_config" | cut -d= -f2-)
			CLIENT_TO_CLIENT=$(grep '^CLIENT_TO_CLIENT=' "$install_config" | cut -d= -f2-)
			LOCAL_NETWORKS=$(grep '^LOCAL_NETWORKS=' "$install_config" | cut -d= -f2-)
			CLIENT_IPV4=$(grep '^CLIENT_IPV4=' "$install_config" | cut -d= -f2-)
			CLIENT_IPV6=$(grep '^CLIENT_IPV6=' "$install_config" | cut -d= -f2-)
			VPN_GATEWAY_IPV4="${VPN_SUBNET_IPV4%.*}.1"
			VPN_GATEWAY_IPV6="${VPN_SUBNET_IPV6}1"
		fi

		# Stop OpenVPN
		log_info "Stopping OpenVPN service..."
		run_cmd "Disabling OpenVPN service" systemctl disable openvpn-server@server
		run_cmd "Stopping OpenVPN service" systemctl stop openvpn-server@server
		# Remove customised service
		run_cmd "Removing service file" rm -f /etc/systemd/system/openvpn-server@.service

		# Remove firewall rules
		log_info "Removing firewall rules..."
		if systemctl is-active --quiet firewalld && { [[ $has_policy_manifest == 'y' && $FIREWALL_BACKEND == 'firewalld' ]] || { [[ $has_policy_manifest == 'n' ]] && firewall-cmd --list-ports | grep -q "$PORT/$PROTOCOL_BASE"; }; }; then
			run_cmd "Removing OpenVPN port from firewalld" firewall-cmd --permanent --remove-port="$PORT/$PROTOCOL_BASE"
			if [[ $has_policy_manifest == 'y' ]]; then
				firewall-cmd --permanent --delete-policy=openvpn-egress 2>/dev/null || true
				firewall-cmd --permanent --delete-zone=openvpn-install 2>/dev/null || true
			else
				# Compatibility with installations created before policy manifests.
				run_cmd "Removing masquerade from firewalld" firewall-cmd --permanent --remove-masquerade
				if [[ -n $VPN_SUBNET_IPV4 ]]; then
					firewall-cmd --permanent --remove-rich-rule="rule family=\"ipv4\" source address=\"$VPN_SUBNET_IPV4/24\" accept" 2>/dev/null || true
				fi
				if [[ -n $VPN_SUBNET_IPV6 ]]; then
					firewall-cmd --permanent --remove-rich-rule="rule family=\"ipv6\" source address=\"${VPN_SUBNET_IPV6}/112\" accept" 2>/dev/null || true
				fi
			fi
			run_cmd "Reloading firewalld" firewall-cmd --reload
		elif [[ $has_policy_manifest == 'y' && $FIREWALL_BACKEND == 'nftables' && -f /etc/nftables/openvpn.nft ]] || [[ $has_policy_manifest == 'n' && -f /etc/nftables/openvpn.nft ]]; then
			# nftables was used
			# Delete tables (suppress errors in case tables don't exist)
			nft delete table inet openvpn 2>/dev/null || true
			nft delete table ip openvpn-nat 2>/dev/null || true
			nft delete table ip6 openvpn-nat 2>/dev/null || true
			run_cmd "Removing include from nftables.conf" sed -i '/include.*openvpn\.nft/d' /etc/nftables.conf
			run_cmd "Removing nftables rules file" rm -f /etc/nftables/openvpn.nft
		elif [[ $has_policy_manifest == 'y' && $FIREWALL_BACKEND == 'iptables' && -f /etc/systemd/system/iptables-openvpn.service ]] || [[ $has_policy_manifest == 'n' && -f /etc/systemd/system/iptables-openvpn.service ]]; then
			# iptables was used
			run_cmd "Stopping iptables service" systemctl stop iptables-openvpn
			run_cmd "Disabling iptables service" systemctl disable iptables-openvpn
			run_cmd "Removing iptables service file" rm /etc/systemd/system/iptables-openvpn.service
			run_cmd "Reloading systemd" systemctl daemon-reload
			run_cmd "Removing iptables add script" rm -f /etc/iptables/add-openvpn-rules.sh
			run_cmd "Removing iptables rm script" rm -f /etc/iptables/rm-openvpn-rules.sh
		fi

		# SELinux
		if hash sestatus 2>/dev/null; then
			if sestatus | grep "Current mode" | grep -qs "enforcing"; then
				if [[ $PORT != '1194' ]]; then
					run_cmd "Removing SELinux port" semanage port -d -t openvpn_port_t -p "$PROTOCOL_BASE" "$PORT"
				fi
			fi
		fi

		log_info "Removing OpenVPN package..."
		if [[ $OS =~ (debian|ubuntu) ]]; then
			run_cmd "Removing OpenVPN" apt-get remove --purge -y openvpn
			# Remove OpenVPN official repository and GPG key
			if [[ -e /etc/apt/sources.list.d/openvpn-aptrepo.list ]]; then
				run_cmd "Removing OpenVPN repo" rm /etc/apt/sources.list.d/openvpn-aptrepo.list
			fi
			if [[ -e /etc/apt/keyrings/openvpn-repo-public.asc ]]; then
				run_cmd "Removing OpenVPN GPG key" rm /etc/apt/keyrings/openvpn-repo-public.asc
			fi
			run_cmd_fatal "Updating package lists" apt-get update
		elif [[ $OS == 'arch' ]]; then
			run_cmd "Removing OpenVPN" pacman --noconfirm -R openvpn
		elif [[ $OS =~ (centos|oracle) ]]; then
			run_cmd "Removing OpenVPN" yum remove -y openvpn
			# Disable Copr repo if it was enabled
			if command -v dnf &>/dev/null; then
				run_cmd "Disabling OpenVPN Copr repo" dnf copr disable -y @OpenVPN/openvpn-release-2.6 2>/dev/null || true
			else
				run_cmd "Disabling OpenVPN Copr repo" yum copr disable -y @OpenVPN/openvpn-release-2.6 2>/dev/null || true
			fi
		elif [[ $OS == 'amzn2023' ]]; then
			run_cmd "Removing OpenVPN" dnf remove -y openvpn
		elif [[ $OS == 'fedora' ]]; then
			run_cmd "Removing OpenVPN" dnf remove -y openvpn
		elif [[ $OS == 'opensuse' ]]; then
			run_cmd "Removing OpenVPN" zypper remove -y openvpn
		fi

		# Cleanup
		run_cmd "Removing client configs from /home" find /home/ -maxdepth 2 -name "*.ovpn" -delete
		run_cmd "Removing client configs from /root" find /root/ -maxdepth 1 -name "*.ovpn" -delete
		run_cmd "Removing /etc/openvpn" rm -rf /etc/openvpn
		run_cmd "Removing OpenVPN docs" rm -rf /usr/share/doc/openvpn*
		run_cmd "Removing sysctl config" rm -f /etc/sysctl.d/99-openvpn.conf
		run_cmd "Removing OpenVPN logs" rm -rf /var/log/openvpn

		# AppArmor local override
		if [[ -f /etc/apparmor.d/local/openvpn ]]; then
			run_cmd "Removing AppArmor local override" rm -f /etc/apparmor.d/local/openvpn
			if [[ -f /etc/apparmor.d/openvpn ]]; then
				run_cmd "Reloading AppArmor profile" apparmor_parser -r /etc/apparmor.d/openvpn 2>/dev/null || true
			fi
		fi

		# Unbound
		if [[ -e /etc/unbound/unbound.conf.d/openvpn.conf ]]; then
			removeUnbound
		fi
		log_success "OpenVPN removed!"
	else
		log_info "Removal aborted!"
	fi
}

function manageMenu() {
	local menu_option

	log_header "OpenVPN Management"
	log_prompt "The git repository is available at: https://github.com/angristan/openvpn-install"
	log_success "OpenVPN is already installed."
	log_menu ""
	log_prompt "What do you want to do?"
	log_menu "   1) Add a new user"
	log_menu "   2) List client certificates"
	log_menu "   3) Revoke existing user"
	log_menu "   4) Renew certificate"
	log_menu "   5) Remove OpenVPN"
	log_menu "   6) List connected clients"
	log_menu "   7) Exit"
	until [[ ${MENU_OPTION:-$menu_option} =~ ^[1-7]$ ]]; do
		read -rp "Select an option [1-7]: " menu_option
	done
	menu_option="${MENU_OPTION:-$menu_option}"

	case $menu_option in
	1)
		newClient
		exit 0
		;;
	2)
		listClients
		;;
	3)
		revokeClient
		;;
	4)
		renewMenu
		;;
	5)
		removeOpenVPN
		;;
	6)
		listConnectedClients
		;;
	7)
		exit 0
		;;
	esac
}

# =============================================================================
# Main Entry Point
# =============================================================================
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	parse_args "$@"
fi
