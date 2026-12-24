#!/bin/bash
# tunnelku installer - Xray (VLESS/VMess/Trojan) + nginx + TLS + menu
# Pemakaian: bash <(curl -Ls https://raw.githubusercontent.com/USERNAME/REPO/main/install.sh) [domain]
set -u

[ "$(id -u)" -eq 0 ] || { echo "Jalankan sebagai root."; exit 1; }
. /etc/os-release
case "${ID:-}" in
  debian|ubuntu) ;;
  *) echo "Hanya mendukung Debian / Ubuntu."; exit 1 ;;
esac

write_files() {
  mkdir -p /usr/local/lib/tunnelku
  cat > /usr/local/lib/tunnelku/common.sh <<'__TUNNELKU_COMMON__'
#!/bin/bash
# tunnelku - fungsi bersama (dipakai installer & menu)
NAME="tunnelku"
ETC="/etc/$NAME"
DB="$ETC/users.json"
BASE="$ETC/xray-base.json"
DOMAIN_FILE="$ETC/domain"
CERT_DIR="$ETC/cert"
XCONF="/usr/local/etc/xray/config.json"
NGX_CONF="/etc/nginx/conf.d/$NAME.conf"
ACME="/root/.acme.sh/acme.sh"
LOCK="$ETC/.lock"
INFO="$ETC/ipinfo.json"
IPLOCK_FILE="$ETC/iplimit"
ACCESS_LOG="/var/log/xray/access.log"
STATS_SERVER="127.0.0.1:10085"
TKPY="/usr/local/lib/$NAME/tk.py"
LOG="/var/log/$NAME-install.log"

R='\033[0;31m'; G='\033[0;32m'; Y='\033[0;33m'; C='\033[0;36m'; N='\033[0m'
msg()  { echo -e "${C}[*]${N} $*"; }
ok()   { echo -e "${G}[OK]${N} $*"; }
warn() { echo -e "${Y}[!]${N} $*"; }
die()  { echo -e "${R}[X]${N} $*" >&2; exit 1; }

# jalankan perintah, simpan outputnya ke log (bukan dibuang)
run_log() { "$@" >>"$LOG" 2>&1; }

# jalankan fungsi dengan kunci agar cron & menu tidak menulis users.json bersamaan
locked() { mkdir -p "$ETC"; ( umask 077; flock -w 30 9 || { echo "Gagal mendapat kunci database." >&2; exit 1; }; "$@" ) 9>"$LOCK"; }

# baca satu field dari cache info IP/kota/ISP (JSON, tidak pernah di-source)
info_get() { local v; v=$(jq -r --arg k "$1" '.[$k] // empty' "$INFO" 2>/dev/null); echo "${v:--}"; }

# ambil IP, kota, ISP lewat HTTPS (ipinfo.io), simpan sebagai cache
fetch_ipinfo() {
  local j
  j=$(curl -fsS --max-time 8 https://ipinfo.io/json 2>/dev/null) || return 1
  echo "$j" | jq -e 'has("ip")' >/dev/null 2>&1 || return 1
  mkdir -p "$ETC"
  echo "$j" | jq '{ip:.ip, city:(.city // "-"), isp:((.org // "-") | sub("^AS[0-9]+ ";""))}' > "$INFO"
}

get_ip() { curl -4 -fsS --max-time 8 https://ipv4.icanhazip.com 2>/dev/null | tr -d '[:space:]'; }
fmt_date() { date -d "@$1" '+%Y-%m-%d %H:%M'; }
valid_domain() { [[ $1 =~ ^([a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$ ]]; }

check_dns() {
  local d=$1 ip dns
  ip=$(get_ip)
  dns=$(getent ahostsv4 "$d" | awk '{print $1; exit}')
  if [ -z "$dns" ]; then warn "Domain $d belum ter-resolve."; return 1; fi
  if [ "$dns" != "$ip" ]; then warn "Domain mengarah ke $dns, sedangkan IP VPS ini $ip."; return 1; fi
  return 0
}

# ---------- konfigurasi dasar Xray ----------
write_base() {
  mkdir -p "$ETC"
  cat > "$BASE" <<'JSON'
{
  "log": { "loglevel": "warning", "access": "/var/log/xray/access.log", "error": "/var/log/xray/error.log" },
  "stats": {},
  "api": { "tag": "api", "services": ["StatsService"] },
  "policy": { "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true } } },
  "inbounds": [
    { "tag": "api", "listen": "127.0.0.1", "port": 10085, "protocol": "dokodemo-door", "settings": { "address": "127.0.0.1" } },
    { "tag": "vless-ws", "listen": "127.0.0.1", "port": 10001, "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "sockopt": { "trustedXForwardedFor": ["X-Real-IP"] }, "network": "ws", "wsSettings": { "path": "/vless" } },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] } },
    { "tag": "vmess-ws", "listen": "127.0.0.1", "port": 10002, "protocol": "vmess",
      "settings": { "clients": [] },
      "streamSettings": { "sockopt": { "trustedXForwardedFor": ["X-Real-IP"] }, "network": "ws", "wsSettings": { "path": "/vmess" } },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] } },
    { "tag": "trojan-ws", "listen": "127.0.0.1", "port": 10003, "protocol": "trojan",
      "settings": { "clients": [] },
      "streamSettings": { "sockopt": { "trustedXForwardedFor": ["X-Real-IP"] }, "network": "ws", "wsSettings": { "path": "/trojan" } },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] } },
    { "tag": "vless-grpc", "listen": "127.0.0.1", "port": 10011, "protocol": "vless",
      "settings": { "clients": [], "decryption": "none" },
      "streamSettings": { "sockopt": { "trustedXForwardedFor": ["X-Real-IP"] }, "network": "grpc", "grpcSettings": { "serviceName": "vless-grpc" } },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] } },
    { "tag": "vmess-grpc", "listen": "127.0.0.1", "port": 10012, "protocol": "vmess",
      "settings": { "clients": [] },
      "streamSettings": { "sockopt": { "trustedXForwardedFor": ["X-Real-IP"] }, "network": "grpc", "grpcSettings": { "serviceName": "vmess-grpc" } },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] } },
    { "tag": "trojan-grpc", "listen": "127.0.0.1", "port": 10013, "protocol": "trojan",
      "settings": { "clients": [] },
      "streamSettings": { "sockopt": { "trustedXForwardedFor": ["X-Real-IP"] }, "network": "grpc", "grpcSettings": { "serviceName": "trojan-grpc" } },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] } }
  ],
  "outbounds": [
    { "protocol": "freedom", "tag": "direct" },
    { "protocol": "blackhole", "tag": "block" }
  ],
  "routing": {
    "rules": [
      { "type": "field", "inboundTag": ["api"], "outboundTag": "api" },
      { "type": "field", "ip": ["geoip:private"], "outboundTag": "block" },
      { "type": "field", "protocol": ["bittorrent"], "outboundTag": "block" }
    ]
  }
}
JSON
}

# ---------- nginx ----------
write_nginx() {
  mkdir -p "$ETC"
  local v6_80="" v6_443="" h2="http2" h2on="" ngv
  # nginx >= 1.25.1: "listen ... http2" deprecated, pakai direktif "http2 on;"
  ngv=$(nginx -v 2>&1 | sed -n 's|.*/\([0-9][0-9.]*\).*|\1|p')
  if [ -n "$ngv" ] && [ "$(printf '%s\n1.25.1\n' "$ngv" | sort -V | head -1)" = "1.25.1" ]; then
    h2=""; h2on="http2 on;"
  fi
  if [ -f /proc/net/if_inet6 ]; then
    v6_80="listen [::]:80 default_server;"
    v6_443="listen [::]:443 ssl $h2 default_server;"
  fi

  : > "$ETC/locations.conf"
  local p port
  for p in vless:10001 vmess:10002 trojan:10003; do
    port=${p#*:}
    cat >> "$ETC/locations.conf" <<LOC
location /${p%%:*} {
    proxy_pass http://127.0.0.1:$port;
    proxy_http_version 1.1;
    proxy_set_header Upgrade \$http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host \$host;
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_set_header X-Forwarded-For \$remote_addr;
    proxy_read_timeout 86400s;
    proxy_send_timeout 86400s;
}
LOC
  done

  cat >> "$ETC/locations.conf" <<LOC
location = /ssh-ws {
    proxy_pass http://127.0.0.1:10022;
    proxy_http_version 1.1;
    proxy_set_header Upgrade websocket;
    proxy_set_header Connection "upgrade";
    proxy_set_header Host \$host;
    proxy_set_header X-Real-IP \$remote_addr;
    proxy_buffering off;
    proxy_read_timeout 86400s;
    proxy_send_timeout 86400s;
}
LOC

  : > "$ETC/grpc.conf"
  for p in vless-grpc:10011 vmess-grpc:10012 trojan-grpc:10013; do
    port=${p#*:}
    cat >> "$ETC/grpc.conf" <<LOC
location ^~ /${p%%:*} {
    if (\$request_method != "POST") { return 404; }
    client_body_buffer_size 1m;
    client_max_body_size 0;
    client_body_timeout 1h;
    grpc_read_timeout 1h;
    grpc_send_timeout 1h;
    grpc_set_header X-Real-IP \$remote_addr;
    grpc_set_header X-Forwarded-For \$remote_addr;
    grpc_pass grpc://127.0.0.1:$port;
}
LOC
  done

  cat > "$ETC/realip.conf" <<'RIP'
# IP klien asli bila domain diproxy Cloudflare (hanya dipercaya dari IP Cloudflare;
# daftar per cloudflare.com/ips, update 28 Sep 2023). Koneksi langsung tidak terpengaruh.
set_real_ip_from 103.21.244.0/22;
set_real_ip_from 103.22.200.0/22;
set_real_ip_from 103.31.4.0/22;
set_real_ip_from 104.16.0.0/13;
set_real_ip_from 104.24.0.0/14;
set_real_ip_from 108.162.192.0/18;
set_real_ip_from 131.0.72.0/22;
set_real_ip_from 141.101.64.0/18;
set_real_ip_from 162.158.0.0/15;
set_real_ip_from 172.64.0.0/13;
set_real_ip_from 173.245.48.0/20;
set_real_ip_from 188.114.96.0/20;
set_real_ip_from 190.93.240.0/20;
set_real_ip_from 197.234.240.0/22;
set_real_ip_from 198.41.128.0/17;
set_real_ip_from 2400:cb00::/32;
set_real_ip_from 2606:4700::/32;
set_real_ip_from 2803:f800::/32;
set_real_ip_from 2405:b500::/32;
set_real_ip_from 2405:8100::/32;
set_real_ip_from 2a06:98c0::/29;
set_real_ip_from 2c0f:f248::/32;
real_ip_header CF-Connecting-IP;
RIP

  rm -f /etc/nginx/sites-enabled/default /etc/nginx/conf.d/default.conf
  cat > "$NGX_CONF" <<CONF
server {
    listen 80 default_server;
    $v6_80
    server_name _;
    include $ETC/realip.conf;
    include $ETC/locations.conf;
    location / { if (\$http_upgrade ~* websocket) { rewrite ^ /ssh-ws last; } default_type text/plain; return 404 "not found\n"; }
}
server {
    listen 443 ssl $h2 default_server;
    $v6_443
    $h2on
    server_name _;
    ssl_certificate $CERT_DIR/fullchain.pem;
    ssl_certificate_key $CERT_DIR/key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:10m;
    include $ETC/realip.conf;
    include $ETC/locations.conf;
    include $ETC/grpc.conf;
    location / { if (\$http_upgrade ~* websocket) { rewrite ^ /ssh-ws last; } default_type text/plain; return 404 "not found\n"; }
}
CONF
  nginx -t >/dev/null 2>&1 || { nginx -t; return 1; }
  systemctl enable nginx >/dev/null 2>&1
  systemctl restart nginx
}

# ---------- sertifikat TLS (Let's Encrypt via acme.sh) ----------
# Lepas domain lama dari daftar pembaruan acme.sh. Tanpa ini, saat sertifikat domain
# lama diperbarui otomatis, hasilnya menimpa sertifikat domain baru di folder yang sama.
drop_old_cert() { # lama baru
  if [ -n "$1" ] && [ "$1" != "$2" ] && [ -x "$ACME" ]; then
    "$ACME" --remove -d "$1" --ecc >/dev/null 2>&1
  fi
  return 0
}

issue_cert() {
  local d=$1 other rc
  if [ ! -x "$ACME" ]; then
    msg "Memasang acme.sh..."
    curl -fsSL https://get.acme.sh 2>>"$LOG" | sh >>"$LOG" 2>&1
    [ -x "$ACME" ] || { warn "Gagal memasang acme.sh"; return 1; }
  fi
  "$ACME" --set-default-ca --server letsencrypt >/dev/null 2>&1
  other=$(ss -ltnpH 'sport = :80' 2>/dev/null | grep -v '"nginx"' || true)
  if [ -n "$other" ]; then
    warn "Port 80 dipakai program lain:"; echo "$other"; return 1
  fi
  mkdir -p "$CERT_DIR"
  msg "Meminta sertifikat untuk $d..."
  "$ACME" --issue -d "$d" --standalone --keylength ec-384 \
        --pre-hook "systemctl stop nginx" --post-hook "systemctl start nginx"
  rc=$?
  # rc 2 = sertifikat masih valid, acme.sh melewati penerbitan ulang (aman)
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 2 ]; then
    systemctl start nginx 2>/dev/null || true
    warn "Gagal menerbitkan sertifikat. Pastikan domain mengarah ke IP VPS (Cloudflare: mode DNS only)."
    return 1
  fi
  "$ACME" --install-cert -d "$d" --ecc \
    --fullchain-file "$CERT_DIR/fullchain.pem" --key-file "$CERT_DIR/key.pem" \
    --reloadcmd "systemctl reload nginx 2>/dev/null || systemctl restart nginx 2>/dev/null || true" || return 1
  chmod 600 "$CERT_DIR/key.pem"
  return 0
}

# ---------- database akun & sinkron ke Xray ----------
db_init() { mkdir -p "$ETC"; chmod 700 "$ETC"; [ -s "$DB" ] || echo '[]' > "$DB"; chmod 600 "$DB"; }

rebuild() {
  # nama sementara harus berakhiran .json, kalau tidak Xray gagal mengenali formatnya
  local tmp="${XCONF%.json}.new.json" out
  jq --slurpfile u "$DB" '
    def cl(p): [ $u[0][] | select(.proto==p and ((.qblocked // false) | not) and ((.locked_until // 0) == 0))
        | (.proto + "-" + .user) as $e
        | if   p=="trojan" then {password:.id, email:$e}
          elif p=="vmess"  then {id:.id, email:$e, alterId:0}
          else                  {id:.id, email:$e} end ];
    .inbounds |= map(
      if   (.tag|startswith("vless"))  then .settings.clients = cl("vless")
      elif (.tag|startswith("vmess"))  then .settings.clients = cl("vmess")
      elif (.tag|startswith("trojan")) then .settings.clients = cl("trojan")
      else . end)' "$BASE" > "$tmp" || { rm -f "$tmp"; warn "Gagal menyusun config (jq)."; return 1; }
  if ! out=$(xray run -test -format json -config "$tmp" 2>&1); then
    rm -f "$tmp"; warn "Config Xray tidak valid, perubahan dibatalkan."
    echo "$out" | grep -v '\[Warning\]' | tail -n 10 >&2
    return 1
  fi
  mv "$tmp" "$XCONF"; chmod 644 "$XCONF"
  fix_xray_log
  systemctl restart xray
}

# tes konfigurasi dijalankan sebagai root dan bisa membuat error.log milik root;
# kembalikan kepemilikannya ke user layanan Xray agar layanan bisa menulis log
fix_xray_log() {
  local xu
  xu=$(systemctl show -p User --value xray 2>/dev/null)
  mkdir -p /var/log/xray
  [ -n "$xu" ] && chown -R "$xu": /var/log/xray 2>/dev/null
  return 0
}

user_exists() { jq -e --arg p "$1" --arg u "$2" 'any(.[]; .proto==$p and .user==$u)' "$DB" >/dev/null; }

_add_user() { # proto user detik [id] [limit_ip] [kuota_gb] -> mencetak "id exp"
  local proto=$1 user=$2 secs=$3 id exp ipl=${5:-0} q=${6:-0}
  id=${4:-$(cat /proc/sys/kernel/random/uuid)}
  exp=$(( $(date +%s) + secs ))
  jq --arg p "$proto" --arg u "$user" --arg i "$id" --argjson e "$exp" \
     --argjson ip "$ipl" --argjson q "$q" \
     '. += [{proto:$p, user:$u, id:$i, exp:$e, ip:$ip, quota:$q, used:0}]' "$DB" > "$DB.tmp" && mv "$DB.tmp" "$DB"
  rebuild >&2
  echo "$id $exp"
}

_del_user() { # proto user
  jq --arg p "$1" --arg u "$2" 'map(select((.proto==$p and .user==$u) | not))' "$DB" > "$DB.tmp" && mv "$DB.tmp" "$DB"
  rebuild
}

_renew_user() { # proto user detik
  jq --arg p "$1" --arg u "$2" --argjson s "$3" --argjson n "$(date +%s)" \
     'map(if .proto==$p and .user==$u then .exp = ((if .exp>$n then .exp else $n end) + $s) else . end)' \
     "$DB" > "$DB.tmp" && mv "$DB.tmp" "$DB"
  rebuild
}

_expire_cleanup() {
  local now n
  now=$(date +%s)
  n=$(jq --argjson n "$now" '[.[] | select(.exp<=$n)] | length' "$DB")
  if [ "${n:-0}" -gt 0 ]; then
    jq --argjson n "$now" 'map(select(.exp>$n))' "$DB" > "$DB.tmp" && mv "$DB.tmp" "$DB"
    rebuild
  fi
}

# ---------- tampilan akun & link ----------
_set_limits() { # proto user limit_ip kuota_gb
  jq --arg p "$1" --arg u "$2" --argjson ip "$3" --argjson q "$4" \
     'map(if .proto==$p and .user==$u
          then (.ip = $ip | .quota = $q | .locked_until = 0 | .qblocked = (($q > 0) and ((.used // 0) >= ($q * 1073741824))))
          else . end)' "$DB" > "$DB.tmp" && mv "$DB.tmp" "$DB"
  rebuild
}

_reset_usage() { # proto user
  jq --arg p "$1" --arg u "$2" \
     'map(if .proto==$p and .user==$u then (.used = 0 | .qblocked = false | .locked_until = 0) else . end)' \
     "$DB" > "$DB.tmp" && mv "$DB.tmp" "$DB"
  rebuild
}

# Baca pemakaian dari Xray stats API, blokir kuota habis, kunci IP berlebih
iplock_on() { [ "$(cat "$IPLOCK_FILE" 2>/dev/null)" = on ]; }

_enforce_limits() {
  local sf rc lock=0
  iplock_on && lock=1
  if [ -f "$ACCESS_LOG" ] && [ "$(stat -c %s "$ACCESS_LOG" 2>/dev/null || echo 0)" -gt 52428800 ]; then
    : > "$ACCESS_LOG"
  fi
  sf=$(mktemp)
  xray api statsquery --server="$STATS_SERVER" -pattern "user>>>" -reset > "$sf" 2>/dev/null || : > "$sf"
  rc=$(python3 "$TKPY" enforce "$DB" "$sf" "$ACCESS_LOG" "$lock" 2>/dev/null)
  rm -f "$sf"
  [ "$rc" = 1 ] && rebuild
  return 0
}

# "email ip" untuk koneksi baru dalam N detik terakhir
online_pairs() { [ -r "$ACCESS_LOG" ] && python3 "$TKPY" online "$ACCESS_LOG" "${1:-180}"; return 0; }

id_exists() { jq -e --arg p "$1" --arg i "$2" 'any(.[]; .proto==$p and .id==$i)' "$DB" >/dev/null 2>&1; }

# byte -> teks (KB/MB/GB)
hb() { awk -v b="${1:-0}" 'BEGIN{split("B KB MB GB TB",a," "); i=1; while(b>=1024&&i<5){b/=1024;i++}; f=(i==1?"%d %s":"%.2f %s"); printf f, b, a[i]}'; }


add_user()       { locked _add_user "$@"; }
del_user()       { locked _del_user "$@"; }
renew_user()     { locked _renew_user "$@"; }
expire_cleanup() { locked _expire_cleanup "$@"; }
set_limits()     { locked _set_limits "$@"; }
reset_usage()    { locked _reset_usage "$@"; }
enforce_limits() {
  [ -s "$DB" ] || return 0
  systemctl is-active --quiet xray || return 0
  locked _enforce_limits
}

vmess_link() { # domain id ps port net path tls type
  jq -nc --arg add "$1" --arg id "$2" --arg ps "$3" --arg port "$4" --arg net "$5" \
         --arg path "$6" --arg tls "$7" --arg type "$8" \
    '{v:"2",ps:$ps,add:$add,port:$port,id:$id,aid:"0",scy:"auto",net:$net,type:$type,host:$add,path:$path,tls:$tls,sni:$add}' \
    | base64 -w0 | sed 's|^|vmess://|'
  echo
}

show_account() { # proto user id exp
  local proto=$1 user=$2 id=$3 exp=$4 d up=${1^^} L ltls lnon lgrpc
  L="————————————————————————————————————"
  d=$(cat "$DOMAIN_FILE" 2>/dev/null)
  local lip=0 lq=0 lu=0 ltxt qtxt
  read -r lip lq lu < <(jq -r --arg p "$proto" --arg u "$user" '.[] | select(.proto==$p and .user==$u) | [(.ip // 0), (.quota // 0), (.used // 0)] | @tsv' "$DB" 2>/dev/null)
  if [ "${lip:-0}" -gt 0 ] 2>/dev/null; then ltxt="$lip IP"; iplock_on || ltxt="$ltxt (tanpa kunci otomatis)"; else ltxt="Unlimited"; fi
  if awk -v q="${lq:-0}" 'BEGIN{exit !(q>0)}'; then qtxt="$lq GB (terpakai $(hb "${lu:-0}"))"; else qtxt="Unlimited (terpakai $(hb "${lu:-0}"))"; fi
  case "$proto" in
    vless)
      ltls="vless://$id@$d:443?encryption=none&security=tls&sni=$d&type=ws&host=$d&path=%2Fvless#$user"
      lnon="vless://$id@$d:80?encryption=none&security=none&type=ws&host=$d&path=%2Fvless#$user-ntls"
      lgrpc="vless://$id@$d:443?encryption=none&security=tls&sni=$d&type=grpc&serviceName=vless-grpc&mode=gun#$user-grpc" ;;
    vmess)
      ltls=$(vmess_link "$d" "$id" "$user" 443 ws /vmess tls none)
      lnon=$(vmess_link "$d" "$id" "$user-ntls" 80 ws /vmess "" none)
      lgrpc=$(vmess_link "$d" "$id" "$user-grpc" 443 grpc vmess-grpc tls gun) ;;
    trojan)
      ltls="trojan://$id@$d:443?security=tls&sni=$d&type=ws&host=$d&path=%2Ftrojan#$user"
      lnon=""
      lgrpc="trojan://$id@$d:443?security=tls&sni=$d&type=grpc&serviceName=trojan-grpc&mode=gun#$user-grpc" ;;
  esac
  echo "$L"; printf '%*s%s\n' 15 '' "$up"; echo "$L"
  printf '%-15s: %s\n' "Remarks" "$user" "CITY" "$(info_get city)" "ISP" "$(info_get isp)" "Domain" "$d"
  printf '%-15s: %s\n' "Port TLS" "443"
  [ "$proto" != trojan ] && printf '%-15s: %s\n' "Port none TLS" "80"
  if [ "$proto" = trojan ]; then printf '%-15s: %s\n' "Password" "$id"; else printf '%-15s: %s\n' "id" "$id"; fi
  [ "$proto" = vmess ] && printf '%-15s: %s\n' "alterId" "0" "Security" "auto"
  printf '%-15s: %s\n' "network" "ws / grpc" "path ws" "/$proto" "serviceName" "$proto-grpc" "Expired On" "$(fmt_date "$exp")" "Limit IP" "$ltxt" "Kuota" "$qtxt"
  echo "$L"; printf '%*s%s\n' 12 '' "$up WS TLS"; echo "$L"; echo "$ltls"
  if [ -n "$lnon" ]; then
    echo "$L"; printf '%*s%s\n' 11 '' "$up WS NO TLS"; echo "$L"; echo "$lnon"
  fi
  echo "$L"; printf '%*s%s\n' 13 '' "$up GRPC"; echo "$L"; echo "$lgrpc"
  echo "$L"
}

. "/usr/local/lib/$NAME/ssh.sh"
__TUNNELKU_COMMON__
  cat > /usr/local/lib/tunnelku/tk.py <<'__TUNNELKU_TKPY__'
#!/usr/bin/env python3
# tunnelku - penegakan limit IP & kuota, serta daftar user online
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timedelta

WINDOW = 180      # detik: jendela deteksi IP / "online"
LOCK_SECS = 900   # lama akun dikunci jika melebihi limit IP
GRACE = 150       # SSH: lama pelanggaran limit IP sebelum dikunci
GB = 1073741824
LINE = re.compile(
    r'^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)\S* from (?:(?:tcp|udp):)?(\S+) accepted .*?email: (\S+)')


# Daftar IP Cloudflare (cloudflare.com/ips, per update 28 Sep 2023).
# Jika domain diproxy Cloudflare, Xray hanya melihat IP Cloudflare, bukan IP klien.
CF_NETS = [ipaddress.ip_network(n) for n in (
    '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '104.16.0.0/13',
    '104.24.0.0/14', '108.162.192.0/18', '131.0.72.0/22', '141.101.64.0/18',
    '162.158.0.0/15', '172.64.0.0/13', '173.245.48.0/20', '188.114.96.0/20',
    '190.93.240.0/20', '197.234.240.0/22', '198.41.128.0/17',
    '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32',
    '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32')]


def is_cf(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a.version == n.version and a in n for n in CF_NETS)


def ip_of(addr):
    m = re.match(r'^\[(.*)\]:\d+$', addr)
    if m:
        return m.group(1)
    if addr.count(':') == 1:
        return addr.split(':')[0]
    return addr


def online(log, window=WINDOW, skip_cf=False):
    """{email: set(ip)} untuk koneksi baru dalam `window` detik terakhir.
    skip_cf=True: abaikan IP Cloudflare (bukan IP klien sebenarnya)."""
    out = {}
    try:
        size = os.path.getsize(log)
        with open(log, 'rb') as f:
            if size > 8 * 1024 * 1024:
                f.seek(size - 8 * 1024 * 1024)
            data = f.read().decode('utf-8', 'replace')
    except OSError:
        return out
    cutoff = (datetime.now() - timedelta(seconds=window)).strftime('%Y/%m/%d %H:%M:%S')
    for line in data.splitlines():
        m = LINE.match(line)
        if not m or m.group(1) < cutoff:
            continue
        ip = ip_of(m.group(2))
        if skip_cf and is_cf(ip):
            continue
        out.setdefault(m.group(3), set()).add(ip)
    return out


def load(path):
    try:
        with open(path) as f:
            d = json.load(f)
        return d if isinstance(d, list) else None
    except (OSError, ValueError):
        return None


def save(path, db):
    tmp = path + '.tmp'
    with open(tmp, 'w') as f:
        json.dump(db, f)
    try:
        os.chmod(tmp, os.stat(path).st_mode & 0o777)
    except OSError:
        pass
    os.replace(tmp, path)


def key(u):
    return u['proto'] + '-' + u['user']


def blocked(u):
    return bool(u.get('qblocked')) or (u.get('locked_until') or 0) > 0


def traffic(stats_path):
    """Hasil `xray api statsquery` -> {email: total byte}."""
    try:
        with open(stats_path) as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    tot = {}
    for s in data.get('stat') or []:
        p = (s.get('name') or '').split('>>>')
        if len(p) == 4 and p[0] == 'user' and p[2] == 'traffic' and p[3] in ('uplink', 'downlink'):
            try:
                tot[p[1]] = tot.get(p[1], 0) + int(s.get('value') or 0)
            except (TypeError, ValueError):
                pass
    return tot


def enforce(db_path, stats_path, log, lock=True):
    """Tambah pemakaian, blokir kuota habis, kunci IP berlebih (jika lock=True).
    lock=False membuka semua kunci IP yang masih terpasang. -> 1 jika config perlu dibangun ulang."""
    db = load(db_path)
    if db is None:
        return 0
    before = [blocked(u) for u in db]
    now = int(time.time())
    use = traffic(stats_path)
    on = online(log, skip_cf=True)
    for u in db:
        u['used'] = int(u.get('used') or 0) + use.get(key(u), 0)
        if not lock or 0 < (u.get('locked_until') or 0) <= now:
            u['locked_until'] = 0
        q = float(u.get('quota') or 0)
        if q > 0 and u['used'] >= q * GB:
            u['qblocked'] = True
        lim = int(u.get('ip') or 0)
        if lock and lim > 0 and not (u.get('locked_until') or 0) and len(on.get(key(u), ())) > lim:
            u['locked_until'] = now + LOCK_SECS
    save(db_path, db)
    return int([blocked(u) for u in db] != before)


def ssh_logins(since):
    """[(waktu, port, user)] dari log sshd."""
    try:
        out = subprocess.run(
            ['journalctl', '-q', '--no-pager', '-o', 'short-unix', '-t', 'sshd', '-t', 'sshd-session',
             '--since', '@%d' % since], capture_output=True, text=True, errors='replace', timeout=30).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    res = []
    for line in out.splitlines():
        m = re.match(r'^(\d+)\.\d+ .*?: Accepted \S+ for (\S+) from (?:127\.0\.0\.1|::1) port (\d+) ', line)
        if m:
            res.append((int(m.group(1)), int(m.group(3)), m.group(2)))
    return res


def read_dict(path):
    try:
        with open(path) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def ssh_account(db_path, state_path, acct_path, lock):
    """Tambah pemakaian, tandai kuota habis, kunci akun yang melebihi limit IP."""
    db = load(db_path)
    if db is None:
        return
    state, acct = read_dict(state_path), read_dict(acct_path)
    now = int(time.time())
    new = [c for k, c in state.items() if k not in acct]
    logins = ssh_logins(min(c['start'] for c in new) - 5) if new else []
    users = {u['user']: u for u in db}
    ips, keep = {}, {}
    for k, c in state.items():
        a = acct.get(k)
        if a is None:
            # port bisa dipakai ulang: cocokkan juga waktunya
            hit = [x for x in logins if x[1] == c['port'] and c['start'] - 2 <= x[0] <= c['start'] + 150]
            if not hit:
                continue
            a = {'user': min(hit)[2], 'counted': 0}
        u = users.get(a['user'])
        if u is None:
            continue
        u['used'] = int(u.get('used') or 0) + max(c['bytes'] - a['counted'], 0)
        a['counted'] = c['bytes']
        keep[k] = a
        if not c['end']:
            ips.setdefault(a['user'], set()).add(c['ip'])
    for u in db:
        if not lock or 0 < (u.get('locked_until') or 0) <= now:
            u['locked_until'] = 0
        q = float(u.get('quota') or 0)
        u['qblocked'] = q > 0 and int(u.get('used') or 0) >= q * GB
        lim = int(u.get('ip') or 0)
        over = lock and lim > 0 and len(ips.get(u['user'], ())) > lim
        # harus melebihi terus-menerus selama GRACE detik (bukan jumlah pemeriksaan),
        # supaya koneksi lama sempat terputus saat user ganti jaringan
        since = int(u.get('over_since') or 0) or now
        u['over_since'] = since if over else 0
        if over and now - since >= GRACE:
            u['locked_until'], u['over_since'] = now + LOCK_SECS, 0
    save(db_path, db)
    save(acct_path, keep)


def ssh_online(state_path, acct_path):
    state, acct = read_dict(state_path), read_dict(acct_path)
    for k, c in state.items():
        if k in acct and not c['end']:
            print(acct[k]['user'], c['ip'])


if __name__ == '__main__':
    cmd = sys.argv[1] if len(sys.argv) > 1 else ''
    if cmd == 'sshacct' and len(sys.argv) >= 6:
        ssh_account(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5] != '0')
        sys.exit(0)
    if cmd == 'sshonline' and len(sys.argv) >= 4:
        ssh_online(sys.argv[2], sys.argv[3])
        sys.exit(0)
    if cmd == 'enforce' and len(sys.argv) >= 5:
        print(enforce(sys.argv[2], sys.argv[3], sys.argv[4], lock=(len(sys.argv) < 6 or sys.argv[5] != '0')))
    elif cmd == 'online' and len(sys.argv) >= 3:
        win = int(sys.argv[3]) if len(sys.argv) > 3 else WINDOW
        for e, ips in sorted(online(sys.argv[2], win).items()):
            for ip in sorted(ips):
                print(e, ip, 'cf' if is_cf(ip) else '-')
    else:
        sys.exit(2)
__TUNNELKU_TKPY__
  cat > /usr/local/lib/tunnelku/wsssh.py <<'__TUNNELKU_WSSSH__'
#!/usr/bin/env python3
# tunnelku - jembatan HTTP Upgrade (websocket) -> SSH lokal
# port 10022: websocket (dari nginx), port 10023: TCP polos (dari SlowDNS)
import asyncio
import json
import os
import sys
import time

WS_PORT, RAW_PORT = 10022, 10023
SSH_PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 22
STATE = os.environ.get('TK_STATE', '/run/tunnelku-wsssh/state.json')
KEEP = 900  # detik: data koneksi yang sudah tutup disimpan untuk dihitung
REPLY = b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'
RUN = '%d-%d' % (time.time(), os.getpid())
conns, seq = {}, 0


async def pipe(r, w, c):
    try:
        while True:
            data = await r.read(65536)
            if not data:
                break
            c['bytes'] += len(data)
            w.write(data)
            await w.drain()
    except OSError:
        pass
    finally:
        w.close()


async def relay(cr, cw, ip, reply):
    global seq
    try:
        sr, sw = await asyncio.open_connection('127.0.0.1', SSH_PORT)
        cw.write(reply)
        await cw.drain()
    except OSError:
        cw.close()
        return
    seq += 1
    c = {'port': sw.get_extra_info('sockname')[1], 'ip': ip,
         'start': int(time.time()), 'end': 0, 'bytes': 0}
    conns['%s-%d' % (RUN, seq)] = c
    try:
        await asyncio.gather(pipe(cr, sw, c), pipe(sr, cw, c))
    finally:
        c['end'] = int(time.time())


async def handle_ws(cr, cw):
    try:
        head = await asyncio.wait_for(cr.readuntil(b'\r\n\r\n'), 15)
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
        cw.close()
        return
    ip = '-'
    for line in head.decode('latin-1').split('\r\n'):
        k, _, v = line.partition(':')
        if k.strip().lower() == 'x-real-ip':
            ip = v.strip()[:45]
    await relay(cr, cw, ip, REPLY)


async def handle_raw(cr, cw):
    await relay(cr, cw, 'slowdns', b'')


def flush():
    now = time.time()
    for k in [k for k, c in conns.items() if c['end'] and now - c['end'] > KEEP]:
        del conns[k]
    try:
        with open(STATE + '.tmp', 'w') as f:
            json.dump(conns, f)
        os.replace(STATE + '.tmp', STATE)
    except OSError as e:
        print('gagal menulis state:', e, file=sys.stderr)


async def main():
    await asyncio.start_server(handle_ws, '127.0.0.1', WS_PORT)
    await asyncio.start_server(handle_raw, '127.0.0.1', RAW_PORT)
    while True:
        flush()
        await asyncio.sleep(2)


asyncio.run(main())
__TUNNELKU_WSSSH__
  cat > /usr/local/lib/tunnelku/udpgw.py <<'__TUNNELKU_UDPGW__'
#!/usr/bin/env python3
# UDPGW (protokol badvpn) untuk akun SSH, hanya di 127.0.0.1:7300
import asyncio, ipaddress, socket, struct

KEEPALIVE, REBIND, DNS, IPV6 = 0x01, 0x02, 0x04, 0x08
MAX_CONN, IDLE = 256, 120

def boleh(ip):
    # alamat lokal/privat VPS tidak boleh dijangkau akun SSH
    a = ipaddress.ip_address(ip)
    a = getattr(a, 'ipv4_mapped', None) or a
    return a.is_global and not a.is_multicast

def dns_server():
    try:
        for line in open('/etc/resolv.conf'):
            f = line.split()
            if len(f) > 1 and f[0] == 'nameserver':
                return f[1]
    except OSError:
        pass
    return '1.1.1.1'

class Sesi(asyncio.DatagramProtocol):
    def __init__(self, writer, head):
        self.writer, self.head, self.tr, self.last = writer, head, None, 0

    def connection_made(self, tr):
        self.tr = tr

    def datagram_received(self, data, addr):
        self.last = asyncio.get_running_loop().time()
        pkt = self.head + data
        if len(pkt) <= 65535 and self.writer.transport.get_write_buffer_size() < 1 << 20:
            self.writer.write(struct.pack('<H', len(pkt)) + pkt)

async def layani(reader, writer):
    loop, sesi = asyncio.get_running_loop(), {}
    try:
        while True:
            n = struct.unpack('<H', await reader.readexactly(2))[0]
            pkt = await reader.readexactly(n)
            if n < 3 or pkt[0] & KEEPALIVE:
                continue
            flags, cid = pkt[0], pkt[1:3]
            v6 = bool(flags & IPV6)
            alen = 16 if v6 else 4
            end = 3 + alen + 2
            if n < end:
                continue
            fam = socket.AF_INET6 if v6 else socket.AF_INET
            ip = socket.inet_ntop(fam, pkt[3:3 + alen])
            port = struct.unpack('!H', pkt[3 + alen:end])[0]
            if flags & DNS:
                tujuan = (dns_server(), 53)
            elif port and boleh(ip):
                tujuan = (ip, port)
            else:
                continue
            key = (cid, flags & (IPV6 | DNS), pkt[3:end])
            s = sesi.get(key)
            if s is None or flags & REBIND:
                if s:
                    s.tr.close()
                    del sesi[key]
                if len(sesi) >= MAX_CONN:
                    lama = min(sesi, key=lambda k: sesi[k].last)
                    sesi.pop(lama).tr.close()
                head = bytes([flags & IPV6]) + cid + pkt[3:end]
                try:
                    _, s = await loop.create_datagram_endpoint(
                        lambda: Sesi(writer, head), remote_addr=tujuan)
                except OSError:
                    continue
                sesi[key] = s
            s.last = loop.time()
            s.tr.sendto(pkt[end:])
            for k in [k for k, v in sesi.items() if s.last - v.last > IDLE]:
                sesi.pop(k).tr.close()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        for v in sesi.values():
            v.tr.close()
        writer.close()

async def main():
    server = await asyncio.start_server(layani, '127.0.0.1', 7300)
    async with server:
        await server.serve_forever()

if __name__ == '__main__':
    asyncio.run(main())
__TUNNELKU_UDPGW__
  cat > /usr/local/lib/tunnelku/ssh.sh <<'__TUNNELKU_SSH__'
#!/bin/bash
# tunnelku - akun SSH WebSocket
SSH_DB="$ETC/ssh.json"
SSH_GROUP="tunnelku-ssh"
SSHD_DROP="/etc/ssh/sshd_config.d/00-tunnelku.conf"
SSH_UNIT="/etc/systemd/system/tunnelku-wsssh.service"
FW_UNIT="/etc/systemd/system/tunnelku-sshfw.service"
UDP_UNIT="/etc/systemd/system/tunnelku-udpgw.service"

SSH_STATE="/run/tunnelku-wsssh/state.json"
SSH_ACCT="$ETC/ssh-acct.json"

ssh_db_init() { [ -s "$SSH_DB" ] || echo '[]' > "$SSH_DB"; chmod 600 "$SSH_DB"; }

# akun tunnel tidak boleh mengakses layanan lokal VPS (kecuali DNS)
ssh_fw() {
  local c
  for c in iptables ip6tables; do
    command -v "$c" >/dev/null || continue
    local rule=(OUTPUT -o lo -m owner --gid-owner "$SSH_GROUP" -m conntrack --ctstate NEW -p tcp ! --dport 53 -j REJECT)
    "$c" -C "${rule[@]}" 2>/dev/null || "$c" -I "${rule[@]}"
  done
  # pengecualian UDPGW: harus berada di atas aturan REJECT
  local udp=(OUTPUT -o lo -d 127.0.0.1 -p tcp --dport 7300 -m owner --gid-owner "$SSH_GROUP" -j ACCEPT)
  iptables -D "${udp[@]}" 2>/dev/null
  iptables -I "${udp[@]}"
}

setup_sshws() {
  local port
  getent group "$SSH_GROUP" >/dev/null || groupadd "$SSH_GROUP" || return 1
  mkdir -p /run/sshd /etc/ssh/sshd_config.d
  [ -f "$ETC/ssh-banner" ] || : > "$ETC/ssh-banner"
  chmod 644 "$ETC/ssh-banner"
  grep -qE '^\s*Include\s+/etc/ssh/sshd_config.d/' /etc/ssh/sshd_config \
    || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
  cat > "$SSHD_DROP" <<CONF
Match Group $SSH_GROUP Address *,!127.0.0.1,!::1
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    PubkeyAuthentication no

Match Group $SSH_GROUP
    ClientAliveInterval 30
    ClientAliveCountMax 3
    Banner $ETC/ssh-banner
    PasswordAuthentication yes
    AllowTcpForwarding local
    AllowStreamLocalForwarding no
    AllowAgentForwarding no
    X11Forwarding no
    PermitTunnel no
    PermitTTY no
    ForceCommand /bin/false
CONF
  # semua koneksi websocket terlihat dari 127.0.0.1: jangan sampai ikut kena penalti
  if sshd -T 2>/dev/null | grep -qi '^persourcepenaltyexemptlist'; then
    sed -i '1i PerSourcePenaltyExemptList 127.0.0.1' "$SSHD_DROP"
  fi
  sshd -t || { rm -f "$SSHD_DROP"; warn "Konfigurasi sshd tidak valid."; return 1; }
  systemctl reload ssh 2>/dev/null || systemctl restart ssh || return 1
  port=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}')

  cat > "$SSH_UNIT" <<UNIT
[Unit]
Description=tunnelku SSH websocket
After=network.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/$NAME/wsssh.py ${port:-22}
DynamicUser=yes
RuntimeDirectory=tunnelku-wsssh
Restart=always
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
  cat > "$FW_UNIT" <<UNIT
[Unit]
Description=tunnelku pembatas akun SSH
After=network-pre.target ufw.service netfilter-persistent.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/bash -c '. /usr/local/lib/$NAME/common.sh; ssh_fw'

[Install]
WantedBy=multi-user.target
UNIT
  cat > "$UDP_UNIT" <<UNIT
[Unit]
Description=tunnelku UDPGW
After=network.target

[Service]
ExecStart=/usr/bin/python3 /usr/local/lib/$NAME/udpgw.py
DynamicUser=yes
Restart=always
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable tunnelku-sshfw tunnelku-wsssh tunnelku-udpgw >/dev/null 2>&1
  systemctl restart tunnelku-sshfw tunnelku-wsssh tunnelku-udpgw || return 1
  # SlowDNS lama masih langsung ke sshd: alihkan lewat jembatan agar ikut dihitung
  if [ -f "$SDNS_UNIT" ]; then
    sed -i -E '/^ExecStart=/s/127\.0\.0\.1:[0-9]+$/127.0.0.1:10023/' "$SDNS_UNIT"
    systemctl daemon-reload
    systemctl try-restart tunnelku-slowdns
  fi
  return 0
}

ssh_sys_add() { # user password
  id "$1" >/dev/null 2>&1 || useradd -M -N -g "$SSH_GROUP" -s /bin/false "$1" || return 1
  echo "$1:$2" | chpasswd
}

# hanya hapus akun sistem yang memang anggota grup tunnelku
ssh_sys_del() {
  [ "$(id -gn "$1" 2>/dev/null)" = "$SSH_GROUP" ] || return 0
  pkill -KILL -u "$1" 2>/dev/null
  userdel "$1"
}

_ssh_add() { # user password detik [limit_ip] [kuota_gb]
  id "$1" >/dev/null 2>&1 && { warn "Nama itu sudah dipakai di sistem."; return 1; }
  ssh_sys_add "$1" "$2" || { ssh_sys_del "$1"; return 1; }
  jq --arg u "$1" --arg p "$2" --argjson e "$(( $(date +%s) + $3 ))" \
     --argjson ip "${4:-0}" --argjson q "${5:-0}" \
     '. += [{user:$u, pass:$p, exp:$e, ip:$ip, quota:$q, used:0}]' "$SSH_DB" > "$SSH_DB.tmp" && mv "$SSH_DB.tmp" "$SSH_DB"
}

_ssh_del() {
  ssh_sys_del "$1"
  jq --arg u "$1" 'map(select(.user!=$u))' "$SSH_DB" > "$SSH_DB.tmp" && mv "$SSH_DB.tmp" "$SSH_DB"
}

_ssh_renew() { # user detik
  jq --arg u "$1" --argjson s "$2" --argjson n "$(date +%s)" \
     'map(if .user==$u then .exp = ((if .exp>$n then .exp else $n end) + $s) else . end)' \
     "$SSH_DB" > "$SSH_DB.tmp" && mv "$SSH_DB.tmp" "$SSH_DB"
}

_ssh_cleanup() {
  local u
  for u in $(jq -r --argjson n "$(date +%s)" '.[] | select(.exp<=$n) | .user' "$SSH_DB"); do _ssh_del "$u"; done
}

# buat ulang akun sistem dari database (dipakai setelah restore)
_ssh_sync() {
  local u p
  while IFS=$'\t' read -r u p; do
    [ -n "$u" ] || continue
    if id "$u" >/dev/null 2>&1 && [ "$(id -gn "$u")" != "$SSH_GROUP" ]; then continue; fi
    ssh_sys_add "$u" "$p"
  done < <(jq -r '.[] | [.user,.pass] | @tsv' "$SSH_DB")
  _ssh_apply
}

# kunci / buka akun sistem sesuai status di database
_ssh_apply() {
  local u b
  while IFS=$'\t' read -r u b; do
    [ "$(id -gn "$u" 2>/dev/null)" = "$SSH_GROUP" ] || continue
    if [ "$b" = true ]; then
      usermod -L "$u"; pkill -KILL -u "$u" 2>/dev/null
    elif [ "$(passwd -S "$u" 2>/dev/null | awk '{print $2}')" = L ]; then
      usermod -U "$u"
    fi
  done < <(jq -r '.[] | [.user, (((.qblocked // false) or ((.locked_until // 0) > 0))|tostring)] | @tsv' "$SSH_DB")
}

_ssh_enforce() {
  local lock=0
  iplock_on && lock=1
  python3 "$TKPY" sshacct "$SSH_DB" "$SSH_STATE" "$SSH_ACCT" "$lock" || return 1
  _ssh_apply
}

_ssh_set_limits() { # user limit_ip kuota_gb
  jq --arg u "$1" --argjson ip "$2" --argjson q "$3" \
     'map(if .user==$u then (.ip = $ip | .quota = $q | .locked_until = 0 | .over_since = 0 | .qblocked = (($q > 0) and ((.used // 0) >= ($q * 1073741824)))) else . end)' \
     "$SSH_DB" > "$SSH_DB.tmp" && mv "$SSH_DB.tmp" "$SSH_DB" && _ssh_apply
}

_ssh_reset_usage() { # user
  jq --arg u "$1" 'map(if .user==$u then (.used = 0 | .qblocked = false | .locked_until = 0 | .over_since = 0) else . end)' \
     "$SSH_DB" > "$SSH_DB.tmp" && mv "$SSH_DB.tmp" "$SSH_DB" && _ssh_apply
}

ssh_add()     { locked _ssh_add "$@"; }
ssh_del()     { locked _ssh_del "$@"; }
ssh_renew()   { locked _ssh_renew "$@"; }
ssh_cleanup() { [ -s "$SSH_DB" ] || return 0; locked _ssh_cleanup; }
ssh_sync()    { [ -s "$SSH_DB" ] || return 0; locked _ssh_sync; }
ssh_enforce() { [ -s "$SSH_DB" ] || return 0; locked _ssh_enforce; }
ssh_set_limits()  { locked _ssh_set_limits "$@"; }
ssh_reset_usage() { locked _ssh_reset_usage "$@"; }

show_ssh() { # user
  local d p e L="————————————————————————————————————"
  d=$(cat "$DOMAIN_FILE" 2>/dev/null)
  IFS=$'\t' read -r p e < <(jq -r --arg u "$1" '.[] | select(.user==$u) | [.pass, (.exp|tostring)] | @tsv' "$SSH_DB")
  echo "$L"; echo "       SSH WEBSOCKET / SLOWDNS"; echo "$L"
  printf '%-15s: %s\n' "Host" "$d" "Username" "$1" "Password" "$p" "Port WS" "80" "Port WS TLS" "443" "SNI" "$d" "Path" "/ssh-ws" "Expired On" "$(fmt_date "$e")"
  if [ -s "$SDNS_DIR/server.pub" ]; then
    printf '%-15s: %s\n' "NS Domain" "$(cat "$SDNS_DIR/ns")" "Public Key" "$(cat "$SDNS_DIR/server.pub")"
  fi
  local lip lq lu
  read -r lip lq lu < <(jq -r --arg u "$1" '.[] | select(.user==$u) | [(.ip // 0), (.quota // 0), (.used // 0)] | @tsv' "$SSH_DB")
  [ "$lip" = 0 ] && lip="Unlimited" || { lip="$lip IP"; iplock_on || lip="$lip (tanpa kunci otomatis)"; }
  [ "$lq" = 0 ] && lq="Unlimited" || lq="$lq GB"
  printf '%-15s: %s\n' "Limit IP" "$lip" "Kuota" "$lq (terpakai $(hb "$lu"))"
  echo "$L"; echo "Payload:"
  echo "GET /ssh-ws HTTP/1.1[crlf]Host: $d[crlf]Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]"
  echo "$L"
}

ssh_trial() {
  local m u p
  read -rp " Durasi trial (menit) [60]: " m; m=${m:-60}
  [[ $m =~ ^[1-9][0-9]*$ ]] || { warn "Durasi tidak valid."; return 1; }
  u="trial$(tr -dc 'a-z0-9' </dev/urandom | head -c 5)"
  p=$(tr -dc 'a-z0-9' </dev/urandom | head -c 8)
  ask_limits 2 1 || return 1
  ssh_add "$u" "$p" $((m*60)) "$LIM_IP" "$LIM_Q" || { warn "Gagal membuat akun."; return 1; }
  clear; show_ssh "$u"
  echo " (akun trial dihapus otomatis maksimal 5 menit setelah kedaluwarsa)"
}

ssh_banner() {
  local f="$ETC/ssh-banner" line text="" y
  echo " Banner sekarang:"; cat "$f" 2>/dev/null; echo
  echo " Ketik/tempel banner baru (boleh HTML). Akhiri dengan baris: END"
  echo " Langsung END = hapus banner."
  while IFS= read -r line; do
    [ "$line" = "END" ] && break
    text+="$line"$'\n'
  done
  read -rp " Simpan? [y/N]: " y
  [[ $y =~ ^[yY]$ ]] || return 0
  printf '%s' "$text" > "$f" && chmod 644 "$f" && ok "Banner disimpan."
}

# ---------- SlowDNS (dnstt) ----------
SDNS_DIR="$ETC/slowdns"
SDNS_BIN="/usr/local/bin/dnstt-server"
SDNS_UNIT="/etc/systemd/system/tunnelku-slowdns.service"
SDNS_PORT=5300

slowdns_fw() { # add | del
  local c ifc
  ifc=$(ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}')
  [ -n "$ifc" ] || return 1
  for c in iptables ip6tables; do
    command -v "$c" >/dev/null || continue
    local in=(INPUT -p udp --dport "$SDNS_PORT" -j ACCEPT)
    local nat=(PREROUTING -i "$ifc" -p udp --dport 53 -j REDIRECT --to-ports "$SDNS_PORT")
    if [ "$1" = add ]; then
      "$c" -C "${in[@]}" 2>/dev/null || "$c" -I "${in[@]}" 2>/dev/null
      "$c" -t nat -C "${nat[@]}" 2>/dev/null || "$c" -t nat -I "${nat[@]}" 2>/dev/null
    else
      "$c" -D "${in[@]}" 2>/dev/null
      "$c" -t nat -D "${nat[@]}" 2>/dev/null
    fi
  done
  # minimal aturan IPv4 harus terpasang
  [ "$1" = del ] || iptables -t nat -C PREROUTING -i "$ifc" -p udp --dport 53 -j REDIRECT --to-ports "$SDNS_PORT"
}

# kompilasi dnstt-server dari sumber resmi, Go diunduh sementara
slowdns_build() {
  [ -x "$SDNS_BIN" ] && return 0
  local arch tmp info file sum rc=1
  case "$(dpkg --print-architecture)" in
    amd64) arch=amd64 ;;
    arm64) arch=arm64 ;;
    *) warn "Arsitektur CPU tidak didukung."; return 1 ;;
  esac
  # pakai /var/tmp: /tmp sering berupa RAM dan terlalu kecil
  tmp=$(mktemp -d /var/tmp/sdns.XXXXXX) || return 1
  info=$(curl -fsSL 'https://go.dev/dl/?mode=json' | jq -r --arg a "$arch" \
    '.[0].files[] | select(.os=="linux" and .arch==$a and .kind=="archive") | "\(.filename) \(.sha256)"')
  read -r file sum <<<"$info"
  if [ -n "$file" ] && curl -fL -o "$tmp/$file" "https://go.dev/dl/$file" \
     && echo "$sum  $tmp/$file" | sha256sum -c - && tar xzf "$tmp/$file" -C "$tmp"; then
    HOME="$tmp" GOPATH="$tmp/gopath" GOCACHE="$tmp/cache" GOBIN="$tmp/bin" CGO_ENABLED=0 \
      "$tmp/go/bin/go" install -modcacherw www.bamsoftware.com/git/dnstt.git/dnstt-server@latest \
      && install -m 755 "$tmp/bin/dnstt-server" "$SDNS_BIN" && rc=0
  fi
  rm -rf "$tmp"
  return $rc
}

slowdns_install() {
  local ns old
  old=$(cat "$SDNS_DIR/ns" 2>/dev/null)
  echo " Isi subdomain NS untuk SlowDNS, contoh: slow.domainkamu.com"
  read -rp " NS domain${old:+ [$old]}: " ns; ns=${ns:-$old}
  valid_domain "$ns" || { warn "Domain tidak valid."; return 1; }
  echo " Memasang SlowDNS, tunggu beberapa menit..."
  slowdns_build || { warn "Gagal membuat dnstt-server."; return 1; }
  mkdir -p "$SDNS_DIR" && chmod 700 "$SDNS_DIR"
  if [ ! -s "$SDNS_DIR/server.key" ] || [ ! -s "$SDNS_DIR/server.pub" ]; then
    "$SDNS_BIN" -gen-key -privkey-file "$SDNS_DIR/server.key" -pubkey-file "$SDNS_DIR/server.pub" || return 1
  fi
  echo "$ns" > "$SDNS_DIR/ns"
  cat > "$SDNS_UNIT" <<UNIT
[Unit]
Description=tunnelku SlowDNS (dnstt)
After=network-online.target ufw.service netfilter-persistent.service
Wants=network-online.target

[Service]
ExecStartPre=/bin/bash -c '. /usr/local/lib/$NAME/common.sh; slowdns_fw add'
ExecStart=$SDNS_BIN -udp :$SDNS_PORT -privkey-file $SDNS_DIR/server.key $ns 127.0.0.1:10023
ExecStopPost=/bin/bash -c '. /usr/local/lib/$NAME/common.sh; slowdns_fw del'
Restart=always
RestartSec=3
NoNewPrivileges=yes
ProtectHome=yes
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable tunnelku-slowdns >/dev/null 2>&1
  systemctl restart tunnelku-slowdns
  sleep 2
  systemctl is-active --quiet tunnelku-slowdns || { warn "Service gagal. Cek: journalctl -u tunnelku-slowdns -n 20"; return 1; }
  ok "SlowDNS aktif."
  slowdns_info
}

slowdns_info() {
  [ -s "$SDNS_DIR/server.pub" ] || { warn "SlowDNS belum dipasang."; return 1; }
  echo " NS Domain : $(cat "$SDNS_DIR/ns")"
  echo " Public Key: $(cat "$SDNS_DIR/server.pub")"
  echo " Status    : $(systemctl is-active tunnelku-slowdns)"
}

slowdns_remove() {
  systemctl disable --now tunnelku-slowdns >/dev/null 2>&1
  slowdns_fw del
  rm -f "$SDNS_UNIT" "$SDNS_BIN"
  systemctl daemon-reload
}

slowdns_menu() {
  local opt y
  header_sub "SLOWDNS"
  line "[1] Pasang / Ganti NS Domain"
  line "[2] Lihat NS & Public Key"
  line "[3] Hapus SlowDNS"
  line "[x] Back"
  sep
  read -rp " Select Menu : " opt
  case "$opt" in
    1) slowdns_install ;;
    2) slowdns_info ;;
    3) read -rp " Hapus SlowDNS? [y/N]: " y; [[ $y =~ ^[yY]$ ]] && slowdns_remove && rm -rf "$SDNS_DIR" && ok "SlowDNS dihapus." ;;
    *) return ;;
  esac
}

ssh_list() {
  local u e ip q used qb lu st qt
  printf " %-14s %-16s %-3s %-22s %s\n" USERNAME EXPIRED IP "PAKAI/KUOTA" STATUS
  while IFS=$'\t' read -r u e ip q used qb lu; do
    st="OK"; qt="Unlimited"
    [ "$q" != 0 ] && qt="${q}GB"
    [ "$lu" != 0 ] && st="TERKUNCI (limit IP)"
    [ "$qb" = true ] && st="KUOTA HABIS"
    printf " %-14s %-16s %-3s %-22s %s\n" "$u" "$(fmt_date "$e")" "$ip" "$(hb "$used") / $qt" "$st"
  done < <(jq -r '.[] | [.user, .exp, (.ip // 0), (.quota // 0), (.used // 0), (.qblocked // false), (.locked_until // 0)] | map(tostring) | @tsv' "$SSH_DB")
}

ssh_limits() { # user
  local o cip cq
  read -r cip cq < <(jq -r --arg u "$1" '.[] | select(.user==$u) | [(.ip // 0), (.quota // 0)] | @tsv' "$SSH_DB")
  echo " Akun: $1   (limit IP: $cip, kuota: $cq GB)"
  echo " [1] Ubah limit IP & kuota"
  echo " [2] Reset pemakaian & buka blokir/kunci"
  read -rp " Pilih: " o
  case "$o" in
    1) ask_limits "$cip" "$cq" && ssh_set_limits "$1" "$LIM_IP" "$LIM_Q" && ok "Limit diperbarui." ;;
    2) ssh_reset_usage "$1" && ok "Pemakaian di-reset, akun dibuka." ;;
  esac
}

ssh_check_login() {
  local pairs u lim ips n mark any=0
  ssh_enforce
  pairs=$(python3 "$TKPY" sshonline "$SSH_STATE" "$SSH_ACCT")
  printf " %-14s %-4s %-5s %s\n" USERNAME IP LIMIT ALAMAT-IP
  while IFS=$'\t' read -r u lim; do
    ips=$(awk -v u="$u" '$1==u{print $2}' <<<"$pairs" | sort -u | paste -sd, -)
    [ -n "$ips" ] || continue
    any=1
    n=$(tr ',' '\n' <<<"$ips" | wc -l)
    mark=""; [ "$lim" != 0 ] && [ "$n" -gt "$lim" ] && mark=" <-- melebihi"
    [ "$lim" = 0 ] && lim="-"
    printf " %-14s %-4s %-5s %s%s\n" "$u" "$n" "$lim" "$ips" "$mark"
  done < <(jq -r '.[] | [.user, (.ip // 0)] | @tsv' "$SSH_DB")
  [ "$any" -eq 1 ] || echo " Tidak ada user SSH yang sedang login."
  echo
  iplock_on || echo " Kunci otomatis OFF (aktifkan di Features > [10])."
  echo " Catatan: koneksi SlowDNS tampil sebagai 'slowdns' (IP asli tidak terbaca)."
}

ssh_menu() {
  local opt u p days n
  while true; do
    header_sub "SSH WEBSOCKET"
    line "[1] Create Account SSH"
    line "[2] Renew Account SSH"
    line "[3] Delete Account SSH"
    line "[4] Check Config User"
    line "[5] List Account SSH"
    line "[6] Trial Account SSH"
    line "[7] Change Banner SSH"
    line "[8] SlowDNS"
    line "[9] Limit IP / Kuota SSH"
    line "[10] Check User Login SSH"
    line "[x] Back"
    sep
    read -rp " Select Menu : " opt
    case "$opt" in
      1) read -rp " Username (huruf kecil/angka/_ , 3-20): " u
         [[ $u =~ ^[a-z][a-z0-9_]{2,19}$ ]] || { warn "Username tidak valid."; pause; continue; }
         read -rp " Password (6-32, tanpa spasi/titik dua): " p
         [[ $p =~ ^[A-Za-z0-9_@.#-]{6,32}$ ]] || { warn "Password tidak valid."; pause; continue; }
         read -rp " Expired (hari) [30]: " days; days=${days:-30}
         [[ $days =~ ^[1-9][0-9]*$ ]] || { warn "Masa aktif tidak valid."; pause; continue; }
         ask_limits 2 0 || { pause; continue; }
         ssh_add "$u" "$p" $((days*86400)) "$LIM_IP" "$LIM_Q" && { clear; show_ssh "$u"; }
         pause ;;
      2|3|4|9) jq -r '.[].user' "$SSH_DB" | nl
         read -rp " Nomor akun (kosong = batal): " n
         [[ $n =~ ^[1-9][0-9]*$ ]] || continue
         u=$(jq -r --argjson i "$((n-1))" '.[$i].user // empty' "$SSH_DB")
         [ -n "$u" ] || continue
         case "$opt" in
           2) read -rp " Tambah masa aktif (hari): " days
              [[ $days =~ ^[1-9][0-9]*$ ]] && ssh_renew "$u" $((days*86400)) && ok "Akun $u diperpanjang." ;;
           3) read -rp " Hapus $u? [y/N]: " p; [[ $p =~ ^[yY]$ ]] && ssh_del "$u" && ok "Akun dihapus." ;;
           4) clear; show_ssh "$u" ;;
           9) ssh_limits "$u" ;;
         esac
         pause ;;
      5) ssh_list; pause ;;
      6) ssh_trial; pause ;;
      7) ssh_banner; pause ;;
      8) slowdns_menu; pause ;;
      10) ssh_check_login; pause ;;
      x|X|0) return ;;
    esac
  done
}
__TUNNELKU_SSH__
  cat > /usr/local/bin/tunnelku <<'__TUNNELKU_MENU__'
#!/bin/bash
# tunnelku - menu pengelola (tampilan box)
LIB="/usr/local/lib/tunnelku/common.sh"
[ -f "$LIB" ] || { echo "File $LIB tidak ditemukan."; exit 1; }
# shellcheck disable=SC1090
. "$LIB"

[ "$(id -u)" -eq 0 ] || die "Jalankan sebagai root."

case "${1:-}" in
  --expire)  expire_cleanup; ssh_cleanup; exit 0 ;;
  --enforce) enforce_limits; ssh_enforce; exit 0 ;;
  --rebuild) rebuild; exit $? ;;
  -h|--help) echo "Pemakaian: $NAME [--expire|--rebuild]"; exit 0 ;;
esac

VERSION="v1.4.0"
CYAN='\033[0;36m'; YELLOW='\033[0;33m'; GREEN='\033[0;32m'; RED='\033[0;31m'
PURPLE='\033[0;35m'; WHITE='\033[1;37m'; NC='\033[0m'
HR=$(printf '─%.0s' $(seq 1 55))
BRAND_FILE="$ETC/brand.json"
REBOOT_CRON="/etc/cron.d/$NAME-reboot"

# ---------- elemen tampilan ----------
pause() { echo; read -rp " Tekan Enter untuk kembali..." _; }
top()   { echo -e "${CYAN}┌${HR}${NC}"; }
mid()   { echo -e "${CYAN}├${HR}${NC}"; }
bot()   { echo -e "${CYAN}└${HR}${NC}"; }
sep()   { echo -e "${CYAN}${HR}${NC}"; }
line()  { echo -e "${CYAN}│${NC} $*"; }
title() { local t=$1 pad; pad=$(( (55 - ${#t}) / 2 )); [ "$pad" -lt 1 ] && pad=1
          echo -e "${CYAN}│${NC}$(printf '%*s' "$pad" '')${YELLOW}${t}${NC}"; }
row()   { printf "${CYAN}│${NC} %-8s: ${3:-$WHITE}%s${NC}\n" "$1" "$2"; }
svc()   { systemctl is-active --quiet "$1" && echo "${GREEN}ON${NC}" || echo "${RED}OFF${NC}"; }
# SSH ON hanya jika sshd dan jembatan websocket sama-sama hidup
sshstate() { { systemctl is-active --quiet ssh || systemctl is-active --quiet ssh.socket; } && systemctl is-active --quiet tunnelku-wsssh && echo "${GREEN}ON${NC}" || echo "${RED}OFF${NC}"; }
statsapi() { xray api statsquery --server="$STATS_SERVER" -pattern "user>>>" >/dev/null 2>&1 && echo "${GREEN}ON${NC}" || echo "${RED}OFF${NC}"; }
logstate() { [ -f "$ACCESS_LOG" ] && echo "${GREEN}ADA${NC}" || echo "${RED}BELUM${NC}"; }
iplock_label() { iplock_on && echo "${GREEN}ON${NC}" || echo "${RED}OFF${NC}"; }
iface() { ip -4 route show default 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); exit}}'; }
brand_get() { local v; v=$(jq -r --arg k "$1" '.[$k] // empty' "$BRAND_FILE" 2>/dev/null); echo "${v:-$2}"; }

header_main() {
  clear
  local os ram swap ifc vn rxd txd rxm txm r1 t1 r2 t2 mbit nv nl nt cert dom up
  os=$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")
  ram=$(free -m | awk '/Mem:/{print $2}'); swap=$(free -m | awk '/Swap:/{print $2}')
  dom=$(cat "$DOMAIN_FILE" 2>/dev/null); up=$(uptime -p | sed 's/^up //')
  cert=$(openssl x509 -enddate -noout -in "$CERT_DIR/fullchain.pem" 2>/dev/null | cut -d= -f2)
  ifc=$(iface)
  vn=$(vnstat -i "$ifc" --oneline 2>/dev/null)
  IFS=';' read -r _ _ _ rxd txd _ _ _ rxm txm _ <<<"$vn"
  mbit="-"
  if [ -n "$ifc" ] && [ -r "/sys/class/net/$ifc/statistics/rx_bytes" ]; then
    r1=$(<"/sys/class/net/$ifc/statistics/rx_bytes"); t1=$(<"/sys/class/net/$ifc/statistics/tx_bytes")
    sleep 0.4
    r2=$(<"/sys/class/net/$ifc/statistics/rx_bytes"); t2=$(<"/sys/class/net/$ifc/statistics/tx_bytes")
    mbit=$(awk -v a="$r1" -v b="$t1" -v c="$r2" -v d="$t2" 'BEGIN{printf "%.2f", ((c-a)+(d-b))*8/0.4/1000000}')
  fi
  read -r nv nl nt < <(jq -r '[ (map(select(.proto=="vmess"))|length), (map(select(.proto=="vless"))|length), (map(select(.proto=="trojan"))|length) ] | @tsv' "$DB" 2>/dev/null)

  top; title "$(brand_get name 'TUNNELKU VPN')"; mid
  row OS "$os"; row RAM "${ram:--}MB"; row SWAP "${swap:--}MB"
  row CITY "$(info_get city)"; row ISP "$(info_get isp)"; row IP "$(info_get ip)"
  row DOMAIN "${dom:--}" "$YELLOW"; row UPTIME "$up"; row SSL "${cert:--}"
  printf "${CYAN}│${NC} ${PURPLE}%-8s${NC}: ${GREEN}RX:${NC} %s ${CYAN}|${NC} ${RED}TX:${NC} %s\n" TODAY "${rxd:--}" "${txd:--}"
  printf "${CYAN}│${NC} ${PURPLE}%-8s${NC}: ${GREEN}RX:${NC} %s ${CYAN}|${NC} ${RED}TX:${NC} %s\n" MONTH "${rxm:--}" "${txm:--}"
  row SPEED "$mbit Mbit/s"
  mid
  printf "${CYAN}│${NC} %-8s: XRAY: %b ${CYAN}|${NC} NGINX: %b ${CYAN}|${NC} CRON: %b ${CYAN}|${NC} SSH: %b\n" STATUS "$(svc xray)" "$(svc nginx)" "$(svc cron)" "$(sshstate)"
  bot
  top; title "LIST ACCOUNTS"; mid
  printf "${CYAN}│${NC} %-14s: ${WHITE}%-4s${NC} ACCOUNT\n" VMESS "${nv:-0}" VLESS "${nl:-0}" TROJAN "${nt:-0}"
  printf "${CYAN}│${NC} %-14s: ${WHITE}%-4s${NC} ACCOUNT\n" SSH "$(jq length "$ETC/ssh.json" 2>/dev/null || echo 0)"
  bot
}

header_sub() { clear; top; title "$(brand_get name 'TUNNELKU VPN') - ${1:-SUB MENU}"; bot; }

# ---------- pemilihan akun ----------
pick_proto() {
  echo " 1) VLESS   2) VMess   3) Trojan   4) SSH"
  read -rp " Pilih protokol [1-4]: " p
  case "$p" in 1) PROTO=vless ;; 2) PROTO=vmess ;; 3) PROTO=trojan ;; 4) PROTO=ssh ;; *) PROTO="" ;; esac
  [ -n "$PROTO" ]
}

pick_account() { # [proto] -> SEL_PROTO SEL_USER SEL_ID SEL_EXP
  mapfile -t ROWS < <(jq -r --arg p "${1:-}" '.[] | select($p=="" or .proto==$p) | [.proto,.user,.id,(.exp|tostring)] | @tsv' "$DB")
  if [ ${#ROWS[@]} -eq 0 ]; then warn "Belum ada akun."; return 1; fi
  local i=1 row p u id e n
  printf " %3s  %-7s %-20s %s\n" NO PROTO USERNAME EXPIRED
  for row in "${ROWS[@]}"; do
    IFS=$'\t' read -r p u id e <<<"$row"
    printf " %3d  %-7s %-20s %s\n" "$i" "$p" "$u" "$(fmt_date "$e")"
    i=$((i+1))
  done
  read -rp " Nomor akun (kosong = batal): " n
  [[ $n =~ ^[0-9]+$ ]] && [ "$n" -ge 1 ] && [ "$n" -le ${#ROWS[@]} ] || return 1
  IFS=$'\t' read -r SEL_PROTO SEL_USER SEL_ID SEL_EXP <<<"${ROWS[$((n-1))]}"
}

# ---------- aksi akun ----------
ask_limits() { # default_ip default_gb -> LIM_IP LIM_Q (return 1 jika tidak valid)
  read -rp " Limit IP / perangkat (0 = tanpa batas) [$1]: " LIM_IP; LIM_IP=${LIM_IP:-$1}
  [[ $LIM_IP =~ ^[0-9]+$ ]] || { warn "Limit IP harus angka bulat."; return 1; }
  read -rp " Kuota GB (0 = tanpa batas) [$2]: " LIM_Q; LIM_Q=${LIM_Q:-$2}
  [[ $LIM_Q =~ ^[0-9]+(\.[0-9]+)?$ ]] || { warn "Kuota harus angka (boleh desimal, contoh 0.5)."; return 1; }
}

do_create() { # proto
  local P=$1 u cid lbl days id exp
  read -rp " Username (huruf/angka/_ , 3-20): " u
  [[ $u =~ ^[A-Za-z0-9_]{3,20}$ ]] || { warn "Username tidak valid."; pause; return; }
  user_exists "$P" "$u" && { warn "Username sudah ada di $P."; pause; return; }
  [ "$P" = trojan ] && lbl="Password" || lbl="UUID"
  local UUID_RE='^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$'
  if [ "$P" = trojan ]; then
    echo " $lbl: Enter = acak, atau ketik bebas (3-64 huruf/angka/_/-)."
  else
    echo " $lbl: Enter = acak, tempel UUID standar (36 karakter),"
    echo " atau ketik kata bebas (3-30 huruf/angka/_/-)."
  fi
  echo " Kata pendek mudah ditebak orang lain; pilih yang unik."
  read -rp " $lbl: " cid
  if [ -n "$cid" ]; then
    if [[ $cid =~ $UUID_RE ]]; then
      cid=${cid,,}
    elif [ "$P" = trojan ]; then
      [[ $cid =~ ^[A-Za-z0-9_-]{3,64}$ ]] || { warn "$lbl hanya boleh 3-64 huruf/angka/_/-."; pause; return; }
    else
      [[ $cid =~ ^[A-Za-z0-9_-]{3,30}$ ]] || { warn "$lbl harus UUID standar (36 karakter) atau kata 3-30 huruf/angka/_/-."; pause; return; }
    fi
    id_exists "$P" "$cid" && { warn "$lbl itu sudah dipakai akun lain."; pause; return; }
  fi
  read -rp " Expired (hari) [30]: " days; days=${days:-30}
  [[ $days =~ ^[0-9]+$ ]] && [ "$days" -ge 1 ] || { warn "Masa aktif tidak valid."; pause; return; }
  ask_limits 2 0 || { pause; return; }
  read -r id exp < <(add_user "$P" "$u" $((days*86400)) "$cid" "$LIM_IP" "$LIM_Q")
  [ -n "${id:-}" ] || { warn "Gagal membuat akun."; pause; return; }
  clear; show_account "$P" "$u" "$id" "$exp"; pause
}

do_trial() {
  header_sub "TRIAL ACCOUNT"
  pick_proto || { warn "Pilihan tidak valid."; pause; return; }
  [ "$PROTO" = ssh ] && { ssh_trial; pause; return; }
  local m u id exp
  read -rp " Durasi trial (menit) [60]: " m; m=${m:-60}
  [[ $m =~ ^[0-9]+$ ]] && [ "$m" -ge 1 ] || { warn "Durasi tidak valid."; pause; return; }
  ask_limits 2 1 || { pause; return; }
  u="trial$(tr -dc 'a-z0-9' </dev/urandom | head -c 5)"
  read -r id exp < <(add_user "$PROTO" "$u" $((m*60)) "" "$LIM_IP" "$LIM_Q")
  [ -n "${id:-}" ] || { warn "Gagal membuat akun."; pause; return; }
  clear; show_account "$PROTO" "$u" "$id" "$exp"
  echo " (akun trial dihapus otomatis maksimal 5 menit setelah kedaluwarsa)"; pause
}

do_renew() { # proto
  local days
  pick_account "$1" || { pause; return; }
  read -rp " Tambah masa aktif (hari): " days
  [[ $days =~ ^[0-9]+$ ]] && [ "$days" -ge 1 ] || { warn "Jumlah hari tidak valid."; pause; return; }
  renew_user "$SEL_PROTO" "$SEL_USER" $((days*86400)) && ok "Akun $SEL_USER diperpanjang $days hari."
  pause
}

do_del() { # proto
  local y
  pick_account "$1" || { pause; return; }
  read -rp " Hapus $SEL_PROTO/$SEL_USER? [y/N]: " y
  [[ $y =~ ^[yY]$ ]] || return
  del_user "$SEL_PROTO" "$SEL_USER" && ok "Akun dihapus."
  pause
}

do_check() { # proto
  pick_account "$1" || { pause; return; }
  clear; show_account "$SEL_PROTO" "$SEL_USER" "$SEL_ID" "$SEL_EXP"; pause
}

do_list() { # proto
  local n; n=$(jq --arg p "$1" '[.[] | select(.proto==$p)] | length' "$DB")
  if [ "${n:-0}" -eq 0 ]; then warn "Belum ada akun."; pause; return; fi
  printf " %-14s %-16s %-3s %-22s %s\n" USERNAME EXPIRED IP "PAKAI/KUOTA" STATUS
  jq -r --arg p "$1" '.[] | select(.proto==$p) | [.user, (.exp|tostring), ((.ip // 0)|tostring), ((.quota // 0)|tostring), ((.used // 0)|tostring), ((.qblocked // false)|tostring), ((.locked_until // 0)|tostring)] | @tsv' "$DB" \
  | while IFS=$'\t' read -r u e ip q used qb lu; do
      local st="OK" qt="Unlimited"
      [ "$q" != "0" ] && qt="${q}GB"
      [ "$lu" != "0" ] && st="TERKUNCI (limit IP)"
      [ "$qb" = "true" ] && st="KUOTA HABIS"
      printf " %-14s %-16s %-3s %-22s %s\n" "$u" "$(fmt_date "$e")" "$ip" "$(hb "$used") / $qt" "$st"
    done
  pause
}

do_limits() { # proto
  local o cip cq ipl q
  pick_account "$1" || { pause; return; }
  read -r cip cq < <(jq -r --arg p "$SEL_PROTO" --arg u "$SEL_USER" '.[] | select(.proto==$p and .user==$u) | [(.ip // 0), (.quota // 0)] | @tsv' "$DB")
  echo " Akun: $SEL_PROTO/$SEL_USER   (limit IP: ${cip:-0}, kuota: ${cq:-0} GB)"
  echo " [1] Ubah limit IP & kuota"
  echo " [2] Reset pemakaian & buka blokir/kunci"
  read -rp " Pilih: " o
  case "$o" in
    1) ask_limits "${cip:-0}" "${cq:-0}" || { pause; return; }
       set_limits "$SEL_PROTO" "$SEL_USER" "$LIM_IP" "$LIM_Q" && ok "Limit diperbarui." ;;
    2) reset_usage "$SEL_PROTO" "$SEL_USER" && ok "Pemakaian di-reset, akun dibuka." ;;
    *) return ;;
  esac
  pause
}

do_online() { # [proto]
  local P=${1:-} pairs any=0 pr us key lim ips n mark
  if [ ! -r "$ACCESS_LOG" ]; then
    warn "Log akses Xray belum ada. Jalankan ulang installer versi terbaru."; pause; return
  fi
  pairs=$(online_pairs 180)
  printf " %-7s %-14s %-3s %-5s %s\n" PROTO USERNAME IP LIMIT ALAMAT-IP
  local ncf addr
  while IFS=$'\t' read -r pr us key lim; do
    ips=$(printf '%s\n' "$pairs" | awk -v k="$key" '$1==k && $3!="cf"{print $2}' | paste -sd, -)
    ncf=$(printf '%s\n' "$pairs" | awk -v k="$key" '$1==k && $3=="cf"{c++} END{print c+0}')
    [ -z "$ips" ] && [ "$ncf" -eq 0 ] && continue
    any=1
    n=0; [ -n "$ips" ] && n=$(printf '%s\n' "$ips" | tr ',' '\n' | wc -l)
    mark=""; [ "$lim" != "0" ] && [ "$n" -gt "$lim" ] && mark=" <-- melebihi"
    addr="${ips:--}"; [ "$ncf" -gt 0 ] && addr="$addr (+$ncf IP Cloudflare)"
    printf " %-7s %-14s %-3s %-5s %s%s\n" "$pr" "$us" "$n" "$([ "$lim" = 0 ] && echo - || echo "$lim")" "$addr" "$mark"
  done < <(jq -r --arg p "$P" '.[] | select($p=="" or .proto==$p) | [.proto, .user, (.proto + "-" + .user), ((.ip // 0)|tostring)] | @tsv' "$DB")
  [ "$any" -eq 0 ] && echo " Tidak ada user yang membuat koneksi dalam 3 menit terakhir."
  if printf '%s\n' "$pairs" | awk '$3=="cf"{f=1} END{exit !f}'; then
    echo
    warn "Masih terbaca IP Cloudflare (bukan IP klien asli). Jalankan ulang installer versi terbaru; limit IP mengabaikan IP Cloudflare."
  fi
  if [ -n "$pairs" ] && [ "$(printf '%s\n' "$pairs" | awk '{print $2}' | sort -u)" = "127.0.0.1" ]; then
    echo
    warn "Xray hanya melihat IP 127.0.0.1: IP asli klien tidak diteruskan, limit IP tidak akan bekerja."
  fi
  echo
  iplock_on || echo " Kunci otomatis OFF: akun tidak dikunci walau melebihi limit IP (tanda 'melebihi' hanya info)."
  echo " Catatan: 'online' = ada koneksi baru dalam 3 menit terakhir."
  pause
}

proto_menu() { # proto
  local P=$1 N opt
  N=${P^}
  while true; do
    header_sub "${P^^} ACCOUNT"
    line "[1] Create Account $N"
    line "[2] Renew Account $N"
    line "[3] Delete Account $N"
    line "[4] Check Config User"
    line "[5] List Account $N"
    line "[6] Limit IP / Kuota $N"
    line "[7] Check User Login $N"
    line "[x] Back"
    sep
    read -rp " Select Menu : " opt
    case "$opt" in
      1) do_create "$P" ;; 2) do_renew "$P" ;; 3) do_del "$P" ;;
      4) do_check "$P" ;;  5) do_list "$P" ;;
      6) do_limits "$P" ;; 7) do_online "$P" ;;  x|X|0) return ;;
    esac
  done
}

# ---------- domain ----------
change_domain_menu() {
  local d old
  header_sub "CHANGE DOMAIN"
  echo -e "${YELLOW}WARNING: Mengganti domain akan menerbitkan sertifikat SSL baru!${NC}"
  sep
  read -rp " Masukkan Domain Baru (kosong = batal): " d
  [ -z "$d" ] && return
  valid_domain "$d" || { warn "Format domain tidak valid."; pause; return; }
  check_dns "$d" || { read -rp " DNS belum cocok. Lanjut tetap? [y/N]: " y; [[ $y =~ ^[yY]$ ]] || return; }
  warn "Nginx berhenti sebentar saat sertifikat diminta."
  old=$(cat "$DOMAIN_FILE" 2>/dev/null)
  if issue_cert "$d"; then
    drop_old_cert "$old" "$d"
    echo "$d" > "$DOMAIN_FILE"
    write_nginx && ok "Domain diganti ke $d. Link lama perlu diambil ulang (Check Config User)."
  fi
  pause
}

# ---------- features ----------
do_bandwidth() {
  local ifc; ifc=$(iface)
  command -v vnstat >/dev/null || { warn "vnstat belum terpasang (apt install vnstat)."; pause; return; }
  trap ':' INT; vnstat -l -i "$ifc"; trap - INT
}

do_speedtest() {
  trap ':' INT
  if command -v speedtest >/dev/null && speedtest --version 2>&1 | grep -qi ookla; then
    speedtest --accept-license --accept-gdpr
  elif command -v speedtest-cli >/dev/null; then
    speedtest-cli --simple
  elif command -v speedtest >/dev/null; then
    speedtest --simple
  else
    warn "Speedtest belum terpasang. Pasang dengan: apt install speedtest-cli"
  fi
  trap - INT; pause
}

do_restart_all() { systemctl restart xray nginx vnstat 2>/dev/null; ok "Xray, Nginx & Vnstat di-restart."; sleep 2; }

do_clearcache() { sync; echo 3 > /proc/sys/vm/drop_caches && ok "Cache RAM dibersihkan."; sleep 1; }

do_autoreboot() {
  local h y
  if [ -f "$REBOOT_CRON" ]; then
    read -rp " Auto reboot sedang aktif. Matikan? [y/N]: " y
    [[ $y =~ ^[yY]$ ]] && rm -f "$REBOOT_CRON" && ok "Auto reboot dimatikan."
  else
    read -rp " Jam reboot harian (0-23) [0]: " h; h=${h:-0}
    [[ $h =~ ^[0-9]+$ ]] && [ "$h" -le 23 ] || { warn "Jam tidak valid."; pause; return; }
    echo "0 $h * * * root /sbin/reboot" > "$REBOOT_CRON"; chmod 644 "$REBOOT_CRON"
    ok "Auto reboot tiap jam $h:00 (zona waktu server: $(date +%Z))."
  fi
  sleep 2
}

do_sysinfo() {
  header_sub "INFORMATION SYSTEM"
  top
  row OS "$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-unknown}")"
  row KERNEL "$(uname -r)"
  row CPU "$(awk -F: '/model name/{print $2; exit}' /proc/cpuinfo | sed 's/^ //') ($(nproc) core)"
  row RAM "$(free -m | awk '/Mem:/{print $3"/"$2" MB"}')"
  row DISK "$(df -h / | awk 'NR==2{print $3"/"$2" ("$5")"}')"
  row LOAD "$(cut -d' ' -f1-3 /proc/loadavg)"
  row UPTIME "$(uptime -p | sed 's/^up //')"
  row IP "$(get_ip)"
  bot; pause
}

do_iplock() {
  if iplock_on; then
    ( umask 077; echo off > "$IPLOCK_FILE" )
    enforce_limits
    ssh_enforce
    ok "Kunci otomatis OFF. Akun yang sedang terkunci sudah dibuka."
  else
    ( umask 077; echo on > "$IPLOCK_FILE" )
    ok "Kunci otomatis ON: akun yang melebihi limit IP dikunci 15 menit."
  fi
  sleep 2
}

do_ipinfo() { fetch_ipinfo && ok "Info IP/kota/ISP diperbarui." || warn "Gagal mengambil info IP."; sleep 2; }

do_brand() {
  local n o t
  read -rp " Nama brand [$(brand_get name 'TUNNELKU VPN')]: " n
  read -rp " Owner [$(brand_get owner '-')]: " o
  read -rp " Telegram [$(brand_get telegram '-')]: " t
  # hanya karakter aman agar tampilan tidak bisa disusupi kode escape
  n=$(printf '%s' "${n:-$(brand_get name 'TUNNELKU VPN')}" | tr -dc '[:alnum:] _@.:|/+&()#-' | cut -c1-40)
  o=$(printf '%s' "${o:-$(brand_get owner '-')}"           | tr -dc '[:alnum:] _@.:|/+&()#-' | cut -c1-40)
  t=$(printf '%s' "${t:-$(brand_get telegram '-')}"        | tr -dc '[:alnum:] _@.:|/+&()#-' | cut -c1-40)
  mkdir -p "$ETC"
  jq -n --arg n "$n" --arg o "$o" --arg t "$t" '{name:$n,owner:$o,telegram:$t}' > "$BRAND_FILE" && ok "Brand disimpan."
  sleep 2
}

features_menu() {
  local opt
  while true; do
    header_sub "FEATURES"
    line "[1] Check Bandwidth (Vnstat)"
    line "[2] Speedtest"
    line "[3] Restart All Services"
    line "[4] Clear Cache RAM"
    line "[5] Auto Reboot (on/off)"
    line "[6] Information System"
    line "[7] Update Info IP / Kota / ISP"
    line "[8] Ubah Brand / Owner / Telegram"
    line "[9] Check User Login (semua protokol)"
    line "[10] Kunci akun otomatis (limit IP): $(iplock_label)"
    line "[x] Back"
    sep
    read -rp " Select Menu : " opt
    case "$opt" in
      1) do_bandwidth ;; 2) do_speedtest ;; 3) do_restart_all ;; 4) do_clearcache ;;
      5) do_autoreboot ;; 6) do_sysinfo ;; 7) do_ipinfo ;; 8) do_brand ;; 9) do_online "" ;; 10) do_iplock ;;
      x|X|0) return ;;
    esac
  done
}

check_services() {
  header_sub "SERVICES STATUS"
  top; title "SERVICES STATUS"; mid
  printf "${CYAN}│${NC} %-14s: %b\n" "Xray Core" "$(svc xray)" "Nginx" "$(svc nginx)" "Cron" "$(svc cron)" "Vnstat Mon" "$(svc vnstat)" "Stats API" "$(statsapi)" "Access Log" "$(logstate)"
  bot; pause
}

# ---------- backup / restore ----------
do_backup() {
  local f="/root/$NAME-backup-$(date +%F-%H%M).tar.gz"
  tar czf "$f" -C / "etc/$NAME" && chmod 600 "$f" && ok "Backup: $f"
  pause
}

do_restore() {
  local f y
  read -rp " Path file backup (.tar.gz): " f
  [ -f "$f" ] || { warn "File tidak ditemukan."; pause; return; }
  # tolak backup yang berisi path di luar etc/tunnelku atau memakai ".."
  if ! tar tzf "$f" >/dev/null 2>&1; then warn "File bukan tar.gz yang valid."; pause; return; fi
  if tar tzf "$f" | grep -vE "^(\./)?etc/$NAME(/|$)" | grep -q . || tar tzf "$f" | grep -q '\.\.'; then
    warn "Backup ditolak: berisi path di luar etc/$NAME."; pause; return
  fi
  read -rp " Ini menimpa data akun & sertifikat saat ini. Lanjut? [y/N]: " y
  [[ $y =~ ^[yY]$ ]] || return
  locked tar xzf "$f" -C / && write_nginx && rebuild && ssh_db_init && ssh_sync && ok "Restore selesai."
  pause
}

backup_menu() {
  local opt
  while true; do
    header_sub "BACKUP / RESTORE"
    line "[1] Backup Data"
    line "[2] Restore Data"
    line "[x] Back"
    sep
    read -rp " Select Menu : " opt
    case "$opt" in 1) do_backup ;; 2) do_restore ;; x|X|0) return ;; esac
  done
}

# ---------- uninstall ----------
do_uninstall() {
  clear
  echo -e "${RED}PERINGATAN: Ini akan menghapus Xray, akun, sertifikat, dan menu ini.${NC}"
  read -rp " Ketik HAPUS untuk uninstall semuanya: " y
  [ "$y" = "HAPUS" ] || return
  local d; d=$(cat "$DOMAIN_FILE" 2>/dev/null)
  systemctl stop xray 2>/dev/null
  bash -c "$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh)" @ remove >/dev/null 2>&1
  [ -n "$d" ] && [ -x "$ACME" ] && "$ACME" --remove -d "$d" --ecc >/dev/null 2>&1
  local u
  for u in $(jq -r '.[].user' "$SSH_DB" 2>/dev/null); do ssh_sys_del "$u"; done
  systemctl disable --now tunnelku-wsssh tunnelku-sshfw tunnelku-udpgw >/dev/null 2>&1
  iptables -D OUTPUT -o lo -d 127.0.0.1 -p tcp --dport 7300 -m owner --gid-owner "$SSH_GROUP" -j ACCEPT 2>/dev/null
  local c
  for c in iptables ip6tables; do
    "$c" -D OUTPUT -o lo -m owner --gid-owner "$SSH_GROUP" -m conntrack --ctstate NEW -p tcp ! --dport 53 -j REJECT 2>/dev/null
  done
  slowdns_remove
  rm -f "$SSHD_DROP" "$SSH_UNIT" "$FW_UNIT" "$UDP_UNIT"
  systemctl daemon-reload; systemctl reload ssh 2>/dev/null
  groupdel "$SSH_GROUP" 2>/dev/null
  rm -f "$NGX_CONF" "/etc/cron.d/$NAME" "$REBOOT_CRON"
  systemctl reload nginx 2>/dev/null
  rm -rf "$ETC" "/usr/local/lib/$NAME" "/usr/local/bin/$NAME"
  ok "Uninstall selesai. (nginx dan vnstat tetap terpasang)"
  exit 0
}

# ---------- menu utama ----------
while true; do
  header_main
  line "[1] SSH WEBSOCKET        [6] CHANGE DOMAIN VPS"
  line "[2] VMESS ACCOUNT        [7] FEATURES"
  line "[3] VLESS ACCOUNT        [8] CHECK SERVICES"
  line "[4] TROJAN ACCOUNT       [9] BACKUP / RESTORE"
  line "[5] TRIAL ACCOUNT        [10] UNINSTALL SCRIPT"
  line "[x] EXIT"
  sep
  top
  printf "${CYAN}│${NC}  %-10s:  %s\n" Version "$VERSION" Owner "$(brand_get owner '-')" Telegram "$(brand_get telegram '-')"
  bot
  read -rp " Select Menu : " opt
  case "$opt" in
    1) ssh_menu ;; 2) proto_menu vmess ;; 3) proto_menu vless ;;
    4) proto_menu trojan ;; 5) do_trial ;; 6) change_domain_menu ;;
    7) features_menu ;; 8) check_services ;; 9) backup_menu ;;
    10) do_uninstall ;;
    x|X|0|q) clear; exit 0 ;;
  esac
done
__TUNNELKU_MENU__
  chmod 644 /usr/local/lib/tunnelku/common.sh
  chmod 755 /usr/local/lib/tunnelku/tk.py
  chmod 755 /usr/local/bin/tunnelku
}

write_files
# shellcheck disable=SC1091
. /usr/local/lib/tunnelku/common.sh

DOMAIN="${1:-}"
while ! valid_domain "$DOMAIN"; do
  read -rp "Masukkan domain (sudah diarahkan ke IP VPS ini): " DOMAIN </dev/tty
done
if ! check_dns "$DOMAIN"; then
  read -rp "DNS belum cocok. Lanjut tetap? [y/N]: " yn </dev/tty
  [[ $yn =~ ^[yY]$ ]] || exit 1
fi

: > "$LOG"; chmod 600 "$LOG"
msg "Memasang paket... (log: $LOG)"
run_log apt-get update -y
export DEBIAN_FRONTEND=noninteractive
run_log apt-get install -y curl jq nginx socat cron openssl tar ca-certificates unzip iproute2 util-linux vnstat python3 openssh-server iptables procps \
  || { tail -n 15 "$LOG"; die "Gagal memasang paket dasar. Log lengkap: $LOG"; }

msg "Memasang Xray..."
XI=$(curl -fsSL https://github.com/XTLS/Xray-install/raw/main/install-release.sh 2>>"$LOG") \
  || die "Gagal mengunduh installer Xray. Log: $LOG"
run_log bash -c "$XI" @ install
command -v xray >/dev/null || { tail -n 15 "$LOG"; die "Xray gagal terpasang. Log: $LOG"; }

systemctl enable --now vnstat >/dev/null 2>&1 || true
fetch_ipinfo || true
db_init
write_base
OLD_DOMAIN=$(cat "$DOMAIN_FILE" 2>/dev/null || true)
echo "$DOMAIN" > "$DOMAIN_FILE"

issue_cert "$DOMAIN" || die "Sertifikat gagal. Perbaiki DNS lalu jalankan ulang installer."
drop_old_cert "$OLD_DOMAIN" "$DOMAIN"
write_nginx || die "Konfigurasi nginx gagal."
rebuild || die "Konfigurasi Xray gagal."
systemctl enable --now xray >/dev/null 2>&1
msg "Memasang SSH WebSocket..."
ssh_db_init
setup_sshws || die "SSH WebSocket gagal dipasang."
ssh_sync

printf '%s\n' \
  "*/5 * * * * root /usr/local/bin/tunnelku --expire >/dev/null 2>&1" \
  "* * * * * root /usr/local/bin/tunnelku --enforce >/dev/null 2>&1" > /etc/cron.d/tunnelku
chmod 644 /etc/cron.d/tunnelku

echo
ok "Instalasi selesai."
echo "  Domain : $DOMAIN"
echo "  Menu   : ketik  tunnelku"
echo
