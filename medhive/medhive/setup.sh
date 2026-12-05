#!/usr/bin/env bash
# medhive setup: installs the HL7 + FHIR + hospital-website honeypot on Ubuntu/Debian.
# Safe to re-run with different options: it keeps your seed key (canary MRNs and
# fake staff stay the same) and any existing certificate.
#
#   sudo ./setup.sh --dry-run ...            # show every change, touch nothing
#   sudo ./setup.sh --org-name "Albany Regional Hospital" \
#        --domain albanyregionalhospital.com,www.albanyregionalhospital.com,fhir.albanyregionalhospital.com \
#        --locations "Albany,NY,12203 12206 12208;Troy,NY,12180 12182" --area-codes 518,838
#   sudo ./setup.sh --uninstall              # remove service (keeps logs and seed key)
set -euo pipefail

# ---------- defaults ----------
HL7_PORTS="2575,6661"
HTTP_PORT="8080"
HTTPS_PORT="443"
REDIRECT_PORT="80"
DOMAINS=""
FHIR_HOST=""
SELF_SIGNED=0
EMAIL=""
NO_REDIRECT=0
NO_WEBSITE=0
NGINX=1                      # nginx fronts ports 80/443/8080; medhive listens on loopback
INTERNAL="127.0.0.1:8180"
ACME_ROOT=/var/www/acme
NGX_SITE=/etc/nginx/sites-available/medhive
NGX_SNIP=/etc/nginx/snippets/medhive-proxy.conf

ORG_NAME="Example General Hospital"
ORG_DOMAIN=""
ORG_STREET="1200 Hospital Drive"
ORG_CITY=""; ORG_STATE=""; ORG_ZIP=""
ORG_PHONE=""
ORG_CONTACT=""
LOCATIONS=""
CITY=""; STATE=""; ZIPS=""          # shorthand for a single location
AREA_CODES=""
PHONE_EXCH=""
CANARY_PHONES=""
APP="HIS_IFACE"
FACILITY=""

SENSOR="medhive"
HAPI_VERSION="8.10.0"
SEED_PATIENTS="37"
MAX_STORE_MB="64"
DRY_RUN=0; UNINSTALL=0; NO_SWAP=0; NO_FIREWALL=0

SVC=medhive
USER_NAME=medhive
BIN=/usr/local/bin/medhive
ETC=/etc/medhive
LOGDIR=/var/log/medhive
UNIT=/etc/systemd/system/medhive.service
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

usage() {
  cat <<EOF
Usage: sudo $0 [options]

Identity (what attackers see)
  --org-name NAME        hospital name on the website; HL7 facility is derived from it
                         (default "$ORG_NAME")
  --org-street ADDR      street address on the website; keep it fictional (default "$ORG_STREET")
  --org-city/--org-state/--org-zip   hospital location (default: first patient location)
  --org-phone PHONE      main number (default: (<first area code>) 555-0100)
  --org-domain NAME      domain for staff emails (default: first --domain without www./fhir.)
  --org-contact TEXT     optional contact shown on the Legal page
  --app NAME             HL7 MSH-3 in replies (default $APP)
  --facility NAME        HL7 MSH-4 in replies (default: derived from --org-name)

Fake patients
  --locations SPEC       "City,ST,ZIP ZIP ZIP;City2,ST,ZIP"  (patients are spread across them)
  --city C --state ST --zips "Z1 Z2"   shorthand for a single location
  --area-codes LIST      e.g. 518,838 (default: 217)
  --phone-exchanges LIST patient phones use these exchanges instead of 555-01xx, e.g. 247,318
                         (pick exchanges that are UNASSIGNED in your area codes; see README)
  --canary-phones LIST   numbers you control (e.g. VoIP), given to the first patients; requests
                         containing them are flagged as canaries
  --seed-patients N      number of fake patients (default $SEED_PATIENTS)

Listeners
  --hl7-ports LIST       MLLP ports (default $HL7_PORTS; "" disables HL7)
  --http-port N          plain HTTP for website+FHIR (default $HTTP_PORT; "" disables)
  --https-port N         HTTPS when TLS is on (default $HTTPS_PORT)
  --no-redirect          with TLS, don't listen on port 80 to redirect to HTTPS
  --no-website           FHIR only, no hospital website
  --no-nginx             let medhive listen on the web ports itself (exposes Go's HTTP/TLS fingerprint)
  --fhir-host NAME       hostname that serves FHIR; every other name gets the website
                         (default: the --domain entry starting with "fhir.", if any)

TLS (pick one, or neither)
  --domain LIST          Let's Encrypt cert for these comma-separated names (DNS A records must
                         already point here). Renewals briefly stop medhive to use port 80.
  --email ADDR           email for Let's Encrypt (optional)
  --self-signed          self-signed cert instead

Other
  --hapi-version V  --sensor NAME  --max-store-mb N  --no-swap  --no-firewall  --dry-run  --uninstall
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --org-name)      ORG_NAME="$2"; shift 2 ;;
    --org-street)    ORG_STREET="$2"; shift 2 ;;
    --org-city)      ORG_CITY="$2"; shift 2 ;;
    --org-state)     ORG_STATE="$2"; shift 2 ;;
    --org-zip)       ORG_ZIP="$2"; shift 2 ;;
    --org-phone)     ORG_PHONE="$2"; shift 2 ;;
    --org-domain)    ORG_DOMAIN="$2"; shift 2 ;;
    --org-contact)   ORG_CONTACT="$2"; shift 2 ;;
    --app)           APP="$2"; shift 2 ;;
    --facility)      FACILITY="$2"; shift 2 ;;
    --locations)     LOCATIONS="$2"; shift 2 ;;
    --city)          CITY="$2"; shift 2 ;;
    --state)         STATE="$2"; shift 2 ;;
    --zips)          ZIPS="$2"; shift 2 ;;
    --area-codes)    AREA_CODES="$2"; shift 2 ;;
    --phone-exchanges) PHONE_EXCH="$2"; shift 2 ;;
    --canary-phones) CANARY_PHONES="$2"; shift 2 ;;
    --seed-patients) SEED_PATIENTS="$2"; shift 2 ;;
    --hl7-ports)     HL7_PORTS="$2"; shift 2 ;;
    --http-port)     HTTP_PORT="$2"; shift 2 ;;
    --https-port)    HTTPS_PORT="$2"; shift 2 ;;
    --no-redirect)   NO_REDIRECT=1; shift ;;
    --no-website)    NO_WEBSITE=1; shift ;;
    --no-nginx)      NGINX=0; shift ;;
    --fhir-host)     FHIR_HOST="$2"; shift 2 ;;
    --domain|--domains) DOMAINS="$2"; shift 2 ;;
    --email)         EMAIL="$2"; shift 2 ;;
    --self-signed)   SELF_SIGNED=1; shift ;;
    --hapi-version)  HAPI_VERSION="$2"; shift 2 ;;
    --sensor)        SENSOR="$2"; shift 2 ;;
    --max-store-mb)  MAX_STORE_MB="$2"; shift 2 ;;
    --no-swap)       NO_SWAP=1; shift ;;
    --no-firewall)   NO_FIREWALL=1; shift ;;
    --dry-run)       DRY_RUN=1; shift ;;
    --uninstall)     UNINSTALL=1; shift ;;
    -h|--help)       usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

# ---------- helpers ----------
c_ok=$'\e[32m'; c_warn=$'\e[33m'; c_err=$'\e[31m'; c_off=$'\e[0m'
info() { echo "${c_ok}==>${c_off} $*"; }
warn() { echo "${c_warn}!! ${c_off} $*" >&2; }
die()  { echo "${c_err}xx ${c_off} $*" >&2; exit 1; }
run()  { if [[ $DRY_RUN -eq 1 ]]; then echo "   [dry-run] $*"; else "$@"; fi; }
write_file() {  # write_file PATH MODE OWNER:GROUP < content
  local path=$1 mode=$2 owner=$3 tmp
  if [[ $DRY_RUN -eq 1 ]]; then echo "   [dry-run] write $path ($mode $owner):"; sed 's/^/      | /'; return; fi
  tmp=$(mktemp); cat >"$tmp"
  install -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$tmp" "$path"; rm -f "$tmp"
}
valid_port() { [[ "$1" =~ ^[0-9]+$ ]] && (( $1 >= 1 && $1 <= 65535 )); }
# Text that ends up in the systemd unit: no quotes, $, %, backslashes or newlines.
SAFE_RE="^[A-Za-z0-9 ._,:/@+'&()#-]*$"
safe_arg() { [[ "$2" =~ $SAFE_RE ]] || die "$1 contains unsupported characters: $2"; }

[[ $DRY_RUN -eq 1 || $EUID -eq 0 ]] || die "run as root (sudo $0)"
[[ -f /etc/os-release ]] && . /etc/os-release
[[ "${ID:-}" == ubuntu || "${ID:-}" == debian || "${ID_LIKE:-}" == *debian* ]] || warn "untested distro (${PRETTY_NAME:-unknown}); continuing"
command -v systemctl >/dev/null || die "systemd is required"

# ---------- uninstall ----------
if [[ $UNINSTALL -eq 1 ]]; then
  info "Uninstalling $SVC (logs in $LOGDIR and seed key in $ETC are kept)"
  run systemctl disable --now "$SVC" 2>/dev/null || true
  run rm -f "$UNIT" "$BIN" /etc/logrotate.d/medhive /etc/letsencrypt/renewal-hooks/deploy/medhive.sh \
    /etc/letsencrypt/renewal-hooks/deploy/medhive-nginx.sh /etc/nginx/sites-enabled/medhive "$NGX_SITE" "$NGX_SNIP"
  if command -v nginx >/dev/null && systemctl is-active --quiet nginx; then run systemctl reload nginx || true; fi
  run systemctl daemon-reload
  info "Done. To remove everything: rm -rf $LOGDIR $ETC && userdel $USER_NAME"
  exit 0
fi

# ---------- validate & derive ----------
[[ -n "$DOMAINS" && $SELF_SIGNED -eq 1 ]] && die "use --domain or --self-signed, not both"
IFS=',' read -r -a HL7_LIST <<<"$HL7_PORTS"
for p in "${HL7_LIST[@]}"; do valid_port "$p" || die "bad HL7 port: $p"; done
[[ -z "$HTTP_PORT" ]] || valid_port "$HTTP_PORT" || die "bad HTTP port: $HTTP_PORT"
valid_port "$HTTPS_PORT" || die "bad HTTPS port: $HTTPS_PORT"
[[ "$SEED_PATIENTS" =~ ^[0-9]+$ ]] || die "--seed-patients must be a number"
[[ "$MAX_STORE_MB" =~ ^[0-9]+$ ]] || die "--max-store-mb must be a number"

IFS=',' read -r -a DOMAIN_LIST <<<"$DOMAINS"
for d in "${DOMAIN_LIST[@]}"; do
  [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] || die "bad domain name: $d"
  [[ -z "$FHIR_HOST" && "$d" == fhir.* ]] && FHIR_HOST="$d"
done
if [[ -z "$ORG_DOMAIN" ]]; then
  ORG_DOMAIN="example.org"
  [[ ${#DOMAIN_LIST[@]} -gt 0 ]] && ORG_DOMAIN="$(echo "${DOMAIN_LIST[0]}" | sed -E 's/^(www|fhir)\.//')"
fi

# patient locations
if [[ -z "$LOCATIONS" && -n "$CITY" ]]; then
  [[ -n "$STATE" && -n "$ZIPS" ]] || die "--city needs --state and --zips"
  LOCATIONS="$CITY,$STATE,${ZIPS//,/ }"
fi
if [[ -n "$LOCATIONS" ]]; then
  IFS=';' read -r -a LOC_LIST <<<"$LOCATIONS"
  for loc in "${LOC_LIST[@]}"; do
    [[ -z "${loc// /}" ]] && continue
    [[ "$loc" =~ ^[[:space:]]*[A-Za-z][A-Za-z\ .\'-]*,[[:space:]]*[A-Za-z]{2}[[:space:]]*,[[:space:]]*[0-9]{5}([[:space:]|/]+[0-9]{5})*[[:space:]]*$ ]] \
      || die "bad location \"$loc\" (want City,ST,ZIP ZIP ...)"
  done
fi
if [[ -n "$AREA_CODES" ]]; then
  [[ "$AREA_CODES" =~ ^[0-9]{3}(,[0-9]{3})*$ ]] || die "--area-codes must look like 518,838"
fi
if [[ -n "$PHONE_EXCH" ]]; then
  [[ "$PHONE_EXCH" =~ ^[2-9][0-9]{2}(,[2-9][0-9]{2})*$ ]] || die "--phone-exchanges must look like 247,318"
  warn "Patient phones will use exchanges $PHONE_EXCH. Make sure they're UNASSIGNED in ${AREA_CODES:-217}, or real people will get these numbers."
fi
if [[ -n "$CANARY_PHONES" ]]; then
  [[ "$CANARY_PHONES" =~ ^[0-9\ ()+.,-]+$ ]] || die "--canary-phones contains unsupported characters"
fi
for v in ORG_NAME ORG_STREET ORG_CITY ORG_STATE ORG_ZIP ORG_PHONE ORG_DOMAIN ORG_CONTACT APP FACILITY SENSOR HAPI_VERSION EMAIL FHIR_HOST; do
  safe_arg "--$(echo "${v,,}" | tr _ -)" "${!v}"
done
[[ "$APP$FACILITY" =~ [\|\^\~\\\&] ]] && die "--app/--facility must not contain HL7 delimiters"
[[ -n "$ORG_PHONE" && ! "$ORG_PHONE" =~ 555-01[0-9]{2} ]] && warn "--org-phone isn't a 555-01xx number; make sure it doesn't belong to a real person or business"

[[ -z "$LOCATIONS" ]] && warn "no --locations given: fake patients will live in the built-in default (Springfield, IL)"
TLS=0; [[ ${#DOMAIN_LIST[@]} -gt 0 || $SELF_SIGNED -eq 1 ]] && TLS=1
REDIRECT=0; [[ $TLS -eq 1 && $NO_REDIRECT -eq 0 ]] && REDIRECT=1
[[ $NGINX -eq 1 && $NO_WEBSITE -eq 1 && $TLS -eq 0 ]] && warn "--no-website without TLS: port 80 will only show 404s"
[[ ${#HL7_LIST[@]} -gt 0 || -n "$HTTP_PORT" || $TLS -eq 1 ]] || die "nothing to listen on"

# ---------- binary ----------
ARCH=$(uname -m)
info "Preparing binary for $ARCH"
if [[ "$ARCH" == x86_64 && -f "$HERE/medhive-linux-amd64" ]]; then
  SRC_BIN="$HERE/medhive-linux-amd64"
elif command -v go >/dev/null && [[ -f "$HERE/main.go" ]]; then
  info "Building from source with $(go version | awk '{print $3}')"
  SRC_BIN="$(mktemp -d)/medhive"
  run bash -c "cd '$HERE' && CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o '$SRC_BIN' ."
else
  die "no prebuilt binary for $ARCH and Go isn't installed (apt install golang-go, or build elsewhere with GOARCH=$ARCH)"
fi

# ---------- stop predecessors / check ports ----------
for old in medpot fhirpot; do
  if systemctl is-enabled "$old" >/dev/null 2>&1 || systemctl is-active "$old" >/dev/null 2>&1; then
    warn "Stopping and disabling old $old service (it uses the same ports)"
    run systemctl disable --now "$old"
  fi
done
if pgrep -x medpot >/dev/null 2>&1; then warn "Stopping a medpot process running outside systemd"; run pkill -x medpot || true; fi
run systemctl stop "$SVC" 2>/dev/null || true
WANT_PORTS=("${HL7_LIST[@]}")          # public ports
MH_PORTS=("${HL7_LIST[@]}")            # ports medhive itself binds
[[ -n "$HTTP_PORT" ]] && WANT_PORTS+=("$HTTP_PORT")
[[ $TLS -eq 1 ]] && WANT_PORTS+=("$HTTPS_PORT")
if [[ $NGINX -eq 1 ]]; then
  WANT_PORTS+=("$REDIRECT_PORT")       # nginx always serves 80 (site or redirect, plus ACME)
  MH_PORTS+=("${INTERNAL##*:}")
else
  [[ $REDIRECT -eq 1 ]] && WANT_PORTS+=("$REDIRECT_PORT")
  MH_PORTS=("${WANT_PORTS[@]}")
fi
if [[ $DRY_RUN -eq 0 ]] && command -v ss >/dev/null; then
  for p in "${WANT_PORTS[@]}" "${INTERNAL##*:}"; do
    owner=$(ss -Hltnp "sport = :$p" 2>/dev/null | awk '{print $NF}' | head -1)
    [[ -z "$owner" ]] && continue
    [[ $NGINX -eq 1 && "$owner" == *nginx* && "$p" != "${INTERNAL##*:}" ]] && continue   # our own nginx on a re-run
    die "port $p is already in use: $owner"
  done
fi

# ---------- user, dirs, seed key ----------
info "Creating user and directories"
id "$USER_NAME" >/dev/null 2>&1 || run useradd --system --no-create-home --shell /usr/sbin/nologin "$USER_NAME"
run install -d -o "$USER_NAME" -g "$USER_NAME" -m 0750 "$LOGDIR"
run install -d -o root -g "$USER_NAME" -m 0750 "$ETC"
run install -m 0755 "$SRC_BIN" "$BIN"
if [[ -f "$ETC/medhive.env" ]] && grep -q '^MEDHIVE_SEED_KEY=.\+' "$ETC/medhive.env"; then
  info "Keeping existing seed key (canary MRNs and fake staff unchanged)"
else
  info "Generating seed key"
  echo "MEDHIVE_SEED_KEY=$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" | write_file "$ETC/medhive.env" 0600 root:root
fi

# ---------- nginx ----------
write_nginx() {  # write_nginx <with_tls 0|1>
  local tls=$1 v6=0 l6
  [[ -f /proc/net/if_inet6 ]] && v6=1
  listen() { echo "    listen $1$2 default_server;"; [[ $v6 -eq 1 ]] && echo "    listen [::]:$1$2 default_server;"; return 0; }
  write_file "$NGX_SNIP" 0644 root:root <<EOF
# generated by medhive setup.sh: forward to medhive with the real client details.
# Every X-Medhive-* header is (re)set here, so clients cannot forge them.
proxy_pass http://$INTERNAL;
proxy_http_version 1.0;
proxy_set_header Host \$http_host;
proxy_set_header X-Medhive-Host \$host;
proxy_set_header X-Medhive-Remote-Addr \$remote_addr;
proxy_set_header X-Medhive-Remote-Port \$remote_port;
proxy_set_header X-Medhive-Server-Addr \$server_addr;
proxy_set_header X-Medhive-Server-Port \$server_port;
proxy_set_header X-Medhive-Proto \$scheme;
proxy_set_header X-Medhive-Sni \$ssl_server_name;
proxy_set_header X-Medhive-Tls \$ssl_protocol;
proxy_set_header X-Medhive-Http-Version \$server_protocol;
proxy_set_header X-Medhive-Conn \$connection;
proxy_connect_timeout 5s;
proxy_read_timeout 60s;
proxy_send_timeout 60s;
EOF
  {
    echo "# generated by medhive setup.sh; re-run setup.sh to change"
    echo "server {"
    listen 80 ""
    echo "    server_name _;"
    echo "    server_tokens off;"
    echo "    client_max_body_size 1m;"
    echo "    access_log off;"
    echo "    location ^~ /.well-known/acme-challenge/ {"
    echo "        root $ACME_ROOT;"
    echo "        default_type text/plain;"
    echo "    }"
    echo "    location / {"
    echo "        include $NGX_SNIP;"
    echo "        proxy_set_header X-Medhive-Mode \"\";"
    echo "    }"
    echo "}"
    if [[ $tls -eq 1 ]]; then
      echo "server {"
      listen "$HTTPS_PORT" " ssl http2"
      echo "    server_name _;"
      echo "    server_tokens off;"
      echo "    client_max_body_size 1m;"
      echo "    access_log off;"
      echo "    ssl_certificate $CERT;"
      echo "    ssl_certificate_key $KEY;"
      echo "    ssl_protocols TLSv1.2 TLSv1.3;"
      echo "    ssl_session_cache shared:MEDHIVE:10m;"
      echo "    location / {"
      echo "        include $NGX_SNIP;"
      echo "        proxy_set_header X-Medhive-Mode \"\";"
      echo "    }"
      echo "}"
    fi
    if [[ -n "$HTTP_PORT" ]]; then
      echo "# $HTTP_PORT looks like an exposed HAPI server: FHIR only, any hostname"
      echo "server {"
      listen "$HTTP_PORT" ""
      echo "    server_name _;"
      echo "    server_tokens off;"
      echo "    client_max_body_size 1m;"
      echo "    access_log off;"
      echo "    location / {"
      echo "        include $NGX_SNIP;"
      echo "        proxy_set_header X-Medhive-Mode \"fhir\";"
      echo "    }"
      echo "}"
    fi
  } | write_file "$NGX_SITE" 0644 root:root
  run ln -sf "$NGX_SITE" /etc/nginx/sites-enabled/medhive
  run rm -f /etc/nginx/sites-enabled/default
  if [[ $DRY_RUN -eq 0 ]]; then
    nginx -t 2>&1 | sed 's/^/   nginx: /' ; nginx -t >/dev/null 2>&1 || die "nginx config test failed (see above)"
  fi
  run systemctl enable nginx >/dev/null 2>&1
  if systemctl is-active --quiet nginx 2>/dev/null; then run systemctl reload nginx; else run systemctl restart nginx; fi
}

# point an existing certbot lineage at webroot renewal through nginx (no medhive stop/start hooks)
fix_renewal_conf() {
  local f="/etc/letsencrypt/renewal/$PRIMARY.conf" tmp
  [[ -f "$f" || $DRY_RUN -eq 1 ]] || return 0
  if [[ $DRY_RUN -eq 1 ]]; then echo "   [dry-run] switch $f to webroot renewal ($ACME_ROOT)"; return 0; fi
  tmp=$(mktemp)
  awk -v doms="$(IFS=,; echo "${DOMAIN_LIST[*]}")" -v root="$ACME_ROOT" '
    /^\[\[webroot_map\]\]/ {skip=1; next}
    /^\[/ {skip=0}
    skip {next}
    /^(authenticator|webroot_path|pre_hook|post_hook|renew_hook|installer) *=/ {next}
    {print}
    END {print "authenticator = webroot"; print "webroot_path = " root ","; print "[[webroot_map]]";
         n=split(doms, d, ","); for (i=1; i<=n; i++) print d[i] " = " root}' "$f" >"$tmp"
  install -m 0644 "$tmp" "$f"; rm -f "$tmp"
}

if [[ $NGINX -eq 1 ]]; then
  info "Setting up nginx in front of medhive"
  command -v nginx >/dev/null || { run apt-get update -qq; run apt-get install -y -qq nginx; }
  run install -d -m 0755 "$ACME_ROOT"
  if [[ ${#DOMAIN_LIST[@]} -gt 0 ]]; then
    PRIMARY="${DOMAIN_LIST[0]}"
    CERT="/etc/letsencrypt/live/$PRIMARY/fullchain.pem"; KEY="/etc/letsencrypt/live/$PRIMARY/privkey.pem"
    command -v certbot >/dev/null || { run apt-get update -qq; run apt-get install -y -qq certbot; }
    if [[ -f "$CERT" ]]; then write_nginx 1; else write_nginx 0; fi    # ACME needs port 80 first
    if [[ $NO_FIREWALL -eq 0 ]] && command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
      run ufw allow 80/tcp >/dev/null
    fi
    info "Getting/refreshing Let's Encrypt certificate for ${DOMAIN_LIST[*]} (webroot via nginx)"
    CB_ARGS=(certonly --webroot -w "$ACME_ROOT" --non-interactive --agree-tos --cert-name "$PRIMARY"
             --expand --keep-until-expiring)
    if [[ -n "$EMAIL" ]]; then CB_ARGS+=(-m "$EMAIL"); else CB_ARGS+=(--register-unsafely-without-email); fi
    for d in "${DOMAIN_LIST[@]}"; do CB_ARGS+=(-d "$d"); done
    run certbot "${CB_ARGS[@]}"
    fix_renewal_conf
    run rm -f /etc/letsencrypt/renewal-hooks/deploy/medhive.sh "$ETC/cert.pem" "$ETC/key.pem"
    write_file /etc/letsencrypt/renewal-hooks/deploy/medhive-nginx.sh 0755 root:root <<'EOF'
#!/bin/sh
# installed by medhive setup.sh: load renewed certificates
systemctl reload nginx
EOF
    write_nginx 1
    if [[ $DRY_RUN -eq 0 ]]; then
      certbot renew --cert-name "$PRIMARY" --dry-run >/dev/null 2>&1 \
        && info "Certificate renewal test passed" \
        || warn "certbot renewal dry-run failed: check that port 80 is reachable from the internet"
    fi
  elif [[ $SELF_SIGNED -eq 1 ]]; then
    CERT="$ETC/cert.pem"; KEY="$ETC/key.pem"
    if [[ -f "$CERT" && -f "$KEY" ]]; then
      info "Keeping existing certificate (a cert that changes on every reinstall is a tell)"
    else
      info "Generating self-signed certificate"
      CN="$(echo "${FACILITY:-$ORG_NAME}" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-//;s/-$//' | cut -c1-30)-fhir01.local"
      run openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 825 \
        -subj "/C=US/O=${ORG_NAME//\//-}/OU=Interfaces/CN=$CN" \
        -addext "subjectAltName=DNS:$CN" -keyout "$KEY" -out "$CERT" 2>/dev/null
      run chmod 0600 "$KEY"
    fi
    write_nginx 1
  else
    write_nginx 0
  fi
else
CERT="$ETC/cert.pem"; KEY="$ETC/key.pem"
if [[ ${#DOMAIN_LIST[@]} -gt 0 ]]; then
  PRIMARY="${DOMAIN_LIST[0]}"
  info "Getting Let's Encrypt certificate for ${DOMAIN_LIST[*]}"
  command -v certbot >/dev/null || { run apt-get update -qq; run apt-get install -y -qq certbot; }
  UFW_80=0
  if [[ $NO_FIREWALL -eq 0 ]] && command -v ufw >/dev/null && ufw status | grep -q "Status: active"; then
    run ufw allow 80/tcp >/dev/null; UFW_80=1
  fi
  CB_ARGS=(certonly --standalone --non-interactive --agree-tos --cert-name "$PRIMARY" --expand
           --pre-hook "systemctl stop $SVC || true" --post-hook "systemctl start $SVC || true")
  if [[ -n "$EMAIL" ]]; then CB_ARGS+=(-m "$EMAIL"); else CB_ARGS+=(--register-unsafely-without-email); fi
  for d in "${DOMAIN_LIST[@]}"; do CB_ARGS+=(-d "$d"); done
  run certbot "${CB_ARGS[@]}"
  # keep 80 open if we redirect on it (renewals need it too)
  [[ $UFW_80 -eq 1 && $REDIRECT -eq 0 ]] && run ufw delete allow 80/tcp >/dev/null
  write_file /etc/letsencrypt/renewal-hooks/deploy/medhive.sh 0755 root:root <<EOF
#!/bin/sh
# installed by medhive setup.sh: copy renewed certs where medhive can read them
[ "\$RENEWED_LINEAGE" = "/etc/letsencrypt/live/$PRIMARY" ] || exit 0
install -m 0640 -o root -g $USER_NAME /etc/letsencrypt/live/$PRIMARY/fullchain.pem $CERT
install -m 0640 -o root -g $USER_NAME /etc/letsencrypt/live/$PRIMARY/privkey.pem $KEY
EOF
  run install -m 0640 -o root -g "$USER_NAME" "/etc/letsencrypt/live/$PRIMARY/fullchain.pem" "$CERT"
  run install -m 0640 -o root -g "$USER_NAME" "/etc/letsencrypt/live/$PRIMARY/privkey.pem" "$KEY"
  [[ $REDIRECT -eq 0 ]] && warn "Renewals need port 80 reachable: keep it open in your firewall(s)"
elif [[ $SELF_SIGNED -eq 1 ]]; then
  if [[ -f "$CERT" && -f "$KEY" ]]; then
    info "Keeping existing certificate (a cert that changes on every reinstall is a tell)"
  else
    info "Generating self-signed certificate"
    CN="$(echo "${FACILITY:-$ORG_NAME}" | tr '[:upper:]' '[:lower:]' | tr -cs 'a-z0-9' '-' | sed 's/^-//;s/-$//' | cut -c1-30)-fhir01.local"
    run openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 825 \
      -subj "/C=US/O=${ORG_NAME//\//-}/OU=Interfaces/CN=$CN" \
      -addext "subjectAltName=DNS:$CN" -keyout "$KEY" -out "$CERT" 2>/dev/null
    run chown root:"$USER_NAME" "$CERT" "$KEY"; run chmod 0640 "$CERT" "$KEY"
  fi
fi

fi

# ---------- systemd unit ----------
info "Writing systemd unit"
HL7_ARG="$(for p in "${HL7_LIST[@]}"; do printf ':%s,' "$p"; done | sed 's/,$//')"
ARGS=(-log "$LOGDIR/medhive.json" -sensor "$SENSOR"
      -hl7-listen "$HL7_ARG" -hl7-app "$APP"
      -http-listen "$( [[ $NGINX -eq 1 ]] && echo "$INTERNAL" || echo "${HTTP_PORT:+:$HTTP_PORT}" )"
      -hapi-version "$HAPI_VERSION" -seed-patients "$SEED_PATIENTS" -max-store-mb "$MAX_STORE_MB"
      -org-name "$ORG_NAME" -org-street "$ORG_STREET" -org-domain "$ORG_DOMAIN")
[[ -n "$FACILITY" ]]    && ARGS+=(-hl7-facility "$FACILITY")
[[ -n "$ORG_CITY" ]]    && ARGS+=(-org-city "$ORG_CITY")
[[ -n "$ORG_STATE" ]]   && ARGS+=(-org-state "$ORG_STATE")
[[ -n "$ORG_ZIP" ]]     && ARGS+=(-org-zip "$ORG_ZIP")
[[ -n "$ORG_PHONE" ]]   && ARGS+=(-org-phone "$ORG_PHONE")
[[ -n "$ORG_CONTACT" ]] && ARGS+=(-org-contact "$ORG_CONTACT")
[[ -n "$LOCATIONS" ]]   && ARGS+=(-patient-locations "$LOCATIONS")
[[ -n "$AREA_CODES" ]]  && ARGS+=(-area-codes "$AREA_CODES")
[[ -n "$PHONE_EXCH" ]]  && ARGS+=(-phone-exchanges "$PHONE_EXCH")
[[ -n "$CANARY_PHONES" ]] && ARGS+=(-canary-phones "$CANARY_PHONES")
[[ -n "$FHIR_HOST" ]]   && ARGS+=(-fhir-host "$FHIR_HOST")
SITE_HOSTS=""
for d in "${DOMAIN_LIST[@]}"; do [[ "$d" != "$FHIR_HOST" ]] && SITE_HOSTS+="${SITE_HOSTS:+,}$d"; done
[[ -n "$SITE_HOSTS" ]]  && ARGS+=(-site-hosts "$SITE_HOSTS")
BOOLS=()
if [[ $NGINX -eq 1 ]]; then
  BOOLS+=(-trust-proxy=true)
  [[ $REDIRECT -eq 1 ]] && BOOLS+=(-force-https=true) && ARGS+=(-public-https-port "$HTTPS_PORT")
else
  [[ $TLS -eq 1 ]]      && ARGS+=(-https-listen ":$HTTPS_PORT" -tls-cert "$CERT" -tls-key "$KEY")
  [[ $REDIRECT -eq 1 ]] && ARGS+=(-http-redirect-listen ":$REDIRECT_PORT")
fi
EXEC="$BIN"
for ((i=0; i<${#ARGS[@]}; i+=2)); do EXEC+=" \\"$'\n'"  ${ARGS[i]} \"${ARGS[i+1]}\""; done
[[ $NO_WEBSITE -eq 1 ]] && BOOLS+=(-web=false)
for b in "${BOOLS[@]}"; do EXEC+=" \\"$'\n'"  $b"; done
EXEC+=" \\"$'\n'"  -seed-key \${MEDHIVE_SEED_KEY}"
NEEDS_CAP=0
for p in "${MH_PORTS[@]}"; do (( p < 1024 )) && NEEDS_CAP=1; done
CAPS="CapabilityBoundingSet="
[[ $NEEDS_CAP -eq 1 ]] && CAPS=$'AmbientCapabilities=CAP_NET_BIND_SERVICE\nCapabilityBoundingSet=CAP_NET_BIND_SERVICE'

write_file "$UNIT" 0644 root:root <<EOF
# generated by medhive setup.sh; re-run setup.sh to change
[Unit]
Description=medhive HL7 + FHIR + website honeypot
After=network-online.target
Wants=network-online.target

[Service]
User=$USER_NAME
Group=$USER_NAME
EnvironmentFile=$ETC/medhive.env
ExecStart=$EXEC
$CAPS
Restart=always
RestartSec=5
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
ReadWritePaths=$LOGDIR
MemoryMax=384M

[Install]
WantedBy=multi-user.target
EOF

# ---------- logrotate ----------
write_file /etc/logrotate.d/medhive 0644 root:root <<EOF
$LOGDIR/medhive.json {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF

# ---------- swap on small machines ----------
MEM_MB=$(awk '/MemTotal/{print int($2/1024)}' /proc/meminfo)
if [[ $NO_SWAP -eq 0 && $MEM_MB -lt 1600 ]] && ! swapon --show=NAME --noheadings | grep -q .; then
  info "Low RAM (${MEM_MB} MB) and no swap: creating 1 GB /swapfile"
  run fallocate -l 1G /swapfile
  run chmod 600 /swapfile
  run mkswap /swapfile
  run swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || run sh -c 'echo "/swapfile none swap sw 0 0" >> /etc/fstab'
fi

# ---------- firewall ----------
if [[ $NO_FIREWALL -eq 0 ]] && command -v ufw >/dev/null; then
  if ufw status | grep -q "Status: active"; then
    info "Adding ufw allow rules for ${WANT_PORTS[*]}"
    for p in "${WANT_PORTS[@]}"; do run ufw allow "$p/tcp" >/dev/null; done
  else
    warn "ufw is installed but inactive; not touching it (allow your SSH port before enabling it)"
  fi
fi
warn "If you use a DigitalOcean cloud firewall, open TCP ${WANT_PORTS[*]} there too"

# ---------- start ----------
info "Starting $SVC"
run systemctl daemon-reload
run systemctl enable "$SVC"
run systemctl restart "$SVC"

if [[ $DRY_RUN -eq 1 ]]; then info "Dry run complete; nothing was changed"; exit 0; fi
sleep 2
systemctl is-active --quiet "$SVC" || { journalctl -u "$SVC" -n 30 --no-pager; die "$SVC failed to start"; }

# ---------- smoke test (local; tagged so you can filter it out) ----------
info "Smoke test"
FAIL=0
if [[ ${#HL7_LIST[@]} -gt 0 ]]; then
  REPLY=""
  if exec 3<>"/dev/tcp/127.0.0.1/${HL7_LIST[0]}" 2>/dev/null; then
    printf '\x0bMSH|^~\\&|SETUPTEST|LOCAL|X|X|20260101||ADT^A31|SETUP1|P|2.5.1\rPID|1||SETUPTEST0^^^X^MR||SETUP^TEST||19900101|U\r\x1c\r' >&3
    REPLY=$(timeout 3 cat <&3 | tr '\r' ' ' || true)
    exec 3>&-
  fi
  if [[ "$REPLY" == *"MSA|AA|SETUP1"* ]]; then echo "   HL7 :${HL7_LIST[0]}  OK"; else echo "   HL7 :${HL7_LIST[0]}  FAILED"; FAIL=1; fi
fi
SITE1=""
for d in "${DOMAIN_LIST[@]}"; do [[ "$d" != "$FHIR_HOST" ]] && { SITE1="$d"; break; }; done
if [[ $NGINX -eq 1 ]] && command -v curl >/dev/null; then
  C=(curl -fsS -A medhive-setup-test --max-time 5)
  if [[ -n "$HTTP_PORT" ]]; then
    if "${C[@]}" "http://127.0.0.1:$HTTP_PORT/fhir/Patient?identifier=SETUPTEST0&_pretty=false" | grep -q '"total":1'; then
      echo "   FHIR :$HTTP_PORT  OK (via nginx; HL7 patient visible over FHIR)"
    else echo "   FHIR :$HTTP_PORT  FAILED"; FAIL=1; fi
  fi
  if [[ $TLS -eq 1 ]]; then
    TARGET="https://127.0.0.1:$HTTPS_PORT/"; RES=()
    [[ -n "$SITE1" ]] && { TARGET="https://$SITE1:$HTTPS_PORT/"; RES=(--resolve "$SITE1:$HTTPS_PORT:127.0.0.1"); }
    if [[ $NO_WEBSITE -eq 0 ]]; then
      if "${C[@]}" -k "${RES[@]}" "$TARGET" | grep -qF "$ORG_NAME"; then echo "   Website :$HTTPS_PORT OK (HTTPS via nginx)"; else echo "   Website :$HTTPS_PORT FAILED"; FAIL=1; fi
    fi
    if [[ -n "$FHIR_HOST" ]]; then
      if "${C[@]}" -k --resolve "$FHIR_HOST:$HTTPS_PORT:127.0.0.1" "https://$FHIR_HOST:$HTTPS_PORT/fhir/metadata" | grep -q CapabilityStatement; then
        echo "   FHIR https://$FHIR_HOST OK"; else echo "   FHIR https://$FHIR_HOST FAILED"; FAIL=1; fi
    fi
  elif [[ $NO_WEBSITE -eq 0 ]]; then
    if "${C[@]}" "http://127.0.0.1/" | grep -qF "$ORG_NAME"; then echo "   Website :80 OK"; else echo "   Website :80 FAILED"; FAIL=1; fi
  fi
  # what a scanner sees: nginx, not Go
  SRV=$(curl -sI --max-time 5 -A medhive-setup-test "http://127.0.0.1/" | tr -d '\r' | awk -F': ' 'tolower($1)=="server"{print $2}')
  BAD=""
  if exec 4<>/dev/tcp/127.0.0.1/80 2>/dev/null; then
    printf 'GARBAGE\r\n\r\n' >&4; BAD=$(timeout 3 cat <&4 | tr -d '\r' || true); exec 4>&-
  fi
  if [[ "$SRV" == "nginx" && "$BAD" == *"<center>nginx</center>"* && "$BAD" != *"text/plain; charset=utf-8"* ]]; then
    echo "   Fingerprint: Server: nginx, malformed requests answered by nginx  OK"
  else echo "   Fingerprint check FAILED (Server: '${SRV:-none}')"; FAIL=1; fi
elif command -v curl >/dev/null; then
  if [[ -n "$HTTP_PORT" ]]; then
    HOSTHDR=(); [[ -n "$FHIR_HOST" ]] && HOSTHDR=(-H "Host: $FHIR_HOST")
    if curl -fsS -A medhive-setup-test "${HOSTHDR[@]}" "http://127.0.0.1:$HTTP_PORT/fhir/Patient?identifier=SETUPTEST0&_pretty=false" | grep -q '"total":1'; then
      echo "   FHIR :$HTTP_PORT  OK (HL7 patient visible over FHIR)"
    else echo "   FHIR :$HTTP_PORT  FAILED"; FAIL=1; fi
    if [[ $NO_WEBSITE -eq 0 ]]; then
      if curl -fsS -A medhive-setup-test "http://127.0.0.1:$HTTP_PORT/" | grep -qF "$ORG_NAME"; then
        echo "   Website :$HTTP_PORT OK"; else echo "   Website :$HTTP_PORT FAILED"; FAIL=1; fi
    fi
  fi
  if [[ $TLS -eq 1 ]]; then
    if curl -fsSk -A medhive-setup-test -o /dev/null "https://127.0.0.1:$HTTPS_PORT/"; then
      echo "   HTTPS :$HTTPS_PORT OK"; else echo "   HTTPS :$HTTPS_PORT FAILED"; FAIL=1; fi
  fi
fi

PUBIP=$(curl -fsS -m 3 http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address 2>/dev/null || hostname -I | awk '{print $1}')
echo
info "medhive is running as \"$ORG_NAME\""
echo "   HL7/MLLP : ${HL7_PORTS:-disabled}"
if [[ ${#DOMAIN_LIST[@]} -gt 0 ]]; then
  for d in "${DOMAIN_LIST[@]}"; do
    if [[ "$d" == "$FHIR_HOST" ]]; then echo "   FHIR     : https://$d/fhir"; else echo "   Website  : https://$d/"; fi
  done
  echo "   DNS      : A records for ${DOMAIN_LIST[*]} -> $PUBIP"
else
  [[ -n "$HTTP_PORT" ]] && echo "   HTTP     : http://$PUBIP:$HTTP_PORT/ (website)  http://$PUBIP:$HTTP_PORT/fhir (FHIR)"
  [[ $TLS -eq 1 ]] && echo "   HTTPS    : https://$PUBIP:$HTTPS_PORT/"
fi
cat <<EOF
   Log      : $LOGDIR/medhive.json   (smoke-test entries come from 127.0.0.1 / MRN SETUPTEST0)
   Seed key : $ETC/medhive.env  (back it up: same key = same fake patients, staff and canaries)

   Watch:   tail -f $LOGDIR/medhive.json | jq -c '{protocol,eventid,src_ip,uri,username,canary_mrns,canary_user}'
   Status:  systemctl status $SVC    Logs: journalctl -u $SVC -f
EOF
[[ $NGINX -eq 1 ]] && echo "   Front:   nginx serves the web ports and forwards to medhive on $INTERNAL; HL7 goes straight to medhive"
true
[[ $FAIL -eq 0 ]] || warn "One or more smoke tests failed; check journalctl -u $SVC"
