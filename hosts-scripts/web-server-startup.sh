#!/usr/bin/env bash
# ==============================================================================
# PQC lab - Host 1 (pqc-web-server, 20.0.1.2) GCE startup script.
#
#   1. nginx with CLASSICAL cryptography only (TLS 1.2/1.3, X25519/P-256/P-384, no
#      ML-KEM) - the legacy internal application for Use Case 2 (SSL Inbound Inspection).
#   2. Self-signed RSA-2048 server certificate (SANs: lab name, hostname, internal and
#      public IP), exported as /tmp/ngfw-inbound-cert.p12 for the NGFW import.
#   3. pqc-check helper (also on this host, for Use Case 2 CLI checks) - optional.
#
# The system curl (OpenSSL 3.0.x on Debian 12) has no PQC support: it is the legacy
# outbound client of Use Case 1.
#
# Runs on every boot (idempotent). Log: /var/log/pqc-lab-bootstrap.log
# Metadata: pqc-check-url  download URL of pqc-check
# ==============================================================================
set -uo pipefail

LOG_FILE=/var/log/pqc-lab-bootstrap.log
exec > >(tee -a "$LOG_FILE") 2>&1
echo "[$(date -u '+%FT%TZ')] pqc-web-server bootstrap started"

CERT_CN="pqc-test.lab.local"
P12_PASSWORD="Pal0Alt0Lab!"
SSL_DIR=/etc/nginx/ssl
MD="http://metadata.google.internal/computeMetadata/v1/instance"
md() { curl -sf -H "Metadata-Flavor: Google" "$MD/$1" || true; }

retry() {
  local n=0
  until "$@"; do
    n=$((n + 1)); [ "$n" -ge 6 ] && { echo "[ERROR] failed after $n attempts: $*"; return 1; }
    echo "[WARN] retry $n: $*"; sleep $((n * 10))
  done
}

# --- 1. packages ---------------------------------------------------------------
export DEBIAN_FRONTEND=noninteractive
if ! command -v nginx >/dev/null 2>&1; then
  retry apt-get update -y
  retry apt-get install -y nginx openssl curl ca-certificates tcpdump
fi

# --- 2. certificate ------------------------------------------------------------
INTERNAL_IP="$(md network-interfaces/0/ip)"
EXTERNAL_IP="$(md network-interfaces/0/access-configs/0/external-ip)"
INSTANCE_NAME="$(md name)"; INSTANCE_NAME="${INSTANCE_NAME:-$(hostname)}"
SAN="DNS:${CERT_CN},DNS:${INSTANCE_NAME}"
[ -n "$INTERNAL_IP" ] && SAN="${SAN},IP:${INTERNAL_IP}"
[ -n "$EXTERNAL_IP" ] && SAN="${SAN},IP:${EXTERNAL_IP}"
echo "internal=${INTERNAL_IP:-none} external=${EXTERNAL_IP:-none} SAN=${SAN}"

mkdir -p "$SSL_DIR"
# Re-issue when the public IP is not in the certificate any more (VM stop/start).
if [ -f "$SSL_DIR/server.crt" ] && [ -n "$EXTERNAL_IP" ] \
   && ! openssl x509 -in "$SSL_DIR/server.crt" -noout -text | grep -q "IP Address:${EXTERNAL_IP}"; then
  echo "public IP changed - re-issuing the server certificate"
  rm -f "$SSL_DIR/server.crt" "$SSL_DIR/server.key"
fi
if [ ! -s "$SSL_DIR/server.key" ] || [ ! -s "$SSL_DIR/server.crt" ]; then
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout "$SSL_DIR/server.key" -out "$SSL_DIR/server.crt" \
    -subj "/CN=${CERT_CN}" -addext "subjectAltName=${SAN}"
  chmod 600 "$SSL_DIR/server.key"; chmod 644 "$SSL_DIR/server.crt"
fi

# PKCS#12 bundle for the NGFW (Use Case 2: Device > Certificate Management > Import).
openssl pkcs12 -export -out /tmp/ngfw-inbound-cert.p12 \
  -inkey "$SSL_DIR/server.key" -in "$SSL_DIR/server.crt" -passout "pass:${P12_PASSWORD}"
cp "$SSL_DIR/server.crt" /tmp/server.crt
chmod 644 /tmp/ngfw-inbound-cert.p12 /tmp/server.crt
echo "exported /tmp/ngfw-inbound-cert.p12 (password ${P12_PASSWORD}) and /tmp/server.crt"

# --- 3. nginx: classical crypto only -------------------------------------------
cat >/etc/nginx/sites-available/default <<'EOF'
log_format tls_debug '$remote_addr - [$time_local] "$request" $status '
                     'tls=$ssl_protocol cipher=$ssl_cipher curve=$ssl_curve';

server {
    listen 80 default_server;
    listen 443 ssl default_server;
    server_name _;

    ssl_certificate     /etc/nginx/ssl/server.crt;
    ssl_certificate_key /etc/nginx/ssl/server.key;

    # Classical cryptography only - no PQC / ML-KEM on the backend server.
    # TLSv1.3 stays enabled so PAN-OS does not cache the server as TLS13_UNSUPPORTED.
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:AES256-GCM-SHA384';
    ssl_ecdh_curve X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers on;

    access_log /var/log/nginx/tls_debug.log tls_debug;

    root /var/www/html;
    index index.html;

    location / {
        try_files $uri $uri/ =404;
    }
}
EOF

cat >/var/www/html/index.html <<EOF
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>PANW PQC Lab - Legacy Backend Server</title></head>
<body>
  <h1>Legacy Internal Application Server (Classical Crypto Only)</h1>
  <p><strong>Hostname:</strong> ${INSTANCE_NAME}</p>
  <p><strong>Internal IP:</strong> ${INTERNAL_IP:-N/A}</p>
  <p><strong>Backend crypto:</strong> TLS 1.2/1.3 with X25519 / P-256 / P-384 only (no ML-KEM)</p>
</body>
</html>
EOF

if nginx -t; then
  systemctl enable nginx
  systemctl restart nginx
  echo "nginx started (classical TLS only)"
else
  echo "[ERROR] nginx configuration test failed"
fi

# --- 4. pqc-check (optional on this host) ---------------------------------------
install_pqc_check() {
  local url dest=/usr/local/bin/pqc-check-v4-ips-linux-amd64
  url="$(md attributes/pqc-check-url)"
  [ -n "$url" ] || { echo "[WARN] no pqc-check-url metadata - skipping pqc-check"; return 0; }
  [ -x "$dest" ] && { echo "pqc-check already installed"; return 0; }
  if curl -fsSL --retry 5 --retry-delay 5 -o "$dest.tmp" "$url" && head -c 4 "$dest.tmp" | grep -q 'ELF'; then
    mv "$dest.tmp" "$dest"; chmod 755 "$dest"; ln -sf "$dest" /usr/local/bin/pqc-check
    echo "pqc-check installed from $url"
  else
    rm -f "$dest.tmp"
    echo "[WARN] could not download pqc-check from $url (repository not public yet?)"
  fi
}
install_pqc_check

# --- 5. tls-log helper (Use Case 2, Task 3.6) -----------------------------------
# The lab guide shows commands without file paths (the lab platform's editor breaks
# path words into separate lines), so students run: sudo tls-log [N]
cat >/usr/local/bin/tls-log <<'EOF'
#!/bin/bash
# tls-log [N] - last N HTTPS requests logged by nginx (default 5).
# Skips plain-HTTP / malformed requests from internet scanners (tls=-).
grep -v 'tls=-' /var/log/nginx/tls_debug.log | tail -n "${1:-5}"
EOF
chmod 755 /usr/local/bin/tls-log

echo "[$(date -u '+%FT%TZ')] pqc-web-server bootstrap completed"
