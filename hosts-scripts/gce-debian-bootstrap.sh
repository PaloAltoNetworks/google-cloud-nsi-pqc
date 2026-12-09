#!/usr/bin/env bash
# ==============================================================================
# GCE Debian Bootstrap Startup Script: PANW PQC Lab Web Server & Test Host
# ==============================================================================
# Purpose:
#   1. Generates a self-signed RSA-2048 server certificate (with GCE IP SANs)
#      and exports PKCS#12 (.p12) + PEM (.crt) artifacts to /tmp for download.
#   2. Configures and starts Nginx using CLASSICAL cryptography only
#      (no PQC key exchange on the backend server), ready for PAN-OS NGFW
#      SSL Inbound Inspection & Quantum-Safe Cipher Translation testing.
#   3. Downloads the pqc-check-v4-ips-linux-amd64 tool from a public GitHub URL.
#
# Usage as GCE User Data (startup-script):
#   gcloud compute instances create pqc-lab-debian-web \
#     --image-family=debian-12 --image-project=debian-cloud \
#     --metadata-from-file=startup-script=gce-debian-bootstrap.sh
# ==============================================================================

set -euo pipefail

# --- Configuration Placeholders (Update before deployment) --------------------
GITHUB_TOOL_URL="https://github.com/YOUR_ORG_OR_USER/YOUR_REPO/releases/latest/download/pqc-check-v4-ips-linux-amd64"
PQC_TOOL_NAME="pqc-check-v4-ips-linux-amd64"
CERT_CN="pqc-test.lab.local"
# Optional: set an additional SAN IP (e.g., NGFW public/VIP address if applicable)
EXTRA_SAN_IP=""
P12_PASSWORD="Pal0Alt0Lab!"

LOG_FILE="/var/log/pqc-lab-bootstrap.log"
exec > >(tee -a "${LOG_FILE}") 2>&1
echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] Starting GCE Debian PQC Lab bootstrap..."

# --- 1. Install Required Packages ---------------------------------------------
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y nginx openssl curl

# --- 2. Gather GCE Metadata IPs for Certificate SAN ---------------------------
METADATA_URL="http://metadata.google.internal/computeMetadata/v1/instance"
INTERNAL_IP=$(curl -sf -H "Metadata-Flavor: Google" "${METADATA_URL}/network-interfaces/0/ip" || hostname -I | awk '{print $1}')
EXTERNAL_IP=$(curl -sf -H "Metadata-Flavor: Google" "${METADATA_URL}/network-interfaces/0/access-configs/0/external-ip" || true)
INSTANCE_NAME=$(curl -sf -H "Metadata-Flavor: Google" "${METADATA_URL}/name" || hostname)

SAN_LIST="DNS:${CERT_CN},DNS:${INSTANCE_NAME}"
if [[ -n "${INTERNAL_IP}" ]]; then
  SAN_LIST="${SAN_LIST},IP:${INTERNAL_IP}"
fi
if [[ -n "${EXTERNAL_IP}" ]]; then
  SAN_LIST="${SAN_LIST},IP:${EXTERNAL_IP}"
fi
if [[ -n "${EXTRA_SAN_IP}" ]]; then
  SAN_LIST="${SAN_LIST},IP:${EXTRA_SAN_IP}"
fi

echo "Detected Internal IP : ${INTERNAL_IP:-none}"
echo "Detected External IP : ${EXTERNAL_IP:-none}"
echo "Certificate SANs     : ${SAN_LIST}"

# --- 3. Generate Classical Self-Signed Certificate & Export to /tmp -----------
SSL_DIR="/etc/nginx/ssl"
mkdir -p "${SSL_DIR}"

if [[ ! -f "${SSL_DIR}/server.key" || ! -f "${SSL_DIR}/server.crt" ]]; then
  echo "Generating RSA-2048 self-signed certificate..."
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
    -keyout "${SSL_DIR}/server.key" \
    -out "${SSL_DIR}/server.crt" \
    -subj "/CN=${CERT_CN}" \
    -addext "subjectAltName=${SAN_LIST}"
  chmod 600 "${SSL_DIR}/server.key"
  chmod 644 "${SSL_DIR}/server.crt"
else
  echo "Existing certificate found in ${SSL_DIR}, skipping regeneration."
fi

# Export PKCS#12 (.p12) for PAN-OS NGFW SSL Inbound Inspection import
openssl pkcs12 -export \
  -out "/tmp/ngfw-inbound-cert.p12" \
  -inkey "${SSL_DIR}/server.key" \
  -in "${SSL_DIR}/server.crt" \
  -passout "pass:${P12_PASSWORD}"

# Copy public cert to /tmp for optional browser/client trust import
cp "${SSL_DIR}/server.crt" "/tmp/server.crt"
chmod 644 /tmp/ngfw-inbound-cert.p12 /tmp/server.crt

echo "Exported /tmp/ngfw-inbound-cert.p12 (password: ${P12_PASSWORD}) and /tmp/server.crt"

# --- 4. Configure Nginx with Legacy / Classical Cryptography Only -------------
# Note: Keeping TLSv1.2 + TLSv1.3 with classical curves (X25519/P-256/P-384)
# prevents PAN-OS from marking the backend as TLS13_UNSUPPORTED in exclude-cache,
# while ensuring the backend itself never negotiates PQC (ML-KEM).
cat <<'EOF' > /etc/nginx/sites-available/default
log_format tls_debug '$remote_addr - [$time_local] "$request" $status '
                     'tls=$ssl_protocol cipher=$ssl_cipher';

server {
    listen 80 default_server;
    listen 443 ssl default_server;
    server_name _;

    ssl_certificate /etc/nginx/ssl/server.crt;
    ssl_certificate_key /etc/nginx/ssl/server.key;

    # Classical cryptography only (no PQC / ML-KEM on the backend server)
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

cat <<EOF > /var/www/html/index.html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>PANW PQC Lab - Legacy Backend Server</title>
</head>
<body>
  <h1>PANW PQC Lab: Legacy Debian Web Server</h1>
  <p><strong>Hostname:</strong> ${INSTANCE_NAME}</p>
  <p><strong>Internal IP:</strong> ${INTERNAL_IP:-N/A}</p>
  <p><strong>Backend Crypto:</strong> Classical TLS Only (No PQC / No ML-KEM)</p>
</body>
</html>
EOF

nginx -t
systemctl enable nginx
systemctl restart nginx
echo "Nginx configured and started successfully."

# --- 5. Download pqc-check Tool from Public GitHub Link -----------------------
TOOL_DEST="/usr/local/bin/${PQC_TOOL_NAME}"

echo "Attempting to download ${PQC_TOOL_NAME} from ${GITHUB_TOOL_URL}..."
if [[ "${GITHUB_TOOL_URL}" == *"YOUR_ORG_OR_USER/YOUR_REPO"* ]]; then
  echo "WARNING: GITHUB_TOOL_URL is still set to placeholder '${GITHUB_TOOL_URL}'. Skipping download."
else
  if curl -fSL --retry 3 --retry-delay 2 -o "${TOOL_DEST}" "${GITHUB_TOOL_URL}"; then
    chmod +x "${TOOL_DEST}"
    ln -sf "${TOOL_DEST}" /usr/local/bin/pqc-check
    cp "${TOOL_DEST}" "/tmp/${PQC_TOOL_NAME}"
    chmod +x "/tmp/${PQC_TOOL_NAME}"
    echo "Downloaded ${PQC_TOOL_NAME} to ${TOOL_DEST} (and /tmp/${PQC_TOOL_NAME})."
  else
    echo "WARNING: Failed to download ${PQC_TOOL_NAME} from ${GITHUB_TOOL_URL}."
  fi
fi

echo "[$(date -u '+%Y-%m-%dT%H:%M:%SZ')] GCE Debian PQC Lab bootstrap completed."
