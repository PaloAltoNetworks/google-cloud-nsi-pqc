#!/usr/bin/env bash
# ==============================================================================
# PQC lab - Host 2 (pqc-compromised-host, 20.0.1.3) GCE startup script.
#
# Simulates an insider threat / compromised workload that tries to exfiltrate data
# over unsanctioned experimental PQC (FrodoKEM / BIKE / HQC) - Use Case 3.
#
#   * installs curl / openssl / tcpdump
#   * downloads pqc-check (static Go binary) from the GitHub URL in the instance
#     metadata 'pqc-check-url' to /usr/local/bin/pqc-check-v4-ips-linux-amd64
#     (+ symlink /usr/local/bin/pqc-check)
#   * installs /usr/local/bin/get-pqc-check so the download can be repeated later
#     (e.g. if the repository was not public yet when the VM booted)
#
# Runs on every boot (idempotent). Log: /var/log/pqc-lab-bootstrap.log
# ==============================================================================
set -uo pipefail

LOG_FILE=/var/log/pqc-lab-bootstrap.log
exec > >(tee -a "$LOG_FILE") 2>&1
echo "[$(date -u '+%FT%TZ')] pqc-compromised-host bootstrap started"

retry() {
  local n=0
  until "$@"; do
    n=$((n + 1)); [ "$n" -ge 6 ] && { echo "[ERROR] failed after $n attempts: $*"; return 1; }
    echo "[WARN] retry $n: $*"; sleep $((n * 10))
  done
}

export DEBIAN_FRONTEND=noninteractive
if ! command -v tcpdump >/dev/null 2>&1; then
  retry apt-get update -y
  retry apt-get install -y curl openssl ca-certificates tcpdump dnsutils
fi

# Re-usable downloader (students can run: sudo get-pqc-check [url]).
cat >/usr/local/bin/get-pqc-check <<'EOF'
#!/usr/bin/env bash
# get-pqc-check [url] - (re)download pqc-check to /usr/local/bin.
set -uo pipefail
DEST=/usr/local/bin/pqc-check-v4-ips-linux-amd64
URL="${1:-$(curl -sf -H 'Metadata-Flavor: Google' \
  http://metadata.google.internal/computeMetadata/v1/instance/attributes/pqc-check-url || true)}"
[ -n "$URL" ] || { echo "no URL (pass one, or set instance metadata pqc-check-url)" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
if curl -fsSL --retry 5 --retry-delay 5 -o "$DEST.tmp" "$URL" && head -c 4 "$DEST.tmp" | grep -q 'ELF'; then
  mv "$DEST.tmp" "$DEST"; chmod 755 "$DEST"; ln -sf "$DEST" /usr/local/bin/pqc-check
  echo "pqc-check installed: $DEST (symlink /usr/local/bin/pqc-check)"
else
  rm -f "$DEST.tmp"
  echo "download failed from $URL (repository private / no internet?)" >&2; exit 1
fi
EOF
chmod 755 /usr/local/bin/get-pqc-check

if [ -x /usr/local/bin/pqc-check-v4-ips-linux-amd64 ]; then
  echo "pqc-check already installed"
else
  /usr/local/bin/get-pqc-check || echo "[WARN] pqc-check not installed yet - run 'sudo get-pqc-check' later"
fi

# A fake "sensitive" file the attacker would exfiltrate (lab storytelling only).
mkdir -p /opt/exfil
[ -f /opt/exfil/customer-records.csv ] || printf 'id,name,card\n1,Alice,4111-XXXX-XXXX-1111\n2,Bob,5500-XXXX-XXXX-0004\n' >/opt/exfil/customer-records.csv

echo "[$(date -u '+%FT%TZ')] pqc-compromised-host bootstrap completed"
