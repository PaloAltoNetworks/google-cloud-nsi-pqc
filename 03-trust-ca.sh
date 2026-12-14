#!/usr/bin/env bash
# =====================================================================================
# 03-trust-ca.sh - PQC lab step 3: make the two Debian lab VMs trust the decryption root CA.
#
# With SSL Forward Proxy (Use Case 1 / 3) the firewall re-signs server certificates with
# ngfw-forward-trust, an intermediate of the Terraform-generated root CA 'decrypt-root-ca'.
# The VMs must trust that root, otherwise curl / pqc-check fail with certificate errors.
#
# For pqc-web-server and pqc-compromised-host (consumer project), over IAP SSH:
#   * install the root CA as /usr/local/share/ca-certificates/ngfw-pqc-lab-root-ca.crt
#   * update-ca-certificates, then verify it is in /etc/ssl/certs/ca-certificates.crt
# Also: copy /tmp/ngfw-inbound-cert.p12 from pqc-web-server to keys/ (Use Case 2 import).
#
# Usage:
#   ./03-trust-ca.sh [--vm <name>]... [--consumer-project C] [--zone Z]
#   ./03-trust-ca.sh --remove        remove the root CA from the VMs again
# Exit code: number of failed steps.
# =====================================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$ROOT/lib/common.sh"

VMS=() ZONE="" REMOVE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --vm)               VMS+=("${2:?--vm needs a value}"); shift ;;
    --consumer-project) CONSUMER_PROJECT="${2:?}"; shift ;;
    --producer-project) PRODUCER_PROJECT="${2:?}"; shift ;;
    --region)           REGION="${2:?}"; shift ;;
    --zone)             ZONE="${2:?}"; shift ;;
    --remove)           REMOVE=1 ;;
    -h|--help)          sed -n '2,18p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 64 ;;
  esac
  shift
done
[ "${#VMS[@]}" -gt 0 ] || VMS=(pqc-web-server pqc-compromised-host)

need gcloud openssl terraform
load_lab_env
[ -n "${CONSUMER_PROJECT:-}" ] || die "consumer project unknown (pass --consumer-project)"

CA_NAME="ngfw-pqc-lab-root-ca.crt"
CA_FILE="$W/$CA_NAME"
terraform -chdir="$PRODUCER_DIR" output -raw root_ca_pem >"$CA_FILE" 2>/dev/null
[ -s "$CA_FILE" ] || cp "$ROOT/keys/ngfw-decrypt-root-ca.pem" "$CA_FILE" 2>/dev/null
openssl x509 -in "$CA_FILE" -noout >/dev/null 2>&1 \
  || die "root CA not available (terraform output root_ca_pem) - run ./deploy.sh first"
SUBJECT="$(openssl x509 -in "$CA_FILE" -noout -subject | sed 's/^subject= *//')"
FPR="$(openssl x509 -in "$CA_FILE" -noout -fingerprint -sha256 | cut -d= -f2)"
mkdir -p "$ROOT/keys"; cp "$CA_FILE" "$ROOT/keys/ngfw-decrypt-root-ca.pem"
echo "Consumer: $CONSUMER_PROJECT"
echo "Root CA:  $SUBJECT"
echo "SHA-256:  $FPR"

vm_zone() {
  [ -n "$ZONE" ] && { echo "$ZONE"; return; }
  gcloud compute instances list --project "$CONSUMER_PROJECT" --filter="name=$1" --format='value(zone.basename())' 2>/dev/null | head -1
}
ssh_vm() {  # ssh_vm <vm> <zone> <command>
  gcloud compute ssh "$1" --zone "$2" --project "$CONSUMER_PROJECT" --tunnel-through-iap --quiet \
    --command "$3" -- -o ConnectTimeout=30 -o StrictHostKeyChecking=no 2>&1
}
# scp_vm <zone> <src>... <dst>: gcloud compute scp over IAP, up to SCP_TRIES attempts (an IAP
# tunnel can time out once). The real gcloud error of the last attempt is kept in $SCP_ERR.
SCP_TRIES="${SCP_TRIES:-3}"
SCP_ERR=""
scp_vm() {
  local z="$1" n=1
  shift
  while :; do
    if SCP_ERR="$(gcloud compute scp "$@" --zone "$z" --project "$CONSUMER_PROJECT" \
                  --tunnel-through-iap --quiet --strict-host-key-checking=no 2>&1)"; then
      return 0
    fi
    [ "$n" -ge "$SCP_TRIES" ] && return 1
    note "copy attempt $n/$SCP_TRIES failed - retrying in 10 s"
    n=$((n + 1)); sleep 10
  done
}
show_err() { printf '%s\n' "$SCP_ERR" | grep -v '^\s*$' | tail -4 | sed 's/^/           /'; }

# Remote script, copied to the VM and run there: remote.sh install|remove
cat >"$W/pqc-trust-ca.sh" <<EOF
#!/bin/bash
set -e
CA=/usr/local/share/ca-certificates/$CA_NAME
if [ "\$1" = remove ]; then
  sudo rm -f "\$CA"; sudo update-ca-certificates --fresh >/dev/null 2>&1
  echo REMOVED; exit 0
fi
sudo install -m 0644 /tmp/$CA_NAME "\$CA"
sudo update-ca-certificates >/dev/null 2>&1
rm -f /tmp/$CA_NAME
if [ -e /etc/ssl/certs/${CA_NAME%.crt}.pem ] && grep -q "\$(sed -n 2p "\$CA")" /etc/ssl/certs/ca-certificates.crt; then
  echo TRUSTED
else
  echo NOT-TRUSTED
fi
command -v pqc-check >/dev/null && echo PQC=yes || echo PQC=no
openssl version
EOF

for vm in "${VMS[@]}"; do
  hdr "$vm"
  z="$(vm_zone "$vm")"
  [ -n "$z" ] || { bad "$vm not found in $CONSUMER_PROJECT"; continue; }
  files=("$W/pqc-trust-ca.sh")
  [ "$REMOVE" = 0 ] && files+=("$CA_FILE")
  if ! scp_vm "$z" "${files[@]}" "$vm:/tmp/"; then
    bad "$vm: copy over IAP SSH failed after $SCP_TRIES attempts:"
    show_err
    continue
  fi
  if [ "$REMOVE" = 1 ]; then
    out="$(ssh_vm "$vm" "$z" "bash /tmp/pqc-trust-ca.sh remove; rm -f /tmp/pqc-trust-ca.sh")"
    if printf '%s' "$out" | grep -q REMOVED; then ok "$vm: root CA removed"
    else bad "$vm: removal failed:"; printf '%s\n' "$out" | tail -5 | sed 's/^/           /'; fi
    continue
  fi
  out="$(ssh_vm "$vm" "$z" "bash /tmp/pqc-trust-ca.sh install; rm -f /tmp/pqc-trust-ca.sh")"
  if printf '%s\n' "$out" | grep -q '^TRUSTED'; then
    ok "$vm: root CA installed in the system trust store (/etc/ssl/certs/ca-certificates.crt)"
  else
    bad "$vm: root CA not trusted:"; printf '%s\n' "$out" | tail -5 | sed 's/^/           /'; continue
  fi
  if printf '%s\n' "$out" | grep -q '^PQC=yes'; then ok "$vm: pqc-check installed"
  else note "$vm: pqc-check not installed yet - on the VM run: sudo get-pqc-check"; fi
  note "$vm: $(printf '%s\n' "$out" | grep '^OpenSSL' | head -1) (classical client - no native PQC)"

  if [ "$vm" = "pqc-web-server" ]; then
    if scp_vm "$z" "$vm:/tmp/ngfw-inbound-cert.p12" "$ROOT/keys/ngfw-inbound-cert.p12"; then
      ok "$vm: copied /tmp/ngfw-inbound-cert.p12 to keys/ngfw-inbound-cert.p12 (Use Case 2, passphrase Pal0Alt0Lab!)"
      [ -n "${CLOUD_SHELL:-}" ] && note "download it to your laptop: cloudshell download keys/ngfw-inbound-cert.p12"
    else
      note "$vm: could not copy /tmp/ngfw-inbound-cert.p12 (startup script still running?):"
      show_err
    fi
  fi
done

echo
if [ "$FAIL" -eq 0 ] && [ "$REMOVE" = 0 ]; then
  printf '\033[1;32mThe lab environment is ready.\033[0m\n'
  WEB_IP="$(gcloud compute instances list --project "$CONSUMER_PROJECT" --filter="name=pqc-web-server" \
    --format='value(networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null || true)"
  FW_IP="$(list_firewalls | head -1 | cut -d, -f4)"
  echo "  Firewall web UI  : https://${FW_IP:-<firewall-mgmt-ip>}  (admin / password: cat keys/admin_password)"
  echo "  Web server (UC2) : https://${WEB_IP:-<pqc-web-server-public-ip>}"
  echo "  Compromised host : gcloud compute ssh pqc-compromised-host --tunnel-through-iap --project $CONSUMER_PROJECT"
  echo "Continue with the lab guide: Task 1.6 (tour the lab), then Modules 2-5 (the PQC use cases)."
elif [ "$FAIL" -ne 0 ]; then
  printf '\033[1;31m%s problem(s).\033[0m Re-run ./03-trust-ca.sh when fixed.\n' "$FAIL"
fi
exit "$FAIL"

