#!/usr/bin/env bash
# =====================================================================================
# lib/common.sh - shared helpers for 01-verify-lab.sh, 02-configure-ngfw.sh, 03-trust-ca.sh
#
# Sourced, not executed. Provides:
#   output helpers      ok / bad / note / hdr / die   (bad increments $FAIL)
#   lab settings        load_lab_env  -> PRODUCER_PROJECT CONSUMER_PROJECT REGION PREFIX P
#   terraform outputs   tfout <name>  (JSON, producer)
#   firewall discovery  list_firewalls -> CSV name,zone,status,mgmt-public-ip,mgmt-private-ip
#   XML API             fw_login / op / cfg / commit / wait_job   (per firewall: $IP, $NAME)
#   XML helper          X <cmd> ...  (python3 ElementTree - lib/xmlhelper.py)
#
# Secrets: the admin password and API keys are passed to curl from files in a private
# temp directory ($W) - never on the command line - and removed on exit.
# =====================================================================================

ROOT="${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
PRODUCER_DIR="$ROOT/producer"
CONSUMER_DIR="$ROOT/consumer"
FAIL=0
PQC_MIN_PANOS="12.1.2"
PQC_MIN_CONTENT="8692"

ok()   { printf '  \033[1;32m[OK]\033[0m   %s\n' "$*"; }
bad()  { printf '  \033[1;31m[FAIL]\033[0m %s\n' "$*"; FAIL=$((FAIL + 1)); }
note() { printf '  \033[1;33m[INFO]\033[0m %s\n' "$*"; }
hdr()  { printf '\n\033[1;34m%s\033[0m\n' "$*"; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

need() { local c; for c in "$@"; do command -v "$c" >/dev/null || die "$c not found"; done; }

X() { python3 "$ROOT/lib/xmlhelper.py" "$@"; }

umask 077
W="$(mktemp -d "${TMPDIR:-/tmp}/pqc-lab.XXXXXX")" || die "mktemp failed"
trap 'rm -rf "$W"' EXIT

# ---------------------------------------------------------------------- settings
tfvar() {  # tfvar <dir> <name>: simple string value from <dir>/terraform.tfvars
  [ -f "$1/terraform.tfvars" ] || return 0
  sed -n "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*\"\([^\"]*\)\".*$/\1/p" "$1/terraform.tfvars" | head -1
}
tfout() {  # tfout <name>: producer output as JSON ("" when unavailable)
  command -v terraform >/dev/null || return 0
  [ -d "$PRODUCER_DIR/.terraform" ] || return 0
  terraform -chdir="$PRODUCER_DIR" output -json "$1" 2>/dev/null || true
}
load_lab_env() {
  # Precedence: command line (already set) > keys/lab.env > terraform.tfvars > gcloud.
  local k v
  if [ -f "$ROOT/keys/lab.env" ]; then
    while IFS='=' read -r k v; do
      case "$k" in
        PRODUCER_PROJECT|CONSUMER_PROJECT|REGION|PREFIX|CONSUMER_VPC)
          [ -n "${!k:-}" ] || printf -v "$k" '%s' "$v" ;;
      esac
    done < <(grep -E '^[A-Z_]+=' "$ROOT/keys/lab.env")
  fi
  [ -n "${PRODUCER_PROJECT:-}" ] || PRODUCER_PROJECT="$(tfvar "$PRODUCER_DIR" project_id)"
  [ -n "${CONSUMER_PROJECT:-}" ] || CONSUMER_PROJECT="$(tfvar "$CONSUMER_DIR" project_id)"
  [ -n "${CONSUMER_PROJECT:-}" ] || CONSUMER_PROJECT="$(gcloud config get-value project 2>/dev/null || true)"
  [ -n "${REGION:-}" ]           || REGION="$(tfvar "$PRODUCER_DIR" region)"
  [ -n "${PREFIX:-}" ]           || PREFIX="$(tfvar "$PRODUCER_DIR" prefix)"
  [ -n "${CONSUMER_VPC:-}" ]     || CONSUMER_VPC="$(tfvar "$CONSUMER_DIR" consumer_vpc_name)"
  CONSUMER_VPC="${CONSUMER_VPC:-customer-vpc}"
  [ -n "${PRODUCER_PROJECT:-}" ] && [ -n "${REGION:-}" ] \
    || die "Cannot determine the producer project / region - run ./deploy.sh first, or pass --producer-project/--region"
  P="${PREFIX:+$PREFIX-}"
}

read_password() {
  if [ -n "${FW_PASSWORD:-}" ]; then
    printf '%s' "$FW_PASSWORD" >"$W/pw"
  elif [ -s "$ROOT/keys/admin_password" ]; then
    head -n1 "$ROOT/keys/admin_password" | tr -d '\r\n' >"$W/pw"
  elif [ -t 0 ]; then
    local _pw; read -r -s -p "Firewall admin password: " _pw; echo
    printf '%s' "$_pw" >"$W/pw"
  else
    die "No admin password: set FW_PASSWORD or provide keys/admin_password"
  fi
}

# ---------------------------------------------------------------------- firewalls
# CSV keeps empty columns: name,zone,status,public-ip,internal-ip (management = nic0).
list_firewalls() {  # list_firewalls [name|ip]
  local only="${1:-}" fws
  fws="$(gcloud compute instances list --project "$PRODUCER_PROJECT" --filter="name~^${P}panw-firewall-" \
    --format='csv[no-heading](name,zone.basename(),status,networkInterfaces[0].accessConfigs[0].natIP,networkInterfaces[0].networkIP)' 2>/dev/null)"
  [ -n "$only" ] && fws="$(printf '%s\n' "$fws" | awk -F, -v n="$only" '$1 == n || $4 == n || $5 == n')"
  printf '%s\n' "$fws" | sed '/^$/d'
}
