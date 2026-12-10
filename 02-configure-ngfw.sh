#!/usr/bin/env bash
# =====================================================================================
# 02-configure-ngfw.sh - PQC lab step 2: finish the firewall configuration over the XML API.
#
# The loopbacks (= ILB forwarding-rule IPs), logical router, zones, address objects and
# security policy are already in bootstrap.xml (rendered by Terraform). What can NOT be in
# bootstrap.xml are certificates with private keys: PAN-OS stores a key encrypted with its
# master key only when it is imported over the API / web UI - a plain PEM key in
# bootstrap.xml breaks every commit ("failed to load: can't get key").
#
# For every firewall (<prefix>panw-firewall-*):
#   1. pre-checks   XML API login, chassis ready, mode normal, no running job, last commit OK,
#                   loopbacks from bootstrap.xml present
#   2. certs        import the Terraform-generated certificates (terraform output
#                   decryption_bundle), keys protected with a one-time passphrase:
#                     decrypt-root-ca        certificate only  -> Trusted Root CA
#                     ngfw-forward-trust     cert + key        -> Forward Trust Certificate
#                     ngfw-forward-untrust   cert + key        -> Forward Untrust Certificate
#   3. commit
#   4. content      install the latest Applications & Threats content (PQC signatures
#                   93487-93506 need >= 8692) and antivirus             (skip: --no-content)
#
# Decryption profiles / decryption rules / PQC signature exceptions are NOT created - the
# students build them in the lab (README.md, Modules 2-5).
#
# Usage:
#   ./02-configure-ngfw.sh [--firewall <name|ip>] [--no-content] [--wait]
#                          [--producer-project P] [--region R] [--prefix X]
# Exit code: number of failed checks / steps (0 = all good).
# =====================================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$ROOT/lib/common.sh"
# shellcheck source=lib/fwapi.sh
. "$ROOT/lib/fwapi.sh"

ONLY_FW="" CONTENT=1 WAIT=0
WAIT_MIN="${WAIT_MIN:-25}"
while [ $# -gt 0 ]; do
  case "$1" in
    --firewall)         ONLY_FW="${2:?--firewall needs a value}"; shift ;;
    --no-content)       CONTENT=0 ;;
    --wait)             WAIT=1 ;;
    --producer-project) PRODUCER_PROJECT="${2:?}"; shift ;;
    --region)           REGION="${2:?}"; shift ;;
    --prefix)           PREFIX="${2-}"; shift ;;
    -h|--help)          sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 64 ;;
  esac
  shift
done

need gcloud curl python3 openssl terraform
load_lab_env
read_password

ROOT_CA="decrypt-root-ca"
FT="ngfw-forward-trust"
FU="ngfw-forward-untrust"

# ---------------------------------------------------------------------- certificate bundle
hdr "Decryption certificates (terraform output decryption_bundle)"
mkdir -p "$W/b"
[ "$(tfout decryption_bundle | X bundle "$W/b")" = "ok" ] \
  || die "terraform output decryption_bundle not available - run ./deploy.sh (producer) first"
openssl verify -CAfile "$W/b/root.pem" "$W/b/trust.crt" >/dev/null 2>&1 \
  || die "forward-trust certificate does not chain to the root CA"
for f in trust untrust; do
  [ "$(openssl x509 -in "$W/b/$f.crt" -noout -pubkey | openssl sha256)" = \
    "$(openssl pkey -in "$W/b/$f.key" -pubout 2>/dev/null | openssl sha256)" ] \
    || die "forward-$f key does not match its certificate"
done
# One-time passphrase (PAN-OS: max 31 characters) protects the keys sent to the import API.
openssl rand -hex 12 | tr -d '\n' >"$W/b/pp"
for f in trust untrust; do
  openssl pkey -in "$W/b/$f.key" -aes256 -passout "file:$W/b/pp" >"$W/b/$f.enc" 2>/dev/null \
    || die "cannot encrypt the forward-$f key"
  cat "$W/b/$f.crt" "$W/b/$f.enc" >"$W/b/$f.pem"
  rm -f "$W/b/$f.key" "$W/b/$f.enc"
done
ok "forward-trust chains to the root CA, keys match their certificates"
ok "root CA: $(openssl x509 -in "$W/b/root.pem" -noout -subject | sed 's/^subject= *//')"

fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 2>/dev/null | cut -d= -f2; }

import_cert() {  # import_cert <name> <certificate|keypair> <pem file>
  local name="$1" cat="$2" file="$3" r
  local args=(-F "key=<$W/key-$IP" -F type=import -F "category=$cat" -F "certificate-name=$name" -F format=pem)
  [ "$cat" = "keypair" ] && args+=(-F "passphrase=<$W/b/pp")
  r="$(curl -sk -m 120 "${args[@]}" -F "file=@$file" "https://$IP/api/" 2>/dev/null)"
  if [ "$(printf '%s' "$r" | X status)" = "success" ]; then ok "$NAME: imported $name"
  else bad "$NAME: import $name failed: $(printf '%s' "$r" | X msg)"; return 1; fi
}

# ---------------------------------------------------------------------- pre-checks
precheck() {
  local limit=60 sw mode lc lb
  [ "$WAIT" = 1 ] && limit=$((WAIT_MIN * 60))
  if ! wait_api "$limit"; then
    bad "$NAME ($IP): XML API not reachable / login failed / chassis not ready - run ./01-verify-lab.sh --wait first"
    return 1
  fi
  read -r sw mode <<<"$(sysinfo sw-version operational-mode)"
  [ "$mode" = "normal" ] || { bad "$NAME: operational mode '$mode' (expected normal)"; return 1; }
  ok "$NAME ($IP): API login OK, chassis ready, PAN-OS $sw"
  [ "$(X verge "$sw" "$PQC_MIN_PANOS")" = "yes" ] \
    || note "$NAME: PAN-OS $sw < $PQC_MIN_PANOS - the PQC options will be missing in the decryption profile"
  wait_idle 300 || true
  lc="$(op '<show><jobs><all></all></jobs></show>' | X lastcommit)"
  case "$lc" in
    none) note "$NAME: no commit job yet" ;;
    *" FIN OK "*|*" FIN OK") ok "$NAME: last commit OK" ;;
    *) bad "$NAME: last commit FAILED: $(printf '%s' "$lc" | cut -d' ' -f5- | cut -c1-300)"; return 1 ;;
  esac
  lb="$(cfg get "/config/devices/entry[@name='localhost.localdomain']/network/interface/loopback/units" \
        | grep -o "entry name=\"loopback\.[0-9]*\"" | wc -l | tr -d ' ')"
  if [ "${lb:-0}" -gt 0 ]; then ok "$NAME: $lb loopback interface(s) from bootstrap.xml present"
  else bad "$NAME: no loopback interfaces - bootstrap.xml was not applied (see ./01-verify-lab.sh)"; return 1; fi
  return 0
}

# ---------------------------------------------------------------------- step: certs
step_certs() {
  local cur spec name file haskey state want have cat e=0
  cur="$(cfg get /config/shared/certificate | X certs "$W")"
  for spec in "$ROOT_CA:root.pem:no" "$FT:trust.pem:yes" "$FU:untrust.pem:yes"; do
    IFS=: read -r name file haskey <<<"$spec"
    state="$(printf '%s\n' "$cur" | awk -v n="$name" '$1 == n {print $2}')"
    want="$(fp "$W/b/$file")"; have="$(fp "$W/cur-$name.pem")"
    if [ -n "$have" ] && [ "$want" = "$have" ] && { [ "$haskey" = "no" ] || [ "$state" = "encrypted" ]; }; then
      if [ "$haskey" = "yes" ]; then ok "$NAME: $name already present (key stored encrypted)"
      else ok "$NAME: $name already present"; fi
      continue
    fi
    cat=certificate; [ "$haskey" = "yes" ] && cat=keypair
    import_cert "$name" "$cat" "$W/b/$file" || e=1
  done
  [ "$e" = 0 ] || return 1

  if [ "$(cfg get /config/shared/ssl-decrypt | X sslwired "$FT" "$FU" "$ROOT_CA")" = "yes" ]; then
    ok "$NAME: ssl-decrypt already uses $FT / $FU and trusts $ROOT_CA"
  elif cfg set /config/shared/ssl-decrypt \
      "<forward-trust-certificate><rsa>$FT</rsa></forward-trust-certificate><forward-untrust-certificate><rsa>$FU</rsa></forward-untrust-certificate><trusted-root-CA><member>$ROOT_CA</member></trusted-root-CA>" \
      | X status | grep -q success; then
    ok "$NAME: SSL Forward Proxy: Forward Trust = $FT, Forward Untrust = $FU, Trusted Root CA = $ROOT_CA"
  else
    bad "$NAME: could not set ssl-decrypt"; return 1
  fi
}


# ---------------------------------------------------------------------- step: content
# Antivirus is only offered once threat content is installed, so content goes first.
update_one() {  # update_one <api-name> <label> <system-info-field>
  local t="$1" label="$2" field="$3" chk latest dl cur r tries=0
  wait_idle 900 || true
  while :; do
    chk="$(T=180 op "<request><$t><upgrade><check></check></upgrade></$t></request>")"
    [ "$(printf '%s' "$chk" | X status)" = "success" ] \
      || { bad "$NAME: $label update check failed: $(printf '%s' "$chk" | X msg) (DNS / internet from mgmt?)"; return 1; }
    read -r latest dl cur <<<"$(printf '%s' "$chk" | X latest)"
    [ "$latest" != "none" ] && break
    tries=$((tries + 1))
    [ "$tries" -ge 20 ] && { bad "$NAME: no $label version offered"; return 1; }
    [ "$tries" = 1 ] && note "$NAME: $label not offered yet - re-checking for up to 10 min"
    sleep 30
  done
  if [ "$latest" = "$cur" ]; then ok "$NAME: $label $cur is the latest"; return 0; fi
  if [ "$dl" != "yes" ]; then
    r="$(T=180 op "<request><$t><upgrade><download><latest/></download></upgrade></$t></request>")"
    [ "$(printf '%s' "$r" | X status)" = "success" ] || { bad "$NAME: $label download refused: $(printf '%s' "$r" | X msg)"; return 1; }
    wait_job "$(printf '%s' "$r" | X job)" 1200 "$label $latest downloaded" || return 1
  fi
  wait_idle 900 || true
  # The update schedule (bootstrap.xml) may have installed it in the meantime.
  if [ "$(sysinfo "$field")" = "$latest" ]; then ok "$NAME: $label $latest installed (by the update schedule)"; return 0; fi
  r="$(T=180 op "<request><$t><upgrade><install><version>latest</version></install></upgrade></$t></request>")"
  if [ -z "$(printf '%s' "$r" | X job)" ]; then
    # PAN-OS 12.x may answer "Command succeeded with no output" and still start the job.
    sleep 15; wait_idle 1800 || true
    if [ "$(sysinfo "$field")" = "$latest" ]; then ok "$NAME: $label $latest installed"; return 0; fi
    bad "$NAME: $label install refused: $(printf '%s' "$r" | X msg)"; return 1
  fi
  wait_job "$(printf '%s' "$r" | X job)" 1800 "$label $latest installed"
}

step_content() {
  local app
  update_one content "Applications & Threats content" app-version || return 1
  if licenses | grep -qi 'threat prevention'; then
    update_one anti-virus antivirus av-version || true
  else
    note "$NAME: no Threat Prevention licence - antivirus skipped"
  fi
  app="$(sysinfo app-version)"
  if [ "$(X verge "${app%%-*}" "$PQC_MIN_CONTENT")" = "yes" ]; then
    ok "$NAME: content $app includes the PQC signatures (Threat IDs 93487-93506)"
  else
    bad "$NAME: content $app is below $PQC_MIN_CONTENT - the PQC signatures are missing"
  fi
}

# ---------------------------------------------------------------------- main
FWS="$(list_firewalls "$ONLY_FW")"
[ -n "$FWS" ] || die "No firewall found (${P}panw-firewall-* in $PRODUCER_PROJECT${ONLY_FW:+, filter $ONLY_FW})"
echo "Producer: $PRODUCER_PROJECT   Region: $REGION   Firewalls: $(printf '%s\n' "$FWS" | wc -l | tr -d ' ')"

FAILED_FWS=""
while IFS=, read -r NAME zone status pub priv; do
  [ -n "$NAME" ] || continue
  IP="${pub:-$priv}"
  hdr "$NAME ($zone, $IP)"
  before=$FAIL
  if [ "$status" != "RUNNING" ]; then bad "$NAME is $status"; FAILED_FWS="$FAILED_FWS $NAME"; continue; fi
  if ! precheck; then FAILED_FWS="$FAILED_FWS $NAME"; continue; fi
  if step_certs && commit; then
    if [ "$CONTENT" = 1 ]; then step_content; else note "$NAME: content update skipped (--no-content)"; fi
  else
    note "$NAME: content step skipped (certificate step failed)"
  fi
  [ "$FAIL" -gt "$before" ] && FAILED_FWS="$FAILED_FWS $NAME"
done <<<"$FWS"

echo
if [ "$FAIL" -eq 0 ]; then
  printf '\033[1;32mAll firewall(s) configured.\033[0m\n'
  echo
  echo "Next step:   ./03-trust-ca.sh     (the lab VMs trust the decryption root CA)"
else
  printf '\033[1;31m%s problem(s)\033[0m -%s\n' "$FAIL" "${FAILED_FWS:+ firewall(s):$FAILED_FWS}"
  echo "Fix the problem(s) and re-run ./02-configure-ngfw.sh (it is safe to re-run)."
fi
exit "$FAIL"

