#!/usr/bin/env bash
# =====================================================================================
# 01-verify-lab.sh - PQC lab step 1: is the firewall up? (READ-ONLY)
#
#   GCP (producer)   firewall instances RUNNING, ILB forwarding rules = loopbacks rendered
#                    into bootstrap.xml, bootstrap.xml in the bucket, intercept deployment
#                    group + zonal deployments, ILB backend health (forwarding rule x firewall)
#   GCP (consumer)   customer VPC, intercept endpoint group + association, firewall policy
#                    associated with the VPC, lab VMs pqc-web-server / pqc-compromised-host
#   firewall (API)   per firewall: XML API login, chassis ready, PAN-OS >= 12.1.2, last
#                    commit OK, licences, Applications & Threats content >= 8692,
#                    decryption certificates (imported by 02-configure-ngfw.sh)
#
# Usage:
#   ./01-verify-lab.sh               all checks
#   ./01-verify-lab.sh --wait        right after ./deploy.sh: wait up to WAIT_MIN (25) min
#                                    for the firewall(s) to boot and become HEALTHY
#   ./01-verify-lab.sh --firewall <name|ip>   check only one firewall
#   ./01-verify-lab.sh --producer-project P --consumer-project C --region R --prefix X
# Exit code: number of failed checks (0 = ready for ./02-configure-ngfw.sh).
# =====================================================================================
set -uo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib/common.sh
. "$ROOT/lib/common.sh"
# shellcheck source=lib/fwapi.sh
. "$ROOT/lib/fwapi.sh"

WAIT=0 ONLY_FW=""
WAIT_MIN="${WAIT_MIN:-25}"
while [ $# -gt 0 ]; do
  case "$1" in
    --wait)             WAIT=1 ;;
    --firewall)         ONLY_FW="${2:?--firewall needs a value}"; shift ;;
    --producer-project) PRODUCER_PROJECT="${2:?}"; shift ;;
    --consumer-project) CONSUMER_PROJECT="${2:?}"; shift ;;
    --region)           REGION="${2:?}"; shift ;;
    --prefix)           PREFIX="${2-}"; shift ;;
    -h|--help)          sed -n '2,22p' "$0"; exit 0 ;;
    *) echo "unknown option: $1 (see --help)" >&2; exit 64 ;;
  esac
  shift
done

need gcloud curl python3 openssl
load_lab_env
LIMIT=60; [ "$WAIT" = 1 ] && LIMIT=$((WAIT_MIN * 60))

echo "Producer: $PRODUCER_PROJECT   Consumer: ${CONSUMER_PROJECT:-?}   Region: $REGION   Prefix: ${PREFIX:-<none>}"

# ---------------------------------------------------------------------- 1. firewalls
hdr "1. Firewall instances (producer)"
FWS="$(list_firewalls "$ONLY_FW")"
if [ "$WAIT" = 1 ] && [ -z "$FWS" ]; then
  t=0
  while [ -z "$FWS" ] && [ "$t" -lt "$LIMIT" ]; do sleep 20; t=$((t + 20)); FWS="$(list_firewalls "$ONLY_FW")"; done
fi
if [ -z "$FWS" ]; then
  bad "no firewall instance ${P}panw-firewall-* in $PRODUCER_PROJECT${ONLY_FW:+ (filter $ONLY_FW)}"
else
  while IFS=, read -r n z s pub priv; do
    if [ "$s" = "RUNNING" ]; then ok "$n ($z) RUNNING  mgmt=${pub:-$priv}"
    else bad "$n ($z) is $s"; fi
  done <<<"$FWS"
  ok "$(printf '%s\n' "$FWS" | wc -l | tr -d ' ') firewall(s) in the instance group"
fi

# ---------------------------------------------------------------------- 2. LB + bootstrap
hdr "2. Internal LB forwarding rules = firewall loopbacks (bootstrap.xml)"
ACTUAL="$(gcloud compute forwarding-rules list --project "$PRODUCER_PROJECT" \
    --filter="region:($REGION) AND name~^${P}panw-lb-rule-" --format='value(name,IPAddress)' 2>/dev/null \
  | sed -n "s/^${P}panw-lb-rule-\([^[:space:]]*\)[[:space:]][[:space:]]*\([0-9.]*\)$/\1 \2/p" | sort)"
EXPECTED="$(tfout ngfw_loopbacks | X map)"
if [ -z "$ACTUAL" ]; then
  bad "no forwarding rules ${P}panw-lb-rule-<zone> in $PRODUCER_PROJECT/$REGION"
else
  ok "forwarding rules:"; printf '%s\n' "$ACTUAL" | sed 's/^/           /'
fi
if [ -z "$EXPECTED" ]; then
  note "terraform output ngfw_loopbacks unavailable - expecting loopbacks = forwarding rules"
  EXPECTED="$ACTUAL"
elif [ "$EXPECTED" = "$ACTUAL" ]; then
  ok "rendered loopbacks match the forwarding rules"
else
  bad "rendered loopbacks differ from the forwarding rules (expected < > actual):"
  diff <(printf '%s\n' "$EXPECTED") <(printf '%s\n' "$ACTUAL") | sed 's/^/           /'
fi

BOOT="$(tfout ngfw_bootstrap)"
BUCKET="$(printf '%s' "$BOOT" | X get bucket)"
BACKEND="$(printf '%s' "$BOOT" | X get backend_service)"; BACKEND="${BACKEND:-${P}panw-lb}"
if [ -z "$BUCKET" ]; then
  BUCKET="$(gcloud compute instance-templates list --project "$PRODUCER_PROJECT" --filter="name~^${P}panw-template" \
      --sort-by=~creationTimestamp --limit=1 --format=json 2>/dev/null \
    | python3 -c 'import json,sys
d=json.load(sys.stdin) or [{}]
print(next((i["value"] for i in d[0].get("properties",{}).get("metadata",{}).get("items",[]) if i["key"]=="vmseries-bootstrap-gce-storagebucket"),""))' 2>/dev/null)"
fi
if [ -z "$BUCKET" ]; then
  bad "bootstrap bucket not found"
else
  XML="$(gcloud storage cat "gs://$BUCKET/config/bootstrap.xml" 2>/dev/null || true)"
  if [ -z "$XML" ]; then
    bad "gs://$BUCKET/config/bootstrap.xml missing - the firewalls boot without loopbacks / policy"
  else
    ok "gs://$BUCKET/config/bootstrap.xml present"
    if printf '%s' "$XML" | python3 -c 'import sys,xml.etree.ElementTree as E; E.fromstring(sys.stdin.read())' 2>/dev/null; then
      ok "bootstrap.xml is well-formed"
    else bad "bootstrap.xml is not well-formed XML"; fi
    while read -r z ip; do
      [ -n "${ip:-}" ] || continue
      if printf '%s' "$XML" | grep -q "<ip-netmask>$ip/32</ip-netmask>"; then ok "loopback for $z = $ip rendered"
      else bad "bootstrap.xml has no loopback address $ip/32 ($z)"; fi
    done <<<"$EXPECTED"
    if printf '%s' "$XML" | grep -q '<private-key>'; then bad "bootstrap.xml contains a private key (must be imported by 02-configure-ngfw.sh)"
    else ok "no private keys in bootstrap.xml (certificates are imported by 02-configure-ngfw.sh)"; fi
  fi
fi

# ---------------------------------------------------------------------- 3. NSI producer
hdr "3. NSI producer: intercept deployment group / deployments"
DG="$(gcloud network-security intercept-deployment-groups describe "${P}deployment-group" --location=global \
  --project "$PRODUCER_PROJECT" --format='value(state)' 2>/dev/null || true)"
case "$DG" in
  ACTIVE) ok "deployment group ${P}deployment-group ACTIVE" ;;
  "")     bad "intercept deployment group ${P}deployment-group not found (in-line mode required)" ;;
  *)      note "deployment group ${P}deployment-group state: $DG" ;;
esac
while read -r z ip; do
  [ -n "${z:-}" ] || continue
  st="$(gcloud network-security intercept-deployments describe "${P}deployment-$z" --location="$z" \
    --project "$PRODUCER_PROJECT" --format='value(state)' 2>/dev/null || true)"
  case "$st" in
    ACTIVE) ok "deployment ${P}deployment-$z ACTIVE ($ip)" ;;
    "")     bad "deployment ${P}deployment-$z not found" ;;
    *)      note "deployment ${P}deployment-$z state: $st" ;;
  esac
done <<<"$ACTUAL"

# ---------------------------------------------------------------------- 4. NSI consumer
hdr "4. NSI consumer / customer VPC (${CONSUMER_PROJECT:-?})"
if [ -z "${CONSUMER_PROJECT:-}" ]; then
  bad "consumer project unknown (pass --consumer-project)"
else
  if gcloud compute networks describe "$CONSUMER_VPC" --project "$CONSUMER_PROJECT" --format='value(name)' >/dev/null 2>&1; then
    ok "customer VPC $CONSUMER_VPC"
  else bad "customer VPC $CONSUMER_VPC not found"; fi
  st="$(gcloud network-security intercept-endpoint-groups describe "${P}epg" --location=global \
    --project "$CONSUMER_PROJECT" --format='value(state)' 2>/dev/null || true)"
  case "$st" in
    ACTIVE) ok "endpoint group ${P}epg ACTIVE" ;;
    "")     bad "endpoint group ${P}epg not found (run ./deploy.sh)" ;;
    *)      note "endpoint group ${P}epg: $st" ;;
  esac
  st="$(gcloud network-security intercept-endpoint-group-associations describe "${P}epg-assoc" --location=global \
    --project "$CONSUMER_PROJECT" --format='value(state)' 2>/dev/null || true)"
  case "$st" in
    ACTIVE) ok "endpoint group association ${P}epg-assoc ACTIVE" ;;
    "")     bad "endpoint group association ${P}epg-assoc not found" ;;
    *)      note "endpoint group association ${P}epg-assoc: $st" ;;
  esac
  assoc="$(gcloud compute network-firewall-policies describe "${P}consumer-policy" --global \
    --project "$CONSUMER_PROJECT" --format='value(associations[].attachmentTarget)' 2>/dev/null || true)"
  if printf '%s' "$assoc" | grep -q "/networks/$CONSUMER_VPC"; then ok "firewall policy ${P}consumer-policy associated with $CONSUMER_VPC"
  else bad "firewall policy ${P}consumer-policy not associated with $CONSUMER_VPC"; fi
  order="$(gcloud compute networks describe "$CONSUMER_VPC" --project "$CONSUMER_PROJECT" \
    --format='value(networkFirewallPolicyEnforcementOrder)' 2>/dev/null || true)"
  if [ "$order" = "BEFORE_CLASSIC_FIREWALL" ]; then ok "VPC evaluates the network firewall policy (NSI intercept) first"
  else note "VPC enforcement order '${order:-AFTER_CLASSIC_FIREWALL}': classic allow rules match before the intercept rules"; fi
  for vm in pqc-web-server pqc-compromised-host; do
    st="$(gcloud compute instances list --project "$CONSUMER_PROJECT" --filter="name=$vm" \
      --format='value(status,networkInterfaces[0].networkIP,networkInterfaces[0].accessConfigs[0].natIP)' 2>/dev/null || true)"
    if [ -z "$st" ]; then bad "lab VM $vm not found"
    elif [ "${st%%[[:space:]]*}" = "RUNNING" ]; then ok "lab VM $vm: $(printf '%s' "$st" | tr '\t' ' ')"
    else bad "lab VM $vm: $st"; fi
  done
fi

# ---------------------------------------------------------------------- 5. LB health
hdr "5. Internal LB backend health ($BACKEND)"
get_health() {
  gcloud compute backend-services get-health "$BACKEND" --region "$REGION" --project "$PRODUCER_PROJECT" \
    --format='value(status.healthStatus[].healthState)' 2>/dev/null | tr ';,' '\n\n' | sed '/^$/d'
}
HEALTH="$(get_health)"
if [ "$WAIT" = 1 ]; then
  t=0
  while { [ -z "$HEALTH" ] || printf '%s\n' "$HEALTH" | grep -qv '^HEALTHY$'; } && [ "$t" -lt "$LIMIT" ]; do
    [ "$t" = 0 ] && note "waiting for the backends to become HEALTHY (firewalls boot in 10-15 min)..."
    sleep 30; t=$((t + 30)); HEALTH="$(get_health)"
  done
fi
if [ -z "$HEALTH" ]; then
  bad "no health status for $BACKEND (firewalls still booting?)"
else
  total="$(printf '%s\n' "$HEALTH" | wc -l | tr -d ' ')"
  healthy="$(printf '%s\n' "$HEALTH" | grep -c '^HEALTHY$')"
  if [ "$healthy" -eq "$total" ]; then ok "$healthy/$total health checks HEALTHY (forwarding rules x firewalls)"
  else bad "$healthy/$total health checks HEALTHY - still booting? re-run with --wait"; fi
fi


# ---------------------------------------------------------------------- 6. on-box
hdr "6. Firewall status over the XML API"
CERTS_DONE=1
if [ -z "$FWS" ]; then
  note "no firewalls - skipped"
  CERTS_DONE=0
else
  read_password
  while IFS=, read -r NAME zone status pub priv; do
    IP="${pub:-$priv}"
    [ "$status" = "RUNNING" ] || { CERTS_DONE=0; continue; }
    echo "  --- $NAME ($zone, $IP)"
    if ! wait_api "$LIMIT"; then
      bad "$NAME: XML API not reachable / login failed / chassis not ready$([ "$WAIT" = 1 ] || echo ' (still booting? re-run with --wait)')"
      CERTS_DONE=0
      continue
    fi
    read -r sw mode app thr <<<"$(sysinfo sw-version operational-mode app-version threat-version)"
    if [ "$mode" = "normal" ]; then ok "$NAME: API login OK, chassis ready, mode normal"
    else bad "$NAME: operational mode '$mode' (expected normal)"; fi
    if [ "$(X verge "$sw" "$PQC_MIN_PANOS")" = "yes" ]; then ok "$NAME: PAN-OS $sw (PQC decryption needs $PQC_MIN_PANOS+)"
    else bad "$NAME: PAN-OS $sw - the PQC lab needs $PQC_MIN_PANOS or later"; fi
    lc="$(op '<show><jobs><all></all></jobs></show>' | X lastcommit)"
    case "$lc" in
      none) note "$NAME: no commit job yet (bootstrap still running?)" ;;
      *" FIN OK "*|*" FIN OK") ok "$NAME: last commit OK (job $(printf '%s' "$lc" | cut -d' ' -f1-2))" ;;
      *" FIN "*) bad "$NAME: last commit FAILED: $(printf '%s' "$lc" | cut -d' ' -f5- | cut -c1-300)" ;;
      *) note "$NAME: commit in progress: $(printf '%s' "$lc" | cut -d' ' -f1-3)" ;;
    esac
    lic="$(licenses | paste -sd, - | sed 's/,/, /g')"
    if [ -z "$lic" ]; then
      bad "$NAME: no active licence"
    else
      ok "$NAME: licences: $lic"
      printf '%s' "$lic" | grep -qi 'threat prevention' || bad "$NAME: no Threat Prevention licence (PQC IPS signatures, Use Case 3)"
    fi
    if [ "$app" != "-" ] && [ "$(X verge "${app%%-*}" "$PQC_MIN_CONTENT")" = "yes" ]; then
      ok "$NAME: Applications & Threats content $app (>= $PQC_MIN_CONTENT, PQC signatures 93487-93506)"
    else
      note "$NAME: content ${app:--} below $PQC_MIN_CONTENT - 02-configure-ngfw.sh installs the latest content"
    fi
    case "$thr" in ""|-|0) note "$NAME: threat content not installed yet (02-configure-ngfw.sh installs it)" ;; esac
    cur="$(cfg get /config/shared/certificate | X certs "$W")"
    if printf '%s\n' "$cur" | grep -q '^ngfw-forward-trust encrypted'; then ok "$NAME: decryption certificates already imported"
    else note "$NAME: decryption certificates not imported yet (02-configure-ngfw.sh)"; CERTS_DONE=0; fi
  done <<<"$FWS"
fi

echo
if [ "$FAIL" -eq 0 ]; then
  printf '\033[1;32mAll checks passed - the firewall(s) are up.\033[0m\n'
  if [ "$CERTS_DONE" = 1 ]; then
    echo "The firewall(s) are already configured. Next: ./03-trust-ca.sh (if not done yet), then the lab guide."
  else
    echo
    echo "Next step:   ./02-configure-ngfw.sh"
  fi
else
  printf '\033[1;31m%s check(s) failed.\033[0m Fix them (or wait: ./01-verify-lab.sh --wait), then re-run.\n' "$FAIL"
fi
exit "$FAIL"

