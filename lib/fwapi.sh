#!/usr/bin/env bash
# =====================================================================================
# lib/fwapi.sh - PAN-OS XML API primitives (sourced after lib/common.sh).
# Every function works on the current firewall: $IP (management address) and $NAME.
# =====================================================================================

IP="" NAME=""
api() { curl -sk -m "${T:-120}" "$@" --data-urlencode "key@$W/key-$IP" "https://$IP/api/" 2>/dev/null; }
op()  { api --data-urlencode type=op --data-urlencode "cmd=$1"; }
cfg() {  # cfg <action> <xpath> [element]
  if [ $# -ge 3 ]; then
    api --data-urlencode type=config --data-urlencode "action=$1" --data-urlencode "xpath=$2" --data-urlencode "element=$3"
  else
    api --data-urlencode type=config --data-urlencode "action=$1" --data-urlencode "xpath=$2"
  fi
}
fw_login() {
  local r k
  r="$(curl -sk -m 20 --data-urlencode type=keygen --data-urlencode user=admin \
        --data-urlencode "password@$W/pw" "https://$IP/api/" 2>/dev/null)"
  k="$(printf '%s' "$r" | X text key)"
  [ -n "$k" ] || return 1
  printf '%s' "$k" >"$W/key-$IP"
}
chassis_ready() { [ "$(op '<show><chassis-ready></chassis-ready></show>' | X text result)" = "yes" ]; }

# wait_api <limit-seconds>: login + chassis ready, polling every 30 s.
wait_api() {
  local limit="$1" t=0
  while :; do
    if fw_login && chassis_ready; then return 0; fi
    [ "$t" -ge "$limit" ] && return 1
    [ "$t" = 0 ] && note "$NAME ($IP): waiting for the XML API / chassis (firewalls boot in 10-15 min)..."
    sleep 30; t=$((t + 30))
  done
}

wait_job() {  # wait_job <id> <timeout-s> <label>
  local id="$1" to="$2" label="$3" t=0 info st res
  [ -n "$id" ] || { bad "$NAME: $label - no job id"; return 1; }
  while [ "$t" -lt "$to" ]; do
    sleep 10; t=$((t + 10))
    info="$(T=60 op "<show><jobs><id>$id</id></jobs></show>" | X jobinfo)"
    st="$(printf '%s\n' "$info" | head -1 | cut -d' ' -f1)"
    res="$(printf '%s\n' "$info" | head -1 | cut -d' ' -f2)"
    if [ "$st" = "FIN" ]; then
      if [ "$res" = "OK" ]; then ok "$NAME: $label (job $id)"; return 0; fi
      bad "$NAME: $label FAILED (job $id)"
      printf '%s\n' "$info" | tail -n +2 | head -15
      return 1
    fi
  done
  bad "$NAME: $label - job $id still running after ${to}s"
  return 1
}

# wait_idle <timeout-s>: until no commit / content job is running.
wait_idle() {
  local to="$1" t=0 busy
  while :; do
    busy="$(op '<show><jobs><all></all></jobs></show>' | X busy)"
    [ -z "$busy" ] && return 0
    [ "$t" -ge "$to" ] && { note "$NAME: job(s) still running after ${to}s: $busy"; return 1; }
    [ "$t" = 0 ] && note "$NAME: waiting for running job(s): $busy"
    sleep 10; t=$((t + 10))
  done
}

commit() {
  local r
  [ "$(op '<check><pending-changes></pending-changes></check>' | X text result)" = "yes" ] \
    || { ok "$NAME: no pending changes - nothing to commit"; return 0; }
  wait_idle 300 || true
  r="$(api --data-urlencode type=commit --data-urlencode 'cmd=<commit></commit>')"
  if printf '%s' "$r" | grep -q 'auto-commit not yet finished successfully'; then
    note "$NAME: auto-commit never succeeded - using commit force"
    r="$(api --data-urlencode type=commit --data-urlencode 'cmd=<commit><force></force></commit>')"
  fi
  [ "$(printf '%s' "$r" | X status)" = "success" ] || { bad "$NAME: commit rejected: $(printf '%s' "$r" | X msg)"; return 1; }
  wait_job "$(printf '%s' "$r" | X job)" 900 "commit"
}

sysinfo() { op '<show><system><info></info></system></show>' | X fields "$@"; }
licenses() { op '<request><license><info></info></license></request>' | X licenses; }
