#!/usr/bin/env bash
# =====================================================================================
# destroy.sh - PQC lab: remove what ./deploy.sh created, in reverse order:
#   1. consumer (endpoint group + association, security profile + group, firewall policy)
#   2. producer (firewalls, load balancer, intercept deployments + group, VPCs, bootstrap
#      bucket, Terraform-generated decryption CAs)
#
# The pre-created customer environment (lab-setup/: customer-vpc + the two VMs) is NOT
# deleted - the lab platform removes it. The VMs still trust the old root CA: remove it
# first with ./03-trust-ca.sh --remove if the environment is reused.
#
#   ./destroy.sh            consumer, then producer (asks for confirmation)
#   ./destroy.sh consumer   only the consumer
#   ./destroy.sh producer   only the producer (destroy the consumer first!)
# Set AUTO_APPROVE=1 to skip the prompts.
# =====================================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET="${1:-all}"
APPROVE=()
[ "${AUTO_APPROVE:-0}" = "1" ] && APPROVE=(-auto-approve)

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }

prep_vars() {
  # Producer variables without a default must be set for destroy as well.
  local h
  if [ -z "${TF_VAR_admin_password_hash:-}" ]; then
    if [ -s "$ROOT/keys/admin_password.hash" ]; then
      h="$(sed -n 1p "$ROOT/keys/admin_password.hash")"   # same hash as deploy.sh used
    elif [ -s "$ROOT/keys/admin_password" ]; then
      h="$(head -n1 "$ROOT/keys/admin_password" | tr -d '\r\n' | openssl passwd -5 -stdin)"
    else
      h="$(openssl passwd -5 destroy-placeholder)"
    fi
    export TF_VAR_admin_password_hash="$h"
  fi
  [ -s "$ROOT/keys/panw_admin.pub" ] && export TF_VAR_public_key_path="$ROOT/keys/panw_admin.pub"
}

destroy_consumer() {
  [ -f "$ROOT/consumer/terraform.tfvars" ] || { info "consumer not deployed - skipped"; return 0; }
  if [ -z "${TF_VAR_deployment_group:-}" ]; then
    local dg
    dg="$(terraform -chdir="$ROOT/producer" output -raw ENVIRONMENT_VARIABLES 2>/dev/null \
      | sed -n 's/^export DEPLOYMENT_GROUP=//p' | head -1 || true)"
    export TF_VAR_deployment_group="${dg:-projects/unknown/locations/global/interceptDeploymentGroups/unknown}"
  fi
  info "==> consumer: terraform destroy"
  terraform -chdir="$ROOT/consumer" init -input=false >/dev/null
  terraform -chdir="$ROOT/consumer" destroy -input=false ${APPROVE[@]+"${APPROVE[@]}"}
}

destroy_producer() {
  [ -f "$ROOT/producer/terraform.tfvars" ] || { info "producer not deployed - skipped"; return 0; }
  prep_vars
  if [ ! -s "${TF_VAR_public_key_path:-}" ]; then
    # The plan reads the SSH public key file; a placeholder is enough to destroy.
    mkdir -p "$ROOT/keys"
    ssh-keygen -q -t rsa -b 2048 -N '' -C admin -f "$ROOT/keys/panw_admin" <<<y >/dev/null 2>&1 || true
    export TF_VAR_public_key_path="$ROOT/keys/panw_admin.pub"
  fi
  info "==> producer: terraform destroy"
  terraform -chdir="$ROOT/producer" init -input=false >/dev/null
  terraform -chdir="$ROOT/producer" destroy -input=false ${APPROVE[@]+"${APPROVE[@]}"}
}

case "$TARGET" in
  all)      destroy_consumer; destroy_producer ;;
  consumer) destroy_consumer ;;
  producer) destroy_producer ;;
  *) echo "Usage: $0 [all|consumer|producer]" >&2; exit 1 ;;
esac
info "Done. (the customer VPC and the two hosts are removed when the lab ends)"
