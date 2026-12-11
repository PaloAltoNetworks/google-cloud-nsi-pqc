#!/usr/bin/env bash
# =====================================================================================
# deploy.sh - PQC lab: deploy the NSI producer (VM-Series) and consumer from Cloud Shell.
#
#   ./deploy.sh --producer-project <PRODUCER_PROJECT_ID> [--consumer-project <ID>]
#               [--region <region>] [--vpc customer-vpc] [--prefix pqc] [--plan] [--yes]
#
#   Producer = a project dedicated to the VM-Series firewall(s).
#   Consumer = the EXISTING customer project (pre-created by the lab platform with
#              lab-setup/: customer-vpc + pqc-web-server + pqc-compromised-host).
#              Default: the current gcloud project.
#
# Flow:
#   1. pre-flight: tools, login, customer VPC exists, region from the VPC subnet
#   2. keys/: firewall admin password (keys/admin_password) + SSH key (keys/panw_admin)
#   3. enable APIs, grant the consumer user "Intercept Deployment External User" on the
#      producer project
#   4. producer: terraform apply (VPCs, ILB, bootstrap.xml with loopbacks + policy,
#      firewall MIG, SSL decryption CAs, intercept deployment group)
#   5. consumer: terraform apply (endpoint group + association, security profile (group),
#      network firewall policy) - NO compute
#   6. next step: ./01-verify-lab.sh --wait
#
# Set AUTO_APPROVE=1 (or --yes) to skip the "yes" prompts.
# =====================================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PRODUCER_PROJECT="${PRODUCER_PROJECT:-}"
CONSUMER_PROJECT="${CONSUMER_PROJECT:-}"
REGION="${REGION:-}"
VPC="customer-vpc"
PREFIX="pqc"
MODE="apply"
APPROVE=()
[ "${AUTO_APPROVE:-0}" = "1" ] && APPROVE=(-auto-approve)

while [ $# -gt 0 ]; do
  case "$1" in
    --producer-project) PRODUCER_PROJECT="${2:?--producer-project needs a value}"; shift ;;
    --consumer-project) CONSUMER_PROJECT="${2:?--consumer-project needs a value}"; shift ;;
    --region)           REGION="${2:?--region needs a value}"; shift ;;
    --vpc)              VPC="${2:?--vpc needs a value}"; shift ;;
    --prefix)           PREFIX="${2:?--prefix needs a value}"; shift ;;
    --plan)             MODE="plan" ;;
    --yes|-y)           APPROVE=(-auto-approve) ;;
    -h|--help)          sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1 (see --help)" >&2; exit 64 ;;
  esac
  shift
done

info() { printf '\033[1;34m[INFO]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[OK]\033[0m   %s\n' "$*"; }
warn() { printf '\033[1;33m[WARN]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------------- 1. pre-flight
for c in terraform gcloud openssl ssh-keygen python3; do
  command -v "$c" >/dev/null || die "$c not found (Cloud Shell has all of them)"
done
# Files read by Terraform must be real files, not Git LFS pointers (a clone without git-lfs
# gets a 3-line "version https://git-lfs.github.com/spec/v1" placeholder instead).
for f in producer/bootstrap_files/init-cfg.txt producer/bootstrap_files/bootstrap.xml.tpl \
         producer/bootstrap_files/dashboard.json.tpl; do
  [ -s "$ROOT/$f" ] || die "missing file $f - clone the repository again"
  if head -c 100 "$ROOT/$f" | grep -q '^version https://git-lfs'; then
    die "$f is a Git LFS pointer, not the real file. Run: git lfs install && git lfs pull (or clone the repository again)"
  fi
done
ACCOUNT="$(gcloud config get-value account 2>/dev/null || true)"
[ -n "$ACCOUNT" ] || die "Not logged in to gcloud: run 'gcloud auth login'"
if ! gcloud auth application-default print-access-token >/dev/null 2>&1 && [ -z "${CLOUD_SHELL:-}" ]; then
  die "No Application Default Credentials. Run: gcloud auth application-default login"
fi

[ -n "$CONSUMER_PROJECT" ] || CONSUMER_PROJECT="$(gcloud config get-value project 2>/dev/null || true)"
[ -n "$CONSUMER_PROJECT" ] || die "No consumer project: run 'gcloud config set project <customer-project>' or pass --consumer-project"
if [ -z "$PRODUCER_PROJECT" ] && [ -t 0 ]; then
  read -r -p "Producer (firewall) project ID: " PRODUCER_PROJECT
fi
[ -n "$PRODUCER_PROJECT" ] || die "Pass --producer-project <PRODUCER_PROJECT_ID>"
[ "$PRODUCER_PROJECT" != "$CONSUMER_PROJECT" ] \
  || warn "Producer and consumer are the same project ($CONSUMER_PROJECT) - this works, but the lab expects two projects."

info "Account:  $ACCOUNT"
info "Producer: $PRODUCER_PROJECT  (VM-Series firewall)"
info "Consumer: $CONSUMER_PROJECT  (existing customer project, VPC $VPC)"

for p in "$PRODUCER_PROJECT" "$CONSUMER_PROJECT"; do
  gcloud projects describe "$p" --format='value(projectId)' >/dev/null 2>&1 || die "Cannot access project $p"
done
gcloud compute networks describe "$VPC" --project "$CONSUMER_PROJECT" --format='value(name)' >/dev/null 2>&1 \
  || die "Customer VPC '$VPC' not found in $CONSUMER_PROJECT - check that the customer project is selected (gcloud config set project <CUSTOMER_PROJECT_ID>)"
ok "customer VPC $VPC found"

VPC_REGION="$(gcloud compute networks subnets list --project "$CONSUMER_PROJECT" \
  --filter="network~/networks/${VPC}\$" --format='value(region.basename())' --limit=1 2>/dev/null || true)"
if [ -z "$REGION" ]; then
  REGION="${VPC_REGION:-us-west1}"
elif [ -n "$VPC_REGION" ] && [ "$REGION" != "$VPC_REGION" ]; then
  die "--region $REGION differs from the customer VPC subnet region $VPC_REGION (NSI deployments are zonal: use the same region)"
fi
ok "region $REGION"

for vm in pqc-web-server pqc-compromised-host; do
  st="$(gcloud compute instances list --project "$CONSUMER_PROJECT" --filter="name=$vm" --format='value(status)' 2>/dev/null || true)"
  if [ -n "$st" ]; then ok "lab VM $vm: $st"; else warn "lab VM $vm not found in $CONSUMER_PROJECT"; fi
done

# ---------------------------------------------------------------------- 2. keys
mkdir -p "$ROOT/keys"; chmod 700 "$ROOT/keys"
if [ ! -s "$ROOT/keys/panw_admin" ]; then
  info "Generating the firewall admin SSH key (keys/panw_admin)"
  ssh-keygen -q -t rsa -b 4096 -C admin -N '' -f "$ROOT/keys/panw_admin"
fi
if [ ! -s "$ROOT/keys/admin_password" ]; then
  info "Generating the firewall admin password (keys/admin_password)"
  ( umask 077
    # 20 characters, guaranteed upper/lower/digit for the PAN-OS password complexity.
    printf 'Pa9%s\n' "$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 17)" >"$ROOT/keys/admin_password" )
fi
# The hash is salted randomly, so it is created ONCE and stored in keys/admin_password.hash.
# Re-hashing on every run would change bootstrap.xml, replace the instance template and
# recreate the firewall on each re-run of deploy.sh.
HASH_FILE="$ROOT/keys/admin_password.hash"
PW_FP="$(head -n1 "$ROOT/keys/admin_password" | tr -d '\r\n' | openssl dgst -sha256 | awk '{print $NF}')"
if [ -s "$HASH_FILE" ] && [ "$(sed -n 2p "$HASH_FILE")" = "$PW_FP" ]; then
  HASH="$(sed -n 1p "$HASH_FILE")"
else
  HASH="$(head -n1 "$ROOT/keys/admin_password" | tr -d '\r\n' | openssl passwd -5 -stdin)" \
    || die "openssl passwd -5 failed (OpenSSL 1.1.1+ required)"
  ( umask 077; printf '%s\n%s\n' "$HASH" "$PW_FP" >"$HASH_FILE" )
fi
case "$HASH" in '$5$'*) ;; *) die "unexpected password hash format" ;; esac
export TF_VAR_admin_password_hash="$HASH"
export TF_VAR_public_key_path="$ROOT/keys/panw_admin.pub"

# ---------------------------------------------------------------------- 3. APIs + IAM
if [ "$MODE" = "apply" ]; then
  info "Enabling APIs in the producer project"
  gcloud services enable compute.googleapis.com iam.googleapis.com storage.googleapis.com \
    monitoring.googleapis.com networksecurity.googleapis.com cloudresourcemanager.googleapis.com \
    --project "$PRODUCER_PROJECT" || warn "could not enable all APIs in $PRODUCER_PROJECT"
  info "Enabling APIs in the consumer project"
  gcloud services enable compute.googleapis.com networksecurity.googleapis.com iap.googleapis.com \
    --project "$CONSUMER_PROJECT" || warn "could not enable all APIs in $CONSUMER_PROJECT"

  if [ "$PRODUCER_PROJECT" != "$CONSUMER_PROJECT" ]; then
    MEMBER="user:$ACCOUNT"
    case "$ACCOUNT" in *gserviceaccount.com) MEMBER="serviceAccount:$ACCOUNT" ;; esac
    info "Granting $MEMBER roles/networksecurity.interceptDeploymentExternalUser on $PRODUCER_PROJECT"
    if gcloud projects add-iam-policy-binding "$PRODUCER_PROJECT" --member="$MEMBER" \
         --role=roles/networksecurity.interceptDeploymentExternalUser --condition=None >/dev/null 2>&1; then
      ok "the consumer can use the producer deployment group"
    else
      warn "could not grant the role (no permission?) - the consumer apply fails unless $ACCOUNT can use the producer deployment group"
    fi
  fi
fi

# ---------------------------------------------------------------------- tfvars
write_tfvars() {  # write_tfvars <dir> <project> <content>: create, or update project/region
  local f="$1/terraform.tfvars"
  if [ ! -f "$f" ]; then
    printf '%s\n' "$3" >"$f"
    info "wrote ${f#"$ROOT"/}"
    return 0
  fi
  info "updating project_id / region in existing ${f#"$ROOT"/}"
  python3 - "$f" "$2" "$REGION" <<'PY'
import re, sys
f, project, region = sys.argv[1:]
t = open(f).read()
for k, v in (("project_id", project), ("region", region)):
    if re.search(r'^\s*%s\s*=' % k, t, re.M):
        t = re.sub(r'^(\s*%s\s*=\s*).*$' % k, lambda m: '%s"%s"' % (m.group(1), v), t, flags=re.M)
    else:
        t += '\n%s = "%s"\n' % (k, v)
open(f, "w").write(t)
PY
}

write_tfvars "$ROOT/producer" "$PRODUCER_PROJECT" "project_id     = \"$PRODUCER_PROJECT\"
region         = \"$REGION\"
prefix         = \"$PREFIX\"
image_name     = \"vmseries-flex-bundle2-1223\"
mgmt_public_ip = true
mgmt_allow_ips = [\"0.0.0.0/0\"]
min_firewalls  = 1
max_firewalls  = 1
mirroring_mode = false"

write_tfvars "$ROOT/consumer" "$CONSUMER_PROJECT" "project_id        = \"$CONSUMER_PROJECT\"
region            = \"$REGION\"
prefix            = \"$PREFIX\"
consumer_vpc_name = \"$VPC\""

run_stage() {  # run_stage <dir>
  local dir="$1"
  info "==> $(basename "$dir"): terraform init"
  terraform -chdir="$dir" init -input=false #-upgrade >/dev/null
  info "==> $(basename "$dir"): terraform $MODE"
  if [ "$MODE" = "plan" ]; then
    terraform -chdir="$dir" plan -input=false
  else
    terraform -chdir="$dir" apply -input=false ${APPROVE[@]+"${APPROVE[@]}"}
  fi
}

# ---------------------------------------------------------------------- 4. producer
run_stage "$ROOT/producer"

# ---------------------------------------------------------------------- 5. consumer
OUT="$(terraform -chdir="$ROOT/producer" output -raw ENVIRONMENT_VARIABLES 2>/dev/null || true)"
if [ -z "$OUT" ]; then
  [ "$MODE" = "plan" ] && { warn "producer not applied yet - consumer plan skipped (it needs the deployment group)"; exit 0; }
  die "producer outputs not found"
fi
DEPLOYMENT_GROUP="$(printf '%s\n' "$OUT" | sed -n 's/^export DEPLOYMENT_GROUP=//p' | head -1)"
[ -n "$DEPLOYMENT_GROUP" ] || die "DEPLOYMENT_GROUP missing in the producer output"
export TF_VAR_deployment_group="$DEPLOYMENT_GROUP"
export TF_VAR_producer_project_id="$PRODUCER_PROJECT"
info "deployment group: $TF_VAR_deployment_group"
run_stage "$ROOT/consumer"

[ "$MODE" = "plan" ] && exit 0

# ---------------------------------------------------------------------- 6. summary
terraform -chdir="$ROOT/producer" output -raw root_ca_pem >"$ROOT/keys/ngfw-decrypt-root-ca.pem" 2>/dev/null || true
cat >"$ROOT/keys/lab.env" <<EOF
# written by deploy.sh - read by the lab scripts
PRODUCER_PROJECT=$PRODUCER_PROJECT
CONSUMER_PROJECT=$CONSUMER_PROJECT
REGION=$REGION
PREFIX=$PREFIX
CONSUMER_VPC=$VPC
EOF

echo
ok "Deployment finished."
terraform -chdir="$ROOT/producer" output -raw ENVIRONMENT_VARIABLES 2>/dev/null || true
terraform -chdir="$ROOT/consumer" output -raw SET_ENV_VARS 2>/dev/null || true
info "Firewall admin: user 'admin', password in keys/admin_password, SSH key keys/panw_admin"
info "The firewall(s) need 10-15 minutes to boot. Next step:"
echo
echo "    ./01-verify-lab.sh --wait"
echo

