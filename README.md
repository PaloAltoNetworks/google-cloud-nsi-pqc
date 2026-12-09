# Post-Quantum Cryptography (PQC) Lab: Palo Alto Networks VM-Series with Google Cloud Network Security Integration

This lab deploys Palo Alto Networks VM-Series firewalls into Google Cloud using the *in-line* (packet intercept) model of [Network Security Integration](https://cloud.google.com/network-security-integration/docs/nsi-overview) (NSI). You then use them to explore the **Post-Quantum Cryptography (PQC)** capabilities of PAN-OS 12.1.2+:

| # | Use case | What the firewall does |
| - | -------- | ---------------------- |
| 1 | **Outbound quantum-safe cipher translation** (SSL Forward Proxy) | Accepts classical TLS from a legacy client and upgrades the connection to the internet to `TLS 1.3 + X25519MLKEM768`. |
| 2 | **Inbound quantum-safe cipher translation** (SSL Inbound Inspection) | Terminates `ML-KEM` TLS from modern browsers, inspects the traffic, and bridges it to a legacy classical-TLS server. |
| 3 | **Unsanctioned / experimental PQC detection and prevention** | Blocks evasion attempts with experimental open-source PQC (`FrodoKEM`, `BIKE`, `HQC`), both on decrypted traffic (decryption profile) and on undecrypted traffic (IPS signatures 93487-93506). |

The hands-on PQC steps are in **[PANW-PQC-Lab-Guide.md](PANW-PQC-Lab-Guide.md)**. This README covers how to build the environment.

<br>

## Architecture

NSI uses a *producer/consumer* model. The **producer** project runs the firewalls behind an internal passthrough load balancer. The **consumer** (customer) project holds the workloads. A network firewall policy in the customer VPC intercepts their traffic and sends it to the firewalls over GENEVE (UDP 6081). The VM-Series runs in **single-arm** mode with a single dataplane interface (`ethernet1/1`).

<img src="images/diagram.png" width="100%">

```text
External Internet                    Security Inspection               Customer VPC (consumer project)
                                  (producer project, NSI)
+----------------------------+
| External modern browser    | TLS 1.3 + X25519MLKEM768             +-----------------------------------------+
| (Chrome / Edge / pqc-check)| --------------------------+          | Host 1: pqc-web-server   (20.0.1.2)     |
+----------------------------+                           v          |  - nginx, classical TLS only  [UC 2]    |
+----------------------------+  upgraded ML-KEM  +-------------+    |  - legacy curl / OpenSSL 3.0  [UC 1]    |
| Cloudflare / OQS (:443)    | <---------------- |  VM-Series  | <==>+-----------------------------------------+
+----------------------------+                   | ethernet1/1 |GENEVE
+----------------------------+  BLOCKED (X)      | (UDP 6081)  | <==>+-----------------------------------------+
| OQS "C2" (:6017 / :6043)   | <---X------------ +-------------+    | Host 2: pqc-compromised-host (20.0.1.3) |
+----------------------------+                                      |  - pqc-check --experimental-pqc-only    |
                                                                    |    (FrodoKEM / BIKE / HQC)     [UC 3]   |
                                                                    +-----------------------------------------+
```

### Producer (VM-Series project): `producer/`

| Component | Description |
| :-------- | :---------- |
| Management / data VPCs | `mgmt` (firewall management, Cloud NAT) and `data` (GENEVE dataplane). |
| Internal load balancer | UDP backend service with zonal affinity, plus **one forwarding rule per zone** at fixed IPs (`subnet_cidr_data` host `.11`, `.12`, ...). |
| Managed instance group | VM-Series `vmseries-flex-bundle2-1223`, **min 1 / max 1** by default (the lab scripts work with any number of firewalls). |
| `bootstrap.xml` (rendered by Terraform) | Loopbacks carrying the forwarding-rule IPs (they answer the LB health check), `ethernet1/1`, logical router and default route, zones, address objects, security rules, update schedule. |
| Decryption CAs (`certs.tf`) | Generated with the `tls` provider: `decrypt-root-ca` → `ngfw-forward-trust` (intermediate) and `ngfw-forward-untrust`. They are **imported by `02-configure-ngfw.sh`, not by bootstrap** (see below). |
| Intercept deployment group + deployments | One zonal deployment per forwarding rule, all grouped into a single global deployment group. |

### Consumer (customer project): `consumer/`

The consumer creates **no compute resources**. It looks up the existing `customer-vpc` and adds only the NSI resources:

| Component | Description |
| :-------- | :---------- |
| Intercept endpoint group | Points at the producer's intercept deployment group (cross-project). |
| Endpoint group association | Associates the endpoint group with `customer-vpc`. |
| Security profile / profile group | `CUSTOM_INTERCEPT` profile, used as the firewall-rule action. |
| Network firewall policy | Priority 9: allow IAP SSH (not inspected). Priority 10: **ingress** `apply_security_profile_group`. Priority 11: **egress** `apply_security_profile_group`. |

### Pre-created lab environment: `lab-setup/`

The lab platform runs this Terraform in the customer project when the lab starts:

| Resource | Details |
| :------- | :------ |
| `customer-vpc` | Subnet `20.0.1.0/24`, Cloud Router and Cloud NAT. Firewall policy enforcement order `BEFORE_CLASSIC_FIREWALL`, so NSI interception is evaluated first. |
| `pqc-web-server` (`20.0.1.2`) | Debian 12 with a public IP. nginx with **classical TLS only** (X25519 / P-256 / P-384, no ML-KEM), an RSA-2048 server certificate, and `/tmp/ngfw-inbound-cert.p12` for the Use Case 2 import. |
| `pqc-compromised-host` (`20.0.1.3`) | Debian 12 with no public IP. `pqc-check` is pre-downloaded from GitHub to `/usr/local/bin/pqc-check`. |

> [!IMPORTANT]
> The VMs download `pqc-check` from `https://github.com/PaloAltoNetworks/google-cloud-nsi-pqc/raw/main/hosts-scripts/pqc-check-v4-ips-linux-amd64`, so the repository must be **public** when the lab environment is created. If the download failed, run `sudo get-pqc-check` on the VM to try again.

### Why the certificates are added by a script

The loopback IPs are statically assigned, so they are rendered straight into `bootstrap.xml`. **Certificates with private keys cannot be.** PAN-OS encrypts a private key with its master key only when the key is imported through the API or web UI. A plain-text PEM key in `bootstrap.xml` makes every commit fail with `failed to load: can't get key`. So `02-configure-ngfw.sh` imports the Terraform-generated CAs over the XML API after the firewall is up, using a one-time passphrase.

<br>

## Lab flow

| Step | Who | Command | Result |
| ---- | --- | ------- | ------ |
| 0 | Lab platform | `terraform apply` in `lab-setup/` (customer project) | `customer-vpc`, `pqc-web-server`, `pqc-compromised-host` |
| 1 | Student | `./deploy.sh --producer-project <PRODUCER_PROJECT_ID>` | Producer (firewall) and then consumer (NSI interception) |
| 2 | Student | `./01-verify-lab.sh --wait` | Checks that the firewall is up and the GCP resources are healthy |
| 3 | Student | `./02-configure-ngfw.sh` | Imports the decryption certificates, configures SSL Forward Proxy, commits, installs the latest content |
| 4 | Student | `./03-trust-ca.sh` | Both Debian VMs trust the decryption root CA |
| 5 | Student | [PANW-PQC-Lab-Guide.md](PANW-PQC-Lab-Guide.md) | The three PQC use cases |

<br>

## Requirements

1. Two Google Cloud projects:
   * the **producer** project for the VM-Series firewall(s);
   * the **consumer** (customer) project, already prepared by `lab-setup/`.
2. [Cloud Shell](https://shell.cloud.google.com). It has `terraform`, `gcloud`, `openssl`, `python3` and `curl`.
3. IAM roles for the student:

   | Scope | Roles |
   | :---- | :---- |
   | Producer project | `roles/compute.admin`, `roles/iam.serviceAccountAdmin`, `roles/iam.serviceAccountUser`, `roles/resourcemanager.projectIamAdmin`, `roles/storage.admin`, `roles/monitoring.editor`, `roles/networksecurity.interceptDeploymentAdmin`, `roles/serviceusage.serviceUsageAdmin` |
   | Consumer project | `roles/compute.networkAdmin`, `roles/compute.securityAdmin`, `roles/networksecurity.interceptEndpointAdmin`, `roles/networksecurity.securityProfileAdmin`, `roles/iap.tunnelResourceAccessor`, `roles/compute.instanceAdmin.v1` (for SSH / `03-trust-ca.sh`) |
   | Producer project, for the consumer identity | `roles/networksecurity.interceptDeploymentExternalUser`, which lets the consumer use the producer deployment group. `deploy.sh` grants it automatically when it can. |

4. The firewall image `vmseries-flex-bundle2-1223` (PAYG bundle 2 with Threat Prevention). The PQC features need **PAN-OS 12.1.2 or later** and Applications & Threats content **8692 or later**. `02-configure-ngfw.sh` installs the latest content.

<br>

## Step 0: Pre-create the lab environment (lab platform)

Upload the `lab-setup/` folder to the lab platform and apply it in the student's customer project:

```bash
cd lab-setup
cp terraform.tfvars.example terraform.tfvars     # set project_id (and region)
terraform init
terraform apply
```

| Variable | Description | Default |
| :------- | :---------- | :------ |
| `project_id` | Customer (consumer) project | — |
| `region` | Region of the VPC. The producer must use the **same** region (NSI deployments are zonal). | `us-west1` |
| `zone` | Zone of the two VMs | `<region>-a` |
| `subnet_cidr` / `web_server_ip` / `compromised_host_ip` | Addressing used by the lab guide | `20.0.1.0/24` / `20.0.1.2` / `20.0.1.3` |
| `web_allow_ips` | Sources allowed to reach the web server on 80/443 | `["0.0.0.0/0"]` |
| `pqc_check_url` | Download URL of `pqc-check` | GitHub raw URL of this repository |

> [!NOTE]
> `lab-setup/` reads the startup scripts from `../hosts-scripts/`. Upload both folders, keeping the same layout.

<br>

## Step 1: Deploy the producer and consumer

1. Open [Cloud Shell](https://shell.cloud.google.com), make the customer project the current project, and clone the repository:

    ```bash
    gcloud config set project <CUSTOMER_PROJECT_ID>
    git clone https://github.com/PaloAltoNetworks/google-cloud-nsi-pqc.git
    cd google-cloud-nsi-pqc
    ```

2. Run the deployment script and give it the producer (firewall) project:

    ```bash
    ./deploy.sh --producer-project <PRODUCER_PROJECT_ID>
    ```

    The script:
    * checks the tools, the login, that `customer-vpc` exists, and the region (read from the VPC subnet);
    * creates `keys/admin_password` (firewall admin password) and `keys/panw_admin` (SSH key). Only the password **hash** is passed to Terraform;
    * enables the required APIs and grants the consumer identity `interceptDeploymentExternalUser` on the producer project;
    * writes `producer/terraform.tfvars` and `consumer/terraform.tfvars`;
    * runs `terraform apply` in **`producer/`** first, reads `DEPLOYMENT_GROUP` from its output, then runs `terraform apply` in **`consumer/`**.

    Answer `yes` to each apply (or add `--yes`). Other options: `--consumer-project`, `--region`, `--prefix` (default `pqc`), `--plan`.

    | Producer variable | Description | Default |
    | :---------------- | :---------- | :------ |
    | `image_name` | VM-Series image | `vmseries-flex-bundle2-1223` |
    | `min_firewalls` / `max_firewalls` | Instance group size | `1` / `1` |
    | `mgmt_public_ip` / `mgmt_allow_ips` | Firewall management access | `true` / `["0.0.0.0/0"]` |
    | `subnet_cidr_data` | Dataplane subnet. Forwarding rules and loopbacks use host `.11`, `.12`, ... | `10.0.1.0/28` |
    | `zonal_affinity_spillover` | LB zonal affinity mode | `ZONAL_AFFINITY_SPILL_CROSS_ZONE` |

> [!CAUTION]
> For a lab, `mgmt_allow_ips = ["0.0.0.0/0"]` is acceptable. Restrict it (for example to your office egress IP) whenever possible. The Terraform state in Cloud Shell contains the lab CA private keys, so never reuse these CAs elsewhere.

<br>

## Step 2: Check that the firewall is up

The firewall needs 10–15 minutes to boot and load `bootstrap.xml`. Run:

```bash
./01-verify-lab.sh --wait
```

| Section | Checks |
| :------ | :----- |
| 1. Firewall instances | Every `pqc-panw-firewall-*` instance is `RUNNING` |
| 2. Forwarding rules / bootstrap | Forwarding-rule IPs = loopbacks rendered into `bootstrap.xml`; the file is in the bucket, is well-formed, and contains no private keys |
| 3. NSI producer | Intercept deployment group and per-zone deployments are `ACTIVE` |
| 4. NSI consumer | `customer-vpc`, endpoint group and association are `ACTIVE`, the firewall policy is associated, enforcement order is correct, both lab VMs are `RUNNING` |
| 5. LB health | All health checks (forwarding rules × firewalls) are `HEALTHY` |
| 6. Firewall (XML API) | For **each** firewall: login, chassis ready, PAN-OS ≥ 12.1.2, last commit OK, licences, content version, decryption certificates |

When everything passes, the script tells you to continue with step 3. Use `--firewall <name|ip>` to check a single firewall.

<br>

## Step 3: Configure the firewall(s)

```bash
./02-configure-ngfw.sh
```

For **every** firewall in the instance group, the script:

1. checks the XML API, chassis, last commit, and that the loopbacks from `bootstrap.xml` are present;
2. imports the Terraform certificates (`terraform output decryption_bundle`), with keys sent under a one-time passphrase and stored encrypted by PAN-OS:

   | Certificate | Key | Used as |
   | :---------- | :-- | :------ |
   | `decrypt-root-ca` | — | Trusted Root CA |
   | `ngfw-forward-trust` | ✔ | **Forward Trust Certificate** (SSL Forward Proxy) |
   | `ngfw-forward-untrust` | ✔ | **Forward Untrust Certificate** |

3. commits;
4. installs the latest Applications & Threats content (PQC signatures 93487–93506) and antivirus. Skip this with `--no-content`.

The script is safe to re-run. It deliberately does **not** create decryption profiles, decryption rules, or PQC signature exceptions; you build those in the lab guide.

<br>

## Step 4: Make the lab VMs trust the decryption CA

```bash
./03-trust-ca.sh
```

The script connects to `pqc-web-server` and `pqc-compromised-host` over IAP SSH, installs the root CA into the Debian trust store (`update-ca-certificates`), and checks the result. It also copies `/tmp/ngfw-inbound-cert.p12` from the web server to `keys/ngfw-inbound-cert.p12`; you need it for the Use Case 2 import (`cloudshell download keys/ngfw-inbound-cert.p12`, passphrase `Pal0Alt0Lab!`). It finishes by printing the firewall web UI URL and the web server's public IP.

**The lab environment is now ready.** Continue with **[PANW-PQC-Lab-Guide.md](PANW-PQC-Lab-Guide.md)**.

<br>
## Traffic flow

The consumer network firewall policy sends every packet that matches priority 10 (ingress) or 11 (egress) through the endpoint group association to the producer.

<img src="images/diagram_flow1.png" width="100%">

1. A lab VM (for example `pqc-compromised-host`) opens a connection to the internet. The packet matches the **egress** rule (priority 11) whose action is the security profile group.
2. The packet is GENEVE-encapsulated and sent to the intercept deployment in the VM's zone (zonal affinity keeps it there while healthy firewalls exist).
3. The internal load balancer hands it to a firewall. `ethernet1/1` decapsulates GENEVE and applies the decryption policy (PQC cipher translation / experimental-PQC blocking) and security policy, then sends the allowed packet back through the tunnel.

<img src="images/diagram_flow2.png" width="100%">

4. The packet leaves the customer VPC through Cloud NAT. Return traffic, and inbound traffic to the web server's public IP (Use Case 2, **ingress** rule priority 10), take the same path.

> [!NOTE]
> With NSI there is no public IP on the firewall itself. For Use Case 2, browse to the **public IP of `pqc-web-server`**. NSI intercepts the connection transparently, and the firewall terminates the PQC TLS session (no DNAT needed).

<br>

## Repository layout

```text
lab-setup/                 Terraform run by the lab platform (customer VPC + 2 Debian VMs)
hosts-scripts/             VM startup scripts + the pqc-check binary
producer/                  VM-Series, ILB, NSI deployment group, bootstrap.xml.tpl, decryption CAs
consumer/                  NSI endpoint group / association / profile / firewall policy (no compute)
lib/                       shared helpers of the lab scripts (gcloud, PAN-OS XML API, XML parsing)
deploy.sh                  step 1  - producer then consumer
01-verify-lab.sh           step 2  - firewall up? GCP resources healthy? (read-only)
02-configure-ngfw.sh       step 3  - certificates / SSL Forward Proxy / content (XML API)
03-trust-ca.sh             step 4  - lab VMs trust the decryption root CA
destroy.sh                 teardown (consumer, then producer)
PANW-PQC-Lab-Guide.md      the three PQC use cases
```

<br>

## Troubleshooting

| Symptom | Fix |
| :------ | :-- |
| `deploy.sh`: *Customer VPC 'customer-vpc' not found* | The lab environment (`lab-setup/`) is missing, or the wrong project is selected: `gcloud config set project <CUSTOMER_PROJECT_ID>`. |
| Consumer apply: permission denied on the deployment group | Grant `roles/networksecurity.interceptDeploymentExternalUser` on the producer project to the consumer identity, then re-run `./deploy.sh`. |
| `01-verify-lab.sh`: health checks not `HEALTHY` | The firewall is still booting; run `./01-verify-lab.sh --wait`. If it stays unhealthy, compare the loopbacks with the forwarding rules (section 2). |
| `02-configure-ngfw.sh`: content check fails | The firewall management interface needs DNS and internet access (Cloud NAT on the mgmt VPC). Re-run the script a few minutes later. |
| `pqc-check: command not found` | The repository was private when the VM booted. Make it public, then on the VM run `sudo get-pqc-check`. |
| `curl` on a VM: *certificate verify failed* after enabling decryption | Run `./03-trust-ca.sh` again, or check that the decryption rule uses Forward Trust `ngfw-forward-trust`. |
| `03-trust-ca.sh`: SSH fails | The VM must be `RUNNING`, the IAP rule (`35.235.240.0/20`, TCP 22) must exist, and you need `roles/iap.tunnelResourceAccessor`. |

<br>

## Deletion

```bash
./03-trust-ca.sh --remove      # optional, when the lab VMs are reused
./destroy.sh                   # consumer first, then producer
```

`destroy.sh` removes only what `deploy.sh` created. The `lab-setup/` resources (`customer-vpc` and the two VMs) belong to the lab platform; remove them with `terraform destroy` in `lab-setup/`.
