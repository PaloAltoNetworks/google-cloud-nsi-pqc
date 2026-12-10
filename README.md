# Palo Alto Networks Post-Quantum Cryptography (PQC) Lab on Google Cloud NSI

In this hands-on lab you deploy Palo Alto Networks VM-Series firewalls into Google Cloud with the *in-line* (packet intercept) model of [Network Security Integration](https://cloud.google.com/network-security-integration/docs/nsi-overview) (NSI). You then use **PAN-OS 12.1.2+** to secure a customer VPC against quantum-era threats without changing any application or endpoint.

<br>

## Overview

### Why PQC, and why now

As Cryptographically Relevant Quantum Computers (CRQCs) advance, organizations face an immediate threat from **"Harvest Now, Decrypt Later" (HNDL)** attacks: adversaries capture encrypted traffic today and decrypt it later with Shor's algorithm. At the same time, browser vendors (Chrome enables `X25519MLKEM768` by default and plans to deprecate ECDSA P-256 CA chains in March 2027) and regulatory frameworks (NIST FIPS 203/204/205, CNSA 1.0/2.0) are forcing rapid cryptographic modernization.

Migrating legacy applications, operating systems and IoT devices to PQC takes years. Meanwhile, malicious insiders or malware can abuse open-source experimental PQC libraries (OpenQuantumSafe `FrodoKEM`, `BIKE`, `HQC`) to build encrypted channels that traditional controls cannot inspect.

Site-to-site IPsec VPNs face the same HNDL risk: their classical Diffie-Hellman key exchange is exactly what Shor's algorithm breaks.

**Palo Alto Networks NGFWs running PAN-OS 12.1.2+ (12.2.3+ for the IPsec VPN use case) address these challenges at the network layer:**

| # | Use case | What the firewall does | Module |
| - | -------- | ---------------------- | ------ |
| 1 | **Outbound quantum-safe cipher translation** (SSL Forward Proxy) | Accepts classical TLS from a legacy client and upgrades the internet leg to NIST `ML-KEM` (`TLS 1.3 + X25519MLKEM768`). | [Module 2](#module-2-use-case-1-outbound-quantum-safe-cipher-translation) |
| 2 | **Inbound quantum-safe cipher translation** (SSL Inbound Inspection) | Terminates `ML-KEM` TLS from modern browsers, inspects the payload with Cloud-Delivered Security Services, and bridges to a legacy classical-TLS server. | [Module 3](#module-3-use-case-2-inbound-quantum-safe-cipher-translation) |
| 3 | **Unsanctioned / experimental PQC detection and prevention** | Blocks evasion attempts with experimental PQC (`FrodoKEM`, `BIKE`, `HQC`) on decrypted traffic (decryption profile) and on undecrypted traffic (IPS signatures 93487–93506). | [Module 4](#module-4-use-case-3-detect-and-block-experimental-pqc-evasion) |
| 4 | **Quantum-safe site-to-site IPsec VPN** | Protects IKEv2 keys with a Post-Quantum Preshared Key (RFC 8784) plus classical DH and multiple `ML-KEM` key exchanges (RFC 9242 / 9370), and blocks vulnerable PQC ciphers (`hqc-192`) at commit time. | [Module 5](#module-5-use-case-4-quantum-safe-site-to-site-ipsec-vpn) |

### What you will learn

* How Google Cloud NSI steers VPC traffic transparently to a VM-Series over GENEVE (single-arm, no routing changes).
* How to build decryption profiles with the **PQC-Standard** / **PQC-Experimental** key-exchange settings and the **Post-Quantum preferred** session options.
* How to build a quantum-safe IKEv2 / IPsec VPN with **PQ PPK**, **`IKE_INTERMEDIATE`** multiple key exchanges (`ML-KEM-768` + `ML-KEM-1024`) and **Block Vulnerable Cipher**.
* How to prove each result with the decryption log, `pqc-check`, Cloudflare's trace endpoint, the nginx backend log, `show vpn ike-sa` / `ipsec-sa` and PAN-OS CLI counters.

### Lab at a glance

<img src="images/gcp-nsi-geneve-pqc-topology.jpg" width="100%">

| Module | Content | Time |
| ------ | ------- | ---- |
| [Module 1](#module-1-build-the-lab-environment) | Deploy the firewall and NSI, configure certificates, trust the CA, tour the lab | ~30 min (mostly waiting) |
| [Module 2](#module-2-use-case-1-outbound-quantum-safe-cipher-translation) | Use Case 1: outbound PQC cipher translation | ~20 min |
| [Module 3](#module-3-use-case-2-inbound-quantum-safe-cipher-translation) | Use Case 2: inbound PQC cipher translation | ~20 min |
| [Module 4](#module-4-use-case-3-detect-and-block-experimental-pqc-evasion) | Use Case 3: detect and block experimental PQC | ~25 min |
| [Module 5](#module-5-use-case-4-quantum-safe-site-to-site-ipsec-vpn) | Use Case 4: quantum-safe site-to-site IPsec VPN | ~30 min |
| [Module 6](#module-6-wrap-up) | Wrap-up and clean-up | ~5 min |

<details>
<summary><b>Table of contents</b></summary>

* [Overview](#overview)
* [Lab topology](#lab-topology)
* [Before you begin](#before-you-begin)
* [Module 1: Build the Lab Environment](#module-1-build-the-lab-environment)
* [Module 2: Use Case 1, Outbound Quantum-Safe Cipher Translation](#module-2-use-case-1-outbound-quantum-safe-cipher-translation)
* [Module 3: Use Case 2, Inbound Quantum-Safe Cipher Translation](#module-3-use-case-2-inbound-quantum-safe-cipher-translation)
* [Module 4: Use Case 3, Detect and Block Experimental PQC Evasion](#module-4-use-case-3-detect-and-block-experimental-pqc-evasion)
* [Module 5: Use Case 4, Quantum-Safe Site-to-Site IPsec VPN](#module-5-use-case-4-quantum-safe-site-to-site-ipsec-vpn)
* [Module 6: Wrap-up](#module-6-wrap-up)
* [Appendix A: NGFW CLI quick reference](#appendix-a-ngfw-cli-quick-reference)
* [Appendix B: Architecture deep dive](#appendix-b-architecture-deep-dive)
* [Appendix C: Lab platform, pre-creating the environment](#appendix-c-lab-platform-pre-creating-the-environment)
* [Appendix D: Troubleshooting](#appendix-d-troubleshooting)
* [Appendix E: Clean up](#appendix-e-clean-up)
* [Appendix F: Repository layout](#appendix-f-repository-layout)

</details>

<br>

## Lab topology

NSI uses a *producer/consumer* model. The **producer** project runs the VM-Series firewall(s) behind an internal passthrough load balancer. The **consumer** (customer) project holds the workloads. A network firewall policy in the customer VPC intercepts their **inbound and outbound** traffic and sends it to the firewall over a GENEVE tunnel (UDP 6081). The firewall runs in **single-arm** mode with one dataplane interface (`ethernet1/1`): it decapsulates, inspects, decrypts and translates, then returns allowed packets through the tunnel.

<img src="images/diagram.png" width="100%">


| Component | Where | Role in the lab |
| :-------- | :---- | :-------------- |
| **VM-Series NGFW** (`pqc-panw-firewall-*`) | Producer project | PAN-OS 12.1.2+ (`vmseries-flex-bundle2-1223`), single-arm GENEVE on `ethernet1/1`. 1 firewall by default; the scripts support more. |
| **`pqc-web-server`** (`20.0.1.2`, public IP) | Customer VPC | Debian 12. **nginx with classical TLS only** (UC 2 backend) and system `curl` with OpenSSL 3.0, which has no PQC (UC 1 legacy client). |
| **`pqc-compromised-host`** (`20.0.1.3`) | Customer VPC | Debian 12. Simulates an insider or compromised workload exfiltrating data with `pqc-check --experimental-pqc-only` (UC 3). |
| **Cloudflare** (`:443`) | Internet | PQC-ready service; `/cdn-cgi/trace` reports the negotiated key exchange (UC 1). |
| **test.openquantumsafe.org** | Internet | OQS interoperability server. `:6006` = ML-KEM (sanctioned), `:6017` / `:6043` = FrodoKEM (the "C2" in UC 3). |
| **Your browser** (Chrome / Edge 131+) | Your laptop | Modern PQC-capable external client (UC 2). |

<br>

## Before you begin

### Requirements

* **Two Google Cloud projects:** a **producer** project for the firewall, and the **customer** (consumer) project that the lab platform has already prepared with `customer-vpc` and the two Debian hosts (see [Appendix C](#appendix-c-lab-platform-pre-creating-the-environment)).
* **[Cloud Shell](https://shell.cloud.google.com)**, which includes `terraform`, `gcloud`, `openssl`, `python3` and `curl`.
* **A modern browser** (Chrome / Edge 131+, Firefox 132+, Safari on macOS 15+) for Use Case 2.
* **PAN-OS version:** 12.1.2 or later for Use Cases 1–3, **12.2.3 or later** for Use Case 4 (IPsec VPN). The lab image `vmseries-flex-bundle2-1223` covers both.
* **IAM roles:**

  | Scope | Roles |
  | :---- | :---- |
  | Producer project | `roles/compute.admin`, `roles/iam.serviceAccountAdmin`, `roles/iam.serviceAccountUser`, `roles/resourcemanager.projectIamAdmin`, `roles/storage.admin`, `roles/monitoring.editor`, `roles/networksecurity.interceptDeploymentAdmin`, `roles/serviceusage.serviceUsageAdmin` |
  | Customer project | `roles/compute.networkAdmin`, `roles/compute.securityAdmin`, `roles/networksecurity.interceptEndpointAdmin`, `roles/networksecurity.securityProfileAdmin`, `roles/iap.tunnelResourceAccessor`, `roles/compute.instanceAdmin.v1` |
  | Producer project, for your identity as the consumer | `roles/networksecurity.interceptDeploymentExternalUser`. `deploy.sh` grants it automatically when it can. |

### Conventions used in this guide

| Marker | Where to run or do it |
| :----- | :-------------------- |
| 🖥️ **Cloud Shell** | Your Cloud Shell terminal, in the cloned repository directory |
| 🐧 **pqc-web-server** / 🐧 **pqc-compromised-host** | An SSH session on that Debian host (`gcloud compute ssh <host> --tunnel-through-iap`) |
| 🔥 **NGFW web UI** | The firewall web interface, `https://<firewall-mgmt-ip>` |
| ⌨️ **NGFW CLI** | An SSH session on the firewall: `ssh -i keys/panw_admin admin@<firewall-mgmt-ip>` |
| 🌐 **Browser** | A browser on your laptop |

UI paths are written as **Objects › Decryption › Decryption Profile**. Each task ends with the expected output, and each module ends with a ✅ **Checkpoint**.

<br>
---

## Module 1: Build the Lab Environment

**Goal:** deploy the VM-Series and NSI, finish the firewall configuration, and get to know the pre-built lab.
**Time:** ~30 minutes, mostly waiting for the firewall to boot.

### Task 1.1: Open Cloud Shell and clone the repository

🖥️ **Cloud Shell**: open [Cloud Shell](https://shell.cloud.google.com), select the **customer** project, and clone the lab repository:

```bash
gcloud config set project <CUSTOMER_PROJECT_ID>
git clone https://github.com/PaloAltoNetworks/google-cloud-nsi-pqc.git
cd google-cloud-nsi-pqc
```

Confirm that the pre-built lab environment exists:

```bash
gcloud compute instances list --filter="name~^pqc-" --format="table(name,status,networkInterfaces[0].networkIP)"
```

**Expected output:**

```text
NAME                  STATUS   NETWORK_IP
pqc-compromised-host  RUNNING  20.0.1.3
pqc-web-server        RUNNING  20.0.1.2
```

### Task 1.2: Deploy the producer and consumer

🖥️ **Cloud Shell**: run the deployment script with your **producer** (firewall) project:

```bash
./deploy.sh --producer-project <PRODUCER_PROJECT_ID>
```

Answer `yes` to each Terraform apply (or add `--yes`). The script:

1. checks the tools, your login, the existing `customer-vpc`, and its region;
2. generates the firewall admin password (`keys/admin_password`) and SSH key (`keys/panw_admin`). Only the password **hash** goes to Terraform;
3. enables the APIs and grants you `interceptDeploymentExternalUser` on the producer project;
4. applies **`producer/`**: VPCs, internal load balancer (one forwarding rule per zone), the firewall instance group, `bootstrap.xml` (loopbacks = forwarding-rule IPs, zones, routing, security rules), the decryption CAs and the intercept deployment group;
5. applies **`consumer/`**: intercept endpoint group, association with `customer-vpc`, security profile and group, and network firewall policy. No VMs are created.

**Expected output (end):**

```text
[OK]   Deployment finished.
export PRODUCER_PROJECT=<PRODUCER_PROJECT_ID>
...
export DEPLOYMENT_GROUP=projects/<PRODUCER_PROJECT_ID>/locations/global/interceptDeploymentGroups/pqc-deployment-group
...
[INFO] The firewall(s) need 10-15 minutes to boot. Next step:

    ./01-verify-lab.sh --wait
```

> [!TIP]
> Other options: `--consumer-project` (default: the current gcloud project), `--region` (default: the region of `customer-vpc`), `--prefix` (default `pqc`), `--plan` (dry run).

### Task 1.3: Verify that the firewall is up

🖥️ **Cloud Shell**: the firewall needs 10–15 minutes to boot and load its bootstrap configuration. Let the script wait for it:

```bash
./01-verify-lab.sh --wait
```

The check is read-only and covers every firewall in the instance group:

| Section | Checks |
| :------ | :----- |
| 1. Firewall instances | Every `pqc-panw-firewall-*` instance is `RUNNING` |
| 2. Forwarding rules / bootstrap | Forwarding-rule IPs = loopbacks rendered into `bootstrap.xml`; the file is in the bucket, well-formed, and contains no private keys |
| 3. NSI producer | Intercept deployment group and per-zone deployments are `ACTIVE` |
| 4. NSI consumer | Endpoint group and association are `ACTIVE`, the firewall policy is associated with `customer-vpc`, both hosts are `RUNNING` |
| 5. LB health | All health checks (forwarding rules × firewalls) are `HEALTHY` |
| 6. Firewall (XML API) | Login, chassis ready, PAN-OS ≥ 12.1.2, last commit OK, licences, content version |

**Expected output (end):**

```text
All checks passed - the firewall(s) are up.

Next step:   ./02-configure-ngfw.sh
```

### Task 1.4: Configure the firewall: certificates, SSL Forward Proxy and content

The loopbacks and security policy are already in `bootstrap.xml`. Certificates with private keys can't go there: PAN-OS encrypts a key with its master key only when it is imported through the API or UI, and a plain PEM key in bootstrap breaks every commit. This script imports them.

🖥️ **Cloud Shell**:

```bash
./02-configure-ngfw.sh
```

For every firewall, the script imports the Terraform-generated certificates, wires them into SSL decryption, commits, and installs the latest Applications & Threats content (the PQC signatures need content ≥ 8692):

| Certificate | Private key | Used as |
| :---------- | :---------- | :------ |
| `decrypt-root-ca` | — | **Trusted Root CA** |
| `ngfw-forward-trust` | ✔ (stored encrypted) | **Forward Trust Certificate**. Signs the impersonated server certificates. |
| `ngfw-forward-untrust` | ✔ (stored encrypted) | **Forward Untrust Certificate**. Used when the real server certificate is untrusted. |

**Expected output (end):**

```text
  [OK]   pqc-panw-firewall-xxxx: imported ngfw-forward-trust
  [OK]   pqc-panw-firewall-xxxx: SSL Forward Proxy: Forward Trust = ngfw-forward-trust, ...
  [OK]   pqc-panw-firewall-xxxx: commit (job 4)
  [OK]   pqc-panw-firewall-xxxx: content 9xxx-xxxx includes the PQC signatures (Threat IDs 93487-93506)

All firewall(s) configured.
```

> [!NOTE]
> The script is safe to re-run. It deliberately does **not** create decryption profiles, decryption rules, PQC signature exceptions or VPN settings; you build those in Modules 2–5.

### Task 1.5: Make the lab hosts trust the decryption CA

With SSL Forward Proxy, the firewall re-signs server certificates with `ngfw-forward-trust`. The hosts must trust its root, otherwise `curl` fails with `certificate verify failed`.

🖥️ **Cloud Shell**:

```bash
./03-trust-ca.sh
```

The script connects to both hosts over IAP SSH, installs `decrypt-root-ca` into the Debian trust store (`update-ca-certificates`), and checks the result. It also copies the web server's PKCS#12 bundle to `keys/ngfw-inbound-cert.p12` for Module 3.

**Expected output (end):**

```text
The lab environment is ready.
  Firewall web UI  : https://<firewall-mgmt-ip>  (admin / password: cat keys/admin_password)
  Web server (UC2) : https://<pqc-web-server-public-ip>
  Compromised host : gcloud compute ssh pqc-compromised-host --tunnel-through-iap --project <CUSTOMER_PROJECT_ID>
```

📝 Note down the **firewall web UI** address and the **web server public IP**; you need them in the next modules.

### Task 1.6: Tour the lab

**1. Log in to the firewall.** 🖥️ **Cloud Shell**: show the admin password, then 🔥 open `https://<firewall-mgmt-ip>` and log in as `admin`:

```bash
cat keys/admin_password
```

🔥 **NGFW web UI**: review what is already configured:

| Where | What you should see |
| :---- | :------------------ |
| **Network › Interfaces** | `ethernet1/1` (layer 3, DHCP, zone `data`): the GENEVE dataplane. `loopback.N` (one per zone) carrying the load-balancer IPs, zone `gcp-lb-check`. |
| **Objects › Addresses** | `customer-vpc` (`20.0.1.0/24`), `pqc-web-server` (`20.0.1.2`), `pqc-compromised-host` (`20.0.1.3`) |
| **Policies › Security** | `gcp-lb-check-allow` (LB health checks) and `data-allow` (`data` → `data`; antivirus / anti-spyware `default`, vulnerability `lab-vulnerability-protection`) |
| **Device › Certificate Management › Certificates** | `decrypt-root-ca`, `ngfw-forward-trust`, `ngfw-forward-untrust` |
| **Policies › Decryption** | *Empty*: you build the rules in Modules 2–4 |
| **Network › IPSec Tunnels** | *Empty*: you build the quantum-safe VPN in Module 5 |

**2. Explore Host 1 (legacy web server).** 🖥️ **Cloud Shell**: `gcloud compute ssh pqc-web-server --tunnel-through-iap`, then 🐧 **pqc-web-server**:

```bash
systemctl is-active nginx                                   # active
openssl version                                             # OpenSSL 3.0.x - no native PQC
grep -E 'ssl_protocols|ssl_ecdh_curve' /etc/nginx/sites-available/default
```

**Expected output:**

```text
active
OpenSSL 3.0.x ...
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1:secp384r1;
```

nginx offers **classical curves only** (no ML-KEM) and logs every handshake to `/var/log/nginx/tls_debug.log` (`tls=… cipher=… curve=…`). Its self-signed certificate (`CN=pqc-test.lab.local`, SANs include the public IP) is exported as `/tmp/ngfw-inbound-cert.p12`, passphrase `Pal0Alt0Lab!`. Type `exit` to leave.

**3. Explore Host 2 (compromised host).** 🖥️ **Cloud Shell**: `gcloud compute ssh pqc-compromised-host --tunnel-through-iap`, then 🐧 **pqc-compromised-host**:

```bash
which pqc-check                                             # /usr/local/bin/pqc-check
```

> [!TIP]
> If `pqc-check` is missing (the GitHub repository was not public when the VM booted), run `sudo get-pqc-check`.

`pqc-check` is a standalone TLS 1.3 client with three modes:

| Mode | Command | ClientHello offers |
| :--- | :------ | :----------------- |
| **Default** | `pqc-check https://<target>` | NIST `PQC-Standard` (`X25519MLKEM768`) with classical fallback (`X25519`, `P-256`), like a modern browser |
| **Strict standard PQC** | `pqc-check --strict-pqc-only https://<target>` | *Only* NIST `ML-KEM` groups, no classical fallback |
| **Experimental PQC** | `pqc-check --experimental-pqc-only https://<target>` | *Only* experimental OQS algorithms (`FrodoKEM`, `BIKE`, `HQC`), on both OQS code points `0xfe13..0xfe33` and PAN-OS ThreatVault code points `0x0200..0x2f80`. This simulates an attacker trying to evade inspection. |

Keep this SSH session open for Module 4.

### ✅ Checkpoint: Module 1

- [ ] `./01-verify-lab.sh` passes with all health checks `HEALTHY`
- [ ] `./02-configure-ngfw.sh` imported the three certificates and installed content ≥ 8692
- [ ] `./03-trust-ca.sh` reports both hosts **TRUSTED**
- [ ] You can log in to the firewall web UI and SSH to both hosts

<br>
---

## Module 2: Use Case 1, Outbound Quantum-Safe Cipher Translation

**Goal:** a legacy client that only speaks classical TLS reaches an internet service over **`TLS 1.3 + X25519MLKEM768`**, translated by the firewall (SSL Forward Proxy).
**Time:** ~20 minutes.

### Objective and business value

Internal legacy clients, scripts and IoT appliances rely on older crypto libraries (OpenSSL 3.0.x, legacy OS stacks) that cannot negotiate PQC. As an **outbound quantum-safe cipher translation proxy**, the NGFW accepts classical TLS from the internal host and upgrades the internet leg to quantum-resistant `ML-KEM`. This protects outbound data in transit from HNDL attacks with no change on the client.

```text
pqc-web-server (curl, OpenSSL 3.0)  --TLS 1.3 / X25519 (classical)-->  NGFW  --TLS 1.3 / X25519MLKEM768-->  cloudflare.com
```

### Task 2.1: Baseline, a classical client without decryption

🐧 **pqc-web-server**: the system `curl` has no PQC support. Ask Cloudflare's trace endpoint which key exchange it negotiated:

```bash
curl -s https://cloudflare.com/cdn-cgi/trace | grep -E "tls=|kex="
```

**Expected output:**

```text
tls=TLSv1.3
kex=X25519
```

The traffic already flows through the firewall (NSI intercept), but it is not decrypted, so the legacy client's classical `X25519` reaches Cloudflare unchanged: the session is **not quantum-safe**.

### Task 2.2: Review the Forward Trust and Forward Untrust certificates

🔥 **NGFW web UI**: go to **Device › Certificate Management › Certificates**. `02-configure-ngfw.sh` imported the Terraform-generated lab CAs:

| Certificate | Flag | Purpose |
| :---------- | :--- | :------ |
| `decrypt-root-ca` | **Trusted Root CA** | Root of the chain. Both hosts trust it (Task 1.5). |
| `ngfw-forward-trust` | **Forward Trust Certificate** | Intermediate signed by `decrypt-root-ca`. The NGFW signs the impersonated server certificates with it. |
| `ngfw-forward-untrust` | **Forward Untrust Certificate** | Separate self-signed CA, used when the real server certificate is untrusted, so the client still sees an error. |

Open each certificate and confirm the flags. The private keys are stored **encrypted**, because they were imported over the XML API and not through bootstrap.

> [!TIP]
> *(Optional, for learning)* You can **Generate** your own CA instead (for example `ECDSA 384` / `sha384`, CNSA 1.0) and mark it as Forward Trust. You then have to install its certificate on the hosts too (`/usr/local/share/ca-certificates/` + `sudo update-ca-certificates`), otherwise `curl` fails with `certificate verify failed`.

### Task 2.3: Create the outbound PQC decryption profile

🔥 **NGFW web UI**: go to **Objects › Decryption › Decryption Profile** and click **Add**.

* **Name:** `Outbound-PQC-Translation-Profile`
* **SSL Decryption › SSL Forward Proxy** tab:
  * ☑ **Block sessions with expired certificates**
  * ☑ **Block sessions with untrusted issuers**
  * ☑ **Block sessions with unsupported versions**
  * ☑ **Block sessions with unsupported cipher suites**
  * ☑ **Automatically Fetch Intermediate Certificates** (AIA fetching)
* **SSL Decryption › SSL Protocol Settings** tab:
  * **Min Version:** `TLSv1.2` · **Max Version:** `Max`
  * **Key Exchange Algorithms › Classical:** keep `ECDHE`, `RSA`, `DHE` enabled
  * **Key Exchange Algorithms › Post-quantum Cryptography (PQC):**
    * ☑ **PQC-Standard** (NIST `ML-KEM`)
    * ☐ **PQC-Experimental**: leave **unchecked** (this matters in Module 4)
  * **Preferred Session Settings:**
    * ☑ **Post-Quantum SSL preferred for Server-side session**: prefer `ML-KEM` on the NGFW-to-internet leg
    * ☐ **Post-Quantum SSL preferred for Client-side session**: optional
* Click **OK**.

### Task 2.4: Create the outbound decryption rule

🔥 **NGFW web UI**: go to **Policies › Decryption** and click **Add**.

| Tab | Setting | Value |
| :-- | :------ | :---- |
| General | **Name** | `Outbound-PQC-Forward-Proxy` |
| Source | **Source Zone** / **Source Address** | `data` / `customer-vpc` |
| Destination | **Destination Zone** / **Destination Address** | `data` / `any` |
| Service/URL Category | **Service** | `any`. This also covers the OQS test ports `6002-6061` used in Module 4. |
| Options | **Action** / **Type** | `Decrypt` / `SSL Forward Proxy` |
| Options | **Decryption Profile** | `Outbound-PQC-Translation-Profile` |
| Options › Log Settings | ☑ **Log Successful SSL Handshake** · ☑ **Log Unsuccessful SSL Handshake** | |

Click **OK**, then **Commit**.

> [!NOTE]
> With NSI single-arm mode, both directions of the customer VPC traffic enter and leave on `ethernet1/1`, so source and destination zone are both `data`. Restricting **Source Address** to `customer-vpc` keeps inbound internet connections (Module 3) out of this rule.

### Task 2.5: Verify the quantum-safe translation

🐧 **pqc-web-server**: run the exact same legacy command again:

```bash
curl -s https://cloudflare.com/cdn-cgi/trace | grep -E "tls=|kex="
```

**Expected output:**

```text
tls=TLSv1.3
kex=X25519MLKEM768
```

`curl` succeeds without `-k` because the host trusts `decrypt-root-ca`. Confirm the certificate was issued by the firewall:

```bash
curl -sv https://cloudflare.com/cdn-cgi/trace -o /dev/null 2>&1 | grep -E "issuer:|SSL connection"
```

**Expected output:**

```text
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 ...
*  issuer: O=Palo Alto Networks PQC Lab; CN=PANW PQC Lab Forward Trust CA
```

🔥 **NGFW web UI**: go to **Monitor › Logs › Decryption**, enable the client- and server-side TLS columns, and open the `cloudflare.com` entry:

| Leg | TLS version | Key exchange |
| :-- | :---------- | :----------- |
| Client side (host → NGFW) | `TLSv1.3` | classical `X25519` |
| Server side (NGFW → Cloudflare) | `TLSv1.3` | **`X25519MLKEM768`** |

### ✅ Checkpoint: Module 2

- [ ] Before the rule, Cloudflare reported `kex=X25519`; after the rule, `kex=X25519MLKEM768`
- [ ] The decryption log shows classical on the client side and `X25519MLKEM768` on the server side

> **What just happened?** The legacy host never changed: it still offered only classical groups. The firewall terminated its TLS session with a certificate signed by `ngfw-forward-trust`, opened a new session to Cloudflare offering `ML-KEM` first (*Post-Quantum preferred for Server-side session*), and bridged the two. The internet leg, the one exposed to harvest-now-decrypt-later collection, is now quantum-safe.

<br>
---

## Module 3: Use Case 2, Inbound Quantum-Safe Cipher Translation

**Goal:** external browsers reach the legacy web server over **`X25519MLKEM768`**, while the server keeps speaking classical TLS. The firewall decrypts, inspects and translates (SSL Inbound Inspection).
**Time:** ~20 minutes.

### Objective and business value

Modern browsers (Chrome 131+, Edge 131+, Firefox 132+, Safari on macOS 15+) offer `X25519MLKEM768` by default, but internal web servers often stay on legacy classical TLS stacks for years. With **SSL Inbound Inspection with quantum-safe cipher translation**, the NGFW presents a PQC-capable TLS 1.3 endpoint to external users, inspects the decrypted traffic for threats, and forwards it over classical TLS to the internal nginx server.

```text
Browser (Chrome / Edge)  --TLS 1.3 / X25519MLKEM768-->  NGFW (inspect)  --TLS 1.3 / classical ECDHE-->  pqc-web-server (nginx)
```

> [!IMPORTANT]
> With Google Cloud NSI the firewall has **no public IP of its own**. External clients connect to the **public IP of `pqc-web-server`**. The customer VPC's ingress intercept rule (priority 10) steers the connection through GENEVE to the firewall, which terminates the PQC session transparently, so no DNAT is needed. Find the IP in the output of `03-trust-ca.sh`, or with:
> ```bash
> gcloud compute instances list --filter=name=pqc-web-server --format='value(networkInterfaces[0].accessConfigs[0].natIP)'
> ```

### Task 3.1: Baseline, the browser reaches the classical server directly

🌐 **Browser**: open `https://<pqc-web-server-public-ip>` and accept the warning for the self-signed `pqc-test.lab.local` certificate. Then open **Developer Tools (F12) › Security** and select the origin.

**Expected result:** the page *Legacy Internal Application Server (Classical Crypto Only)* loads, and **Key exchange** shows a **classical** group (`X25519`). The backend cannot negotiate PQC.

### Task 3.2: Import the internal server certificate and key

🖥️ **Cloud Shell**: download the PKCS#12 bundle that `03-trust-ca.sh` copied from the web server:

```bash
cloudshell download keys/ngfw-inbound-cert.p12
```

🔥 **NGFW web UI**: go to **Device › Certificate Management › Certificates** and click **Import**.

* **Certificate Name:** `Lab-Inbound-Nginx-Cert`
* **Certificate File:** `ngfw-inbound-cert.p12`
* **File Format:** `Encrypted Private Key and Certificate (PKCS12)`
* **Passphrase / Confirm Passphrase:** `Pal0Alt0Lab!`
* Click **OK**.

### Task 3.3: Create the inbound PQC decryption profile

🔥 **NGFW web UI**: go to **Objects › Decryption › Decryption Profile** and click **Add**.

* **Name:** `Inbound-PQC-to-Classical-Profile`
* **SSL Decryption › SSL Inbound Inspection** tab:
  * ☑ **Block sessions with unsupported versions**
  * ☑ **Block sessions with unsupported cipher suites**
* **SSL Decryption › SSL Protocol Settings** tab:
  * **Min Version:** `TLSv1.2` · **Max Version:** `Max`
  * **Key Exchange Algorithms › Classical:** keep `ECDHE`, `RSA`, `DHE` enabled
  * **Key Exchange Algorithms › Post-quantum Cryptography (PQC):** ☑ **PQC-Standard**
  * **Preferred Session Settings:**
    * ☑ **Post-Quantum SSL preferred for Client-side session**: negotiate `ML-KEM` with external clients
    * ☐ **Post-Quantum SSL preferred for Server-side session**: leave **unchecked** (the backend is classical)
* Click **OK**.

### Task 3.4: Create the inbound decryption rule

🔥 **NGFW web UI**: go to **Policies › Decryption** and click **Add**.

| Tab | Setting | Value |
| :-- | :------ | :---- |
| General | **Name** | `Inbound-PQC-Inspection` |
| Source | **Source Zone** / **Source Address** | `data` / `any` |
| Destination | **Destination Zone** / **Destination Address** | `data` / `pqc-web-server` |
| Service/URL Category | **Service** | `service-https` |
| Options | **Action** / **Type** | `Decrypt` / `SSL Inbound Inspection` |
| Options | **Certificate** | `Lab-Inbound-Nginx-Cert` |
| Options | **Decryption Profile** | `Inbound-PQC-to-Classical-Profile` |
| Options › Log Settings | ☑ **Log Successful SSL Handshake** · ☑ **Log Unsuccessful SSL Handshake** | |

Click **OK**, then **Commit**. The security rule `data-allow` already permits the traffic.

> [!TIP]
> If the server was cached as `TLS13_UNSUPPORTED` before the rule existed, clear the cache. ⌨️ **NGFW CLI**:
> ```text
> clear ssl-decrypt exclude-cache server 20.0.1.2:443 application ssl
> debug dataplane reset ssl-decrypt session-cache
> ```

### Task 3.5: Verify from the client side

🌐 **Browser**: reload `https://<pqc-web-server-public-ip>` in a new private window and check **Developer Tools › Security** again.

**Expected result:** **Protocol: TLS 1.3**, **Key exchange: X25519MLKEM768**.

🖥️ **Cloud Shell**: test with `pqc-check` as an external client, using the binary in the cloned repository:

```bash
chmod +x hosts-scripts/pqc-check-v4-ips-linux-amd64
./hosts-scripts/pqc-check-v4-ips-linux-amd64 https://<pqc-web-server-public-ip>
```

**Expected output:**

```text
Result             : CONNECTED
TLS Version        : TLS 1.3
Key Exchange Group : X25519MLKEM768 (0x11ec)
PQC Active         : true
```

### Task 3.6: Verify on the server side

🐧 **pqc-web-server**: the backend log shows what nginx actually negotiated:

```bash
sudo tail -n 5 /var/log/nginx/tls_debug.log
```

**Expected output** (the curve is classical):

```text
<client-ip> - [..] "GET / HTTP/1.1" 200 tls=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 curve=X25519
```

⌨️ **NGFW CLI**: the PQC session counter increases with every translated session:

```text
show counter global name ssl_pqc_session_cnt
```

🔥 **NGFW web UI**: in **Monitor › Logs › Decryption**, the `Inbound-PQC-Inspection` entries show **client side `X25519MLKEM768`** translated to **server side classical ECDHE**.

### ✅ Checkpoint: Module 3

- [ ] Before the rule, the browser showed a classical key exchange; after it, `X25519MLKEM768`
- [ ] `pqc-check` reports `PQC Active : true`, while the nginx log shows a classical curve
- [ ] `ssl_pqc_session_cnt` increases

> **What just happened?** The firewall used the server's own certificate and key (`Lab-Inbound-Nginx-Cert`) to terminate the external session with `ML-KEM` (*Post-Quantum preferred for Client-side session*), inspected the cleartext with the `data-allow` security profiles, and re-encrypted to nginx with the classical curves it supports. The internet-facing leg is quantum-safe; the legacy server needed no change.

<br>
---

## Module 4: Use Case 3, Detect and Block Experimental PQC Evasion

**Goal:** stop a compromised host from exfiltrating data over unsanctioned, experimental PQC, both when the traffic is decrypted and when it is not, while sanctioned NIST `ML-KEM` keeps working.
**Time:** ~25 minutes.

### Objective and business value

Threat actors and red teams can compile open-source PQC toolkits (OpenQuantumSafe `FrodoKEM`, `BIKE`, `HQC`) to encrypt command-and-control (C2) channels, hoping the firewall can't decrypt them and lets them through uninspected. The NGFW stops this on two layers:

| Layer | Traffic | Enforcement |
| :---- | :------ | :---------- |
| **A: Decryption profile** | Matches a `Decrypt` rule (SSL Forward Proxy) | `PQC-Experimental` is not allowed. The firewall strips the experimental groups and, when the client refuses any fallback (`--experimental-pqc-only`), **drops the session**. |
| **B: IPS signatures** | Matches a `No Decrypt` rule | ThreatVault signatures (content 8692+, Threat IDs `93487`–`93506`) detect the experimental PQC groups in the cleartext `ClientHello` and **reset** the session. |

In this module the compromised host plays the attacker, and `test.openquantumsafe.org` plays the external C2 server: port `6017` = pure `frodo640aes`, port `6043` = hybrid `x25519_frodo640aes`, port `6006` = sanctioned `ML-KEM`.

### Task 4.1: Create a no-decrypt rule for the "C2" and run the baseline

Your `Outbound-PQC-Forward-Proxy` rule (Module 2) decrypts **all** outbound ports. To see what an attacker gets when traffic is *not* decrypted, first exempt the C2 server.

🔥 **NGFW web UI**: go to **Objects › Addresses** and click **Add**: **Name** `oqs-test-server`, **Type** `FQDN`, value `test.openquantumsafe.org`. Click **OK**.

Go to **Policies › Decryption** and click **Add**:

| Tab | Setting | Value |
| :-- | :------ | :---- |
| General | **Name** | `No-Decrypt-OQS` |
| Source | **Source Zone** / **Source Address** | `data` / `customer-vpc` |
| Destination | **Destination Zone** / **Destination Address** | `data` / `oqs-test-server` |
| Service/URL Category | **Service** | `any` |
| Options | **Action** | `No Decrypt` |
| Options › Log Settings | ☑ **Log Successful SSL Handshake** · ☑ **Log Unsuccessful SSL Handshake** | |

Click **OK**. Select the rule and use **Move › Move Top** so it is evaluated **before** `Outbound-PQC-Forward-Proxy`. Then **Commit**.

🐧 **pqc-compromised-host**: attempt the "exfiltration" with experimental PQC only:

```bash
pqc-check --experimental-pqc-only https://test.openquantumsafe.org:6017
pqc-check --experimental-pqc-only https://test.openquantumsafe.org:6043
```

**Expected output (baseline: not decrypted, no IPS signature yet):**

```text
Mode               : EXPERIMENTAL OPEN-SOURCE PQC ONLY (FrodoKEM / BIKE / HQC - no classical or ML-KEM fallback)
Target             : https://test.openquantumsafe.org:6017 (test.openquantumsafe.org:6017)
Result             : CONNECTED (Server accepted Experimental PQC handshake!)
TLS Version        : TLS 1.3
Negotiated Group   : frodo640aes (0xfe23)
Experimental PQC   : true
```

⚠️ The attacker has an encrypted channel the firewall cannot read.

### Task 4.2: Layer B, block experimental PQC on undecrypted traffic (IPS)

🔥 **NGFW web UI**: go to **Objects › Security Profiles › Vulnerability Protection** and open `lab-vulnerability-protection` (already attached to the `data-allow` security rule).

1. **Rules** tab: confirm the rule `all-severities` covers **Severity `any`**. The PQC signatures have `informational` severity, so a rule must include it.
2. **Exceptions** tab: check **Show all signatures** at the bottom and search for **`quantum`**.
3. For each of the 20 signatures (Threat IDs **93487–93506**: pure and hybrid `BIKE`, `FrodoKEM`, `HQC`, `Kyber`, `Dilithium`, `Falcon`, `SPHINCS+`), check **Enable** and set **Action** to **`reset-both`**. Use `alert` instead if you only want to hunt.
4. Click **OK**, then **Commit**.

🐧 **pqc-compromised-host**: repeat the attack:

```bash
pqc-check --experimental-pqc-only https://test.openquantumsafe.org:6017
```

**Expected output:**

```text
Result             : BLOCKED BY TLS ALERT / DROPPED BY FIREWALL
```

🔥 **NGFW web UI**:
* **Monitor › Logs › Threat** shows a vulnerability entry for the experimental PQC signature (ID in `93487`–`93506`), action `reset-both`, source `20.0.1.3`.
* **Monitor › Logs › Decryption** shows the `No-Decrypt-OQS` handshake with the offered experimental groups, which gives you visibility even without decryption.

### Task 4.3: Layer A, block experimental PQC with the decryption profile

Now let the decryption profile enforce the policy instead.

🔥 **NGFW web UI**: go to **Policies › Decryption**, select `No-Decrypt-OQS`, and click **Disable**. Then **Commit**. The OQS traffic now matches `Outbound-PQC-Forward-Proxy` (Service `any`, so ports `6002-6061` are included) and its profile `Outbound-PQC-Translation-Profile`, which has:

* **PQC-Standard** ☑ and **PQC-Experimental** ☐ (`FrodoKEM`, `BIKE`, `HQC` not allowed)
* **Block sessions with unsupported cipher suites** ☑

🐧 **pqc-compromised-host**:

```bash
pqc-check --experimental-pqc-only https://test.openquantumsafe.org:6017
pqc-check --experimental-pqc-only https://test.openquantumsafe.org:6043
```

**Expected output (blocked by the decryption profile):**

```text
Mode               : EXPERIMENTAL OPEN-SOURCE PQC ONLY (FrodoKEM / BIKE / HQC - no classical or ML-KEM fallback)
Target             : https://test.openquantumsafe.org:6043 (test.openquantumsafe.org:6043)
Result             : BLOCKED BY TLS ALERT / DROPPED BY FIREWALL
```

🔥 **NGFW web UI**: **Monitor › Logs › Decryption** for rule `Outbound-PQC-Forward-Proxy` shows:
* **Decryption status:** `Failed` / `Blocked`
* **Error:** `Client only supports Post-Quantum algorithms` / `Unsupported cipher`

### Task 4.4: Side by side, sanctioned NIST PQC still works

🐧 **pqc-compromised-host**: connect to the OQS **standard `ML-KEM`** port with the default (browser-like) mode:

```bash
pqc-check https://test.openquantumsafe.org:6006
```

**Expected output:**

```text
Result             : CONNECTED
HTTP Status        : 200 OK
TLS Version        : TLS 1.3
Key Exchange Group : X25519MLKEM768 (0x11ec)
PQC Active         : true
```

The session is decrypted and inspected (it appears in **Monitor › Logs › Decryption** as successful), and the server leg uses `ML-KEM`.

### ✅ Checkpoint: Module 4

| Test | Without enforcement (4.1) | IPS, no-decrypt (4.2) | Decryption profile (4.3) |
| :--- | :------------------------ | :-------------------- | :----------------------- |
| `--experimental-pqc-only :6017 / :6043` | **CONNECTED** (`frodo640aes`) | **BLOCKED** (threat log, `reset-both`) | **BLOCKED** (decryption log, unsupported cipher) |
| Default mode `:6006` (`ML-KEM`) | — | — | **CONNECTED**, decrypted and inspected |

> **What just happened?** Experimental PQC can't be decrypted by anyone except the two endpoints, so it is an ideal evasion channel. The NGFW refuses it either way: when decrypting, the profile allows only NIST `PQC-Standard` and drops clients that insist on experimental groups; when not decrypting, the IPS signatures recognize the experimental groups in the cleartext handshake and reset the session. Sanctioned `ML-KEM` stays fully usable and inspectable.

<br>

---

## Module 5: Use Case 4, Quantum-Safe Site-to-Site IPsec VPN

**Goal:** build a site-to-site IPsec VPN whose keys are protected against quantum attacks with a Post-Quantum Preshared Key (PQ PPK) and multiple `ML-KEM` key exchanges, and see the firewall refuse a vulnerable PQC cipher at commit time.
**Time:** ~30 minutes.

### Objective and business value

Site-to-site IPsec tunnels that carry enterprise, data-center and hybrid-cloud traffic are prime targets for **"Harvest Now, Decrypt Later" (HNDL)** attacks. Classical Diffie-Hellman (ECDHE / DH groups 19, 20, 21) relies on mathematical problems that Shor's algorithm breaks on a Cryptographically Relevant Quantum Computer (CRQC), so encrypted IPsec traffic captured today could be decrypted in the future.

**PAN-OS 12.2.3+ (Advanced Routing mode)** adds defense-in-depth quantum resistance and built-in cryptographic hygiene to IKEv2:

| Capability | Standard | What it does |
| :--------- | :------- | :----------- |
| **Post-Quantum Preshared Key (PQ PPK)** | RFC 8784 | Mixes an out-of-band, high-entropy symmetric key (`mandatory` mode) into the IKEv2 key derivation, which removes the HNDL risk even if the DH exchange is classical. |
| **Multiple key exchanges** (`IKE_INTERMEDIATE`) | RFC 9242 / RFC 9370 | Chains classical `DH20` (`ECP-384`) with NIST FIPS 203 `ML-KEM` rounds in Phase 1 (`AKE-1`, `AKE-2`), and `DH20 + ML-KEM-768` for Phase 2 Perfect Forward Secrecy. |
| **Block Vulnerable Cipher** | PAN-OS | Refuses weak or vulnerable PQC candidates (such as `hqc-192`) at commit time, before they ever reach the dataplane. |

<img src="images/panw-pqc-usecase4-ipsec-vpn-topology.jpg" width="100%">

Both "sites" run **on your VM-Series**, each in its own logical router, so the whole IKEv2 / IPsec exchange happens inside the firewall. It needs no extra VMs, no customer VPC traffic and no NSI changes.

| | Site A | Site B |
| :- | :----- | :----- |
| IKE endpoint (loopback) | `loopback.10` · `172.30.10.1/32` | `loopback.20` · `172.30.20.1/32` |
| Simulated LAN (loopback) | `loopback.11` · `192.168.10.1/32` | `loopback.21` · `192.168.20.1/32` |
| Tunnel interface | `tunnel.10` · `169.254.100.1/30` | `tunnel.20` · `169.254.100.2/30` |
| Zone / logical router | `vpn-site-a` / `lr-site-a` | `vpn-site-b` / `lr-site-b` |
| IKE gateway / IPsec tunnel | `gw-site-a` / `tunnel-site-a` | `gw-site-b` / `tunnel-site-b` |

> [!NOTE]
> Use Case 4 needs **PAN-OS 12.2.3 or later**. The lab image `vmseries-flex-bundle2-1223` meets this; `./01-verify-lab.sh` shows the version. These interfaces and logical routers are separate from the NSI configuration (`ethernet1/1`, `loopback.1`–`N`, logical router `default`), so Modules 2–4 keep working.

### Task 5.1: Create the interface management profile, loopbacks and tunnel interfaces

🔥 **NGFW web UI**:

1. **Interface management profile:** go to **Network › Network Profiles › Interface Mgmt** and click **Add**. **Name** `pqc-vpn-ping`, under **Permitted Services** check **Ping**, then click **OK**.
2. **Loopback interfaces:** go to **Network › Interfaces › Loopback** and add four interfaces:

   | Interface | IPv4 | Interface Mgmt profile | Comment |
   | :-------- | :--- | :--------------------- | :------ |
   | `loopback.10` | `172.30.10.1/32` | — | `PQC Lab Site-A IKE Endpoint` |
   | `loopback.11` | `192.168.10.1/32` | `pqc-vpn-ping` | `PQC Lab Site-A LAN` |
   | `loopback.20` | `172.30.20.1/32` | — | `PQC Lab Site-B IKE Endpoint` |
   | `loopback.21` | `192.168.20.1/32` | `pqc-vpn-ping` | `PQC Lab Site-B LAN` |

3. **Tunnel interfaces:** go to **Network › Interfaces › Tunnel** and add two interfaces:

   | Interface | IPv4 | Interface Mgmt profile | Comment |
   | :-------- | :--- | :--------------------- | :------ |
   | `tunnel.10` | `169.254.100.1/30` | `pqc-vpn-ping` | `PQC Lab Site-A Tunnel` |
   | `tunnel.20` | `169.254.100.2/30` | `pqc-vpn-ping` | `PQC Lab Site-B Tunnel` |

> [!NOTE]
> PAN-OS requires loopback interfaces to use a `/32` mask (or no mask).

### Task 5.2: Create the security zones and the two logical routers

🔥 **NGFW web UI**:

1. **Zones:** go to **Network › Zones** and click **Add** twice:
   * **`vpn-site-a`**: Type `Layer3`, interfaces `loopback.10`, `loopback.11`, `tunnel.10`
   * **`vpn-site-b`**: Type `Layer3`, interfaces `loopback.20`, `loopback.21`, `tunnel.20`
2. **Logical routers:** go to **Network › Routing › Logical Routers**. Do **not** modify `default`. Click **Add** twice:
   * **`lr-site-a`**: VRF `default`, interfaces `loopback.10`, `loopback.11`, `tunnel.10`
   * **`lr-site-b`**: VRF `default`, interfaces `loopback.20`, `loopback.21`, `tunnel.20`
3. In each logical router, open **Static Routes › IPv4** and add:

   | Logical router | Route name | Destination | Interface | Next hop | Metric |
   | :------------- | :--------- | :---------- | :-------- | :------- | :----- |
   | `lr-site-a` | `to-site-b-ike` | `172.30.20.1/32` | — | **Next LR** → `lr-site-b` | `10` |
   | `lr-site-a` | `to-site-b-lan` | `192.168.20.1/32` | `tunnel.10` | IP address `169.254.100.2` | `10` |
   | `lr-site-b` | `to-site-a-ike` | `172.30.10.1/32` | — | **Next LR** → `lr-site-a` | `10` |
   | `lr-site-b` | `to-site-a-lan` | `192.168.10.1/32` | `tunnel.20` | IP address `169.254.100.1` | `10` |

The **Next LR** routes let the two IKE endpoints reach each other across the logical routers; the LAN routes send each site's LAN traffic into its tunnel.

### Task 5.3: Create the PQC IKE crypto profile (with a deliberate vulnerable cipher)

You **deliberately select `hqc-192` for `AKE-2`** here, so that you can watch the PAN-OS PQC cipher-hygiene guardrail block it in Task 5.7.

🔥 **NGFW web UI**: go to **Network › Network Profiles › IKE Crypto** and click **Add**.

* **Name:** `pqc-ike-lab`
* **DH Group:** `group20`
* **Encryption:** `aes-256-gcm`
* **Authentication:** `non-auth` (the AEAD cipher `aes-256-gcm` provides integrity)
* **Lifetime:** `8` hours
* **Additional Key Exchange (AKE / PQC KEM):**
  * **AKE-1:** `ml-kem-768`
  * **AKE-2:** `hqc-192` (deliberately wrong, for the demo in Task 5.7)
* Click **OK**.

### Task 5.4: Create the PQC IPsec crypto profile

🔥 **NGFW web UI**: go to **Network › Network Profiles › IPSec Crypto** and click **Add**.

* **Name:** `pqc-ipsec-lab`
* **IPSec Protocol:** `ESP`
* **Encryption:** `aes-256-gcm` · **Authentication:** `none`
* **DH Group (PFS):** `group20`
* **Additional Key Exchange (AKE-1):** `ml-kem-768`
* **Lifetime:** `1` hour
* Click **OK**.

### Task 5.5: Create the IKEv2 gateways with PQ KEM, PQ PPK and vulnerable-cipher blocking

🔥 **NGFW web UI**: go to **Network › Network Profiles › IKE Gateways** and click **Add**.

**1. `gw-site-a`:**

| Tab | Setting | Value |
| :-- | :------ | :---- |
| General | **Name** / **Version** | `gw-site-a` / `IKEv2 only mode` |
| General | **Address Type** | `IPv4` |
| General | **Interface** / **Local IP Address** | `loopback.10` / `172.30.10.1/32` |
| General | **Peer IP Address Type** / **Peer Address** | `IP` / `172.30.20.1` |
| General | **Authentication** | `Pre-Shared Key` = `PQC_Lab_Auth_PSK_2026!` |
| Advanced Options › IKEv2 | **IKE Crypto Profile** | `pqc-ike-lab` |
| Advanced Options › IKEv2 | ☑ **Enable Fragmentation** | Required: ML-KEM public keys and ciphertexts don't fit in a standard 1500-byte UDP packet |
| Advanced Options › IKEv2 | **Post-Quantum Key Encapsulation Mechanism** | ☑ **Enable** · ☑ **Block Vulnerable Cipher** |
| Advanced Options › IKEv2 | **Post-Quantum Preshared Key** | ☑ **Enable** · **Negotiation Mode** `mandatory` |
| Advanced Options › IKEv2 | **PPK key entry** | Name `ppk-1`, **Key** `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef`, **Enabled** |

Click **OK**.

**2. `gw-site-b`:** add a second gateway with mirrored addressing and **identical** cryptographic settings:

* **Name** `gw-site-b`, **Version** `IKEv2 only mode`
* **Interface** `loopback.20`, **Local IP Address** `172.30.20.1/32`, **Peer Address** `172.30.10.1`
* **Pre-Shared Key** `PQC_Lab_Auth_PSK_2026!`
* **Advanced Options › IKEv2:** the same as `gw-site-a`: IKE Crypto Profile `pqc-ike-lab`, Fragmentation enabled, PQ KEM enabled with **Block Vulnerable Cipher**, PQ PPK enabled in `mandatory` mode with the same `ppk-1` key.
* Click **OK**.

> [!IMPORTANT]
> The PPK must be **identical** on both gateways, and in a real deployment it is distributed out of band. With `mandatory` mode, a peer without the PPK cannot establish the tunnel.

### Task 5.6: Create the IPsec tunnels and the security rule

🔥 **NGFW web UI**:

1. Go to **Network › IPSec Tunnels** and click **Add** twice (leave **Tunnel Monitor** unchecked):

   | Name | Tunnel interface | Type | IKE gateway | IPSec crypto profile | Anti-Replay |
   | :--- | :--------------- | :--- | :---------- | :------------------- | :---------- |
   | `tunnel-site-a` | `tunnel.10` | `Auto Key` | `gw-site-a` | `pqc-ipsec-lab` | ☑ |
   | `tunnel-site-b` | `tunnel.20` | `Auto Key` | `gw-site-b` | `pqc-ipsec-lab` | ☑ |

2. Go to **Policies › Security** and click **Add**:

   | Setting | Value |
   | :------ | :---- |
   | **Name** | `pqc-vpn-lab-allow` |
   | **Source Zone** / **Source Address** | `vpn-site-a`, `vpn-site-b` / `any` |
   | **Destination Zone** / **Destination Address** | `vpn-site-a`, `vpn-site-b` / `any` |
   | **Application** / **Service** | `any` / `any` |
   | **Action** | `Allow` |

   Click **OK**. Don't commit yet.

### Task 5.7: Watch the vulnerable PQC cipher get blocked, then fix it

**1. Commit with `hqc-192`.** 🔥 **NGFW web UI**: click **Commit**.

**Expected result:** the commit **fails** with this guardrail error from `ikemgr`:

```text
Vulnerable HQC Cipher in 'ake-2' for IKEv2 gateway 'gw-site-a' using profile 'pqc-ike-lab' is not allowed in this release. Please choose another PQC KEM listed in the DH Group.(Module: ikemgr)
Vulnerable HQC Cipher in 'ake-2' for IKEv2 gateway 'gw-site-b' using profile 'pqc-ike-lab' is not allowed in this release. Please choose another PQC KEM listed in the DH Group.(Module: ikemgr)
client ikemgr phase 1 failure
Commit failed
```

Unlike systems that silently accept weak ciphers or fail ambiguously at runtime, PAN-OS checks PQC cipher hygiene **before** the configuration reaches the dataplane.

**2. Fix AKE-2.** Go to **Network › Network Profiles › IKE Crypto**, open `pqc-ike-lab`, and under **Additional Key Exchange** change **AKE-2** from `hqc-192` to the NIST-standardized **`ml-kem-1024`**. Keep **AKE-1** `ml-kem-768` and **DH Group** `group20`. Click **OK**.

**3. Commit again.**

**Expected result:** `Configuration committed successfully`.

### Task 5.8: Bring up and verify the quantum-safe tunnel

⌨️ **NGFW CLI** (`ssh -i keys/panw_admin admin@<firewall-mgmt-ip>`). You can also check **Network › IPSec Tunnels** and **Monitor › Logs › System** in the web UI.

**1. Start the IKEv2 and IPsec security associations:**

```text
test vpn ike-sa gateway gw-site-a
test vpn ipsec-sa tunnel tunnel-site-a
```

**2. Phase 1, the IKEv2 SA:**

```text
show vpn ike-sa
```

**Expected output:**

```text
IKEv2 SAs
Gateway ID  Peer-Address  Gateway Name  Role  SN  Algorithm                                                                        Established      Expiration       Xt  Child  ST
----------  ------------  ------------  ----  --  ---------                                                                        -----------      ----------       --  -----  --
1           172.30.20.1   gw-site-a     Init  5   PSK/DH20+PPK/AES256-GCM16/COMBINED/ML-KEM-768/ML-KEM-1024/NONE/NONE/NONE/NONE/NONE  Dec.09 08:00:08  Dec.09 16:00:08  0   2      Established
2           172.30.10.1   gw-site-b     Resp  6   PSK/DH20+PPK/AES256-GCM16/COMBINED/ML-KEM-768/ML-KEM-1024/NONE/NONE/NONE/NONE/NONE  Dec.09 08:00:08  Dec.09 16:00:08  0   2      Established
```

Both gateways are **`Established`** with **`DH20+PPK`** (RFC 8784) and **`COMBINED/ML-KEM-768/ML-KEM-1024`** (RFC 9242 / 9370) negotiated together.

**3. Phase 2, the IPsec SAs:**

```text
show vpn ipsec-sa
```

**Expected output:**

```text
GwID/client IP  TnID  Peer-Address  Tunnel(Gateway)           Algorithm                   SPI(in)   SPI(out)  life(Sec/KB)    remain-time(Sec)
--------------  ----  ------------  ---------------           ---------                   -------   --------  ------------    ----------------
1               1     172.30.20.1   tunnel-site-a(gw-site-a)  ESP/G256/   /DH20/ML-KEM-768  F20A1A9B  9FE219C6  3600/Unlimited  3579
2               2     172.30.10.1   tunnel-site-b(gw-site-b)  ESP/G256/   /DH20/ML-KEM-768  9FE219C6  F20A1A9B  3600/Unlimited  3579
```

Both child SAs are active with **ESP AES-256-GCM** (`G256`) and hybrid PQC Perfect Forward Secrecy (**`DH20/ML-KEM-768`**). The SPIs mirror each other: one site's inbound SPI is the other site's outbound SPI.

**4. System logs and routes:**

```text
show log system direction equal backward | match vpn
show advanced-routing route
```

Look for these log events:

| Log event | Confirms |
| :-------- | :------- |
| `Responder handling INTERMEDIATE` | `IKE_INTERMEDIATE` exchanges (RFC 9242) carried the extra ML-KEM rounds |
| `IKEv2 IKE SA negotiation is succeeded ... PPK used` | The mandatory Post-Quantum Preshared Key (RFC 8784) was used |
| `IKEv2 child SA negotiation is succeeded` | The IPsec SA is installed (SPI active) |

`show advanced-routing route` lists the static routes of `lr-site-a` and `lr-site-b`, including the **Next LR** routes and the LAN routes via `tunnel.10` / `tunnel.20`.

### ✅ Checkpoint: Module 5

- [ ] The first commit failed with *Vulnerable HQC Cipher in 'ake-2'*
- [ ] After changing AKE-2 to `ml-kem-1024`, the commit succeeded
- [ ] `show vpn ike-sa` shows both gateways **Established** with `DH20+PPK` and `ML-KEM-768/ML-KEM-1024`
- [ ] `show vpn ipsec-sa` shows both tunnels with `DH20/ML-KEM-768`

> **What just happened?** The IKEv2 keys of this tunnel now depend on three independent secrets: the classical `DH20` exchange, two rounds of NIST `ML-KEM` carried in `IKE_INTERMEDIATE` messages, and the out-of-band PQ PPK. An attacker recording the traffic today would have to break all of them, so harvesting it gains nothing, even with a future quantum computer. The `Block Vulnerable Cipher` guardrail made sure no weak PQC candidate could slip into the configuration in the first place.

<br>

---

## Module 6: Wrap-up

| Use case | NGFW feature | Your evidence |
| :------- | :----------- | :------------ |
| 1. Outbound translation | SSL Forward Proxy + **PQC-Standard**, *PQ preferred server side* | Cloudflare `kex=X25519` → `kex=X25519MLKEM768`; decryption log client classical / server ML-KEM |
| 2. Inbound translation | SSL Inbound Inspection + **PQC-Standard**, *PQ preferred client side* | Browser `X25519MLKEM768`; nginx log classical curve; `ssl_pqc_session_cnt` |
| 3. Experimental PQC | **PQC-Experimental** disabled + *block unsupported cipher suites*; IPS signatures 93487–93506 | `--experimental-pqc-only` CONNECTED → BLOCKED; `ML-KEM` still CONNECTED |
| 4. Quantum-safe IPsec VPN | IKEv2 **PQ PPK** (RFC 8784), **AKE** `ML-KEM-768` + `ML-KEM-1024` (RFC 9242 / 9370), PFS `DH20 + ML-KEM-768`, **Block Vulnerable Cipher** | Commit blocked for `hqc-192`; `show vpn ike-sa` `DH20+PPK … ML-KEM-768/ML-KEM-1024` **Established** |

**Key takeaways**

* PQC can be introduced **at the network layer today**, without touching legacy clients, servers or IoT devices.
* The NGFW can be quantum-safe on one leg and classical on the other: translation in both directions.
* Unsanctioned PQC is a real evasion technique; it is detected and blocked whether or not you decrypt.
* Site-to-site VPNs can be made quantum-safe today: PQ PPK plus hybrid DH / `ML-KEM` key exchanges, with weak PQC ciphers refused at commit time.
* With Google Cloud NSI, all of this is inserted transparently into a VPC, with no routing changes.

When you are finished, clean up the environment: [Appendix E](#appendix-e-clean-up).

<br>
---

## Appendix A: NGFW CLI quick reference

⌨️ **NGFW CLI** (`ssh -i keys/panw_admin admin@<firewall-mgmt-ip>`):

| Task | PAN-OS CLI command |
| :--- | :----------------- |
| Total PQC TLS sessions processed | `show counter global name ssl_pqc_session_cnt` |
| View the SSL decryption exclusion cache | `show system setting ssl-decrypt exclude-cache` |
| Clear a server from the exclusion cache | `clear ssl-decrypt exclude-cache server <IP:Port> application ssl` |
| Reset the dataplane SSL session cache | `debug dataplane reset ssl-decrypt session-cache` |
| Show the decryption certificates in use | `show system setting ssl-decrypt certificate` |
| Inspect decryption logs | `show log decryption direction equal backward` |
| Inspect threat logs (PQC signatures) | `show log threat direction equal backward` |
| Monitor dataplane CPU utilization | `show running resource-monitor second last 60` |
| Interfaces / loopbacks | `show interface logical` |
| Routes (advanced routing) | `show advanced-routing route` |
| Start the IKE / IPsec SAs (Use Case 4) | `test vpn ike-sa gateway gw-site-a` · `test vpn ipsec-sa tunnel tunnel-site-a` |
| IKEv2 SAs: PPK and ML-KEM rounds (Use Case 4) | `show vpn ike-sa` |
| IPsec SAs: PFS `DH20/ML-KEM-768` (Use Case 4) | `show vpn ipsec-sa` |
| VPN system log events (Use Case 4) | `show log system direction equal backward \| match vpn` |

<br>

## Appendix B: Architecture deep dive

### Producer (VM-Series project): `producer/`

| Component | Description |
| :-------- | :---------- |
| Management / data VPCs | `mgmt` (firewall management, Cloud NAT) and `data` (GENEVE dataplane). |
| Internal load balancer | UDP backend service with zonal affinity, plus **one forwarding rule per zone** at fixed IPs (`subnet_cidr_data` host `.11`, `.12`, ...). |
| Managed instance group | VM-Series `vmseries-flex-bundle2-1223`, **min 1 / max 1** by default. The lab scripts loop over every `pqc-panw-firewall-*` instance. |
| `bootstrap.xml` (rendered by Terraform) | Loopbacks carrying the forwarding-rule IPs (they answer the LB health check), `ethernet1/1`, logical router and default route, zones, address objects, security rules, `lab-vulnerability-protection`, update schedule. |
| Decryption CAs (`certs.tf`) | Generated with the `tls` provider: `decrypt-root-ca` → `ngfw-forward-trust` (intermediate) and `ngfw-forward-untrust`. |
| Intercept deployment group + deployments | One zonal deployment per forwarding rule, grouped into a single global deployment group. |

| Producer variable | Description | Default |
| :---------------- | :---------- | :------ |
| `image_name` | VM-Series image | `vmseries-flex-bundle2-1223` |
| `min_firewalls` / `max_firewalls` | Instance group size | `1` / `1` |
| `mgmt_public_ip` / `mgmt_allow_ips` | Firewall management access | `true` / `["0.0.0.0/0"]` |
| `subnet_cidr_data` | Dataplane subnet. Forwarding rules and loopbacks use host `.11`, `.12`, ... | `10.0.1.0/28` |
| `zonal_affinity_spillover` | LB zonal affinity mode | `ZONAL_AFFINITY_SPILL_CROSS_ZONE` |

> [!CAUTION]
> `mgmt_allow_ips = ["0.0.0.0/0"]` is acceptable for a short-lived lab; restrict it whenever possible. The Terraform state in Cloud Shell contains the lab CA private keys, so never reuse these CAs elsewhere.

### Consumer (customer project): `consumer/`

The consumer creates **no compute resources**. It looks up the existing `customer-vpc` and adds only the NSI resources:

| Component | Description |
| :-------- | :---------- |
| Intercept endpoint group | Points at the producer's intercept deployment group (cross-project). |
| Endpoint group association | Associates the endpoint group with `customer-vpc`. |
| Security profile / profile group | `CUSTOM_INTERCEPT` profile, used as the firewall-rule action. |
| Network firewall policy | Priority 9: allow IAP SSH (not inspected). Priority 10: **ingress** `apply_security_profile_group`. Priority 11: **egress** `apply_security_profile_group`. |

### Why the certificates are imported by a script

The loopback IPs are statically assigned, so they are rendered straight into `bootstrap.xml`. **Certificates with private keys cannot be.** PAN-OS encrypts a private key with its master key only when the key is imported through the API or web UI. A plain-text PEM key in `bootstrap.xml` makes every commit fail with `failed to load: can't get key`. `02-configure-ngfw.sh` therefore imports the Terraform-generated CAs over the XML API after the firewall is up, with the keys protected by a one-time passphrase in transit.

### Traffic flow

<img src="images/diagram_flow1.png" width="100%">

1. A lab host opens a connection to the internet. The packet matches the **egress** rule (priority 11), whose action is the security profile group.
2. The packet is GENEVE-encapsulated and sent to the intercept deployment in the host's zone (zonal affinity keeps it there while healthy firewalls exist).
3. The internal load balancer hands it to a firewall. `ethernet1/1` decapsulates it, applies the decryption policy (PQC translation / experimental-PQC blocking) and the security policy, then returns the allowed packet through the tunnel.

<img src="images/diagram_flow2.png" width="100%">

4. The packet leaves the VPC through Cloud NAT (or the host's public IP). Return traffic, and inbound connections to the web server's public IP (**ingress** rule, priority 10), take the same path.

<br>

## Appendix C: Lab platform, pre-creating the environment

The lab platform applies the customer environment in the student's customer project when the lab starts. It is a **single self-contained Terraform file**, provided in two equivalent formats. **Upload only one of them:**

| File | Format | Use it for |
| :--- | :----- | :--------- |
| **`lab-setup/json/main.tf.json`** | Terraform JSON syntax | Lab platforms that accept Terraform in JSON format only |
| **`lab-setup/hcl/main.tf`** | Terraform HCL syntax | HCL-based tools, or manual runs |
| **`lab-setup/yaml/main.tf.yaml`** | YAML form of the Terraform JSON | Platforms that accept YAML and convert it to Terraform JSON |

All three files declare the same resources, variables and outputs; keep them in sync when you change one. Terraform itself reads only `.tf` and `.tf.json`. The YAML file is a 1:1 representation of `main.tf.json` (every expression is a quoted string), so a YAML-to-JSON conversion gives back a valid `main.tf.json`. Don't put both files in one folder: Terraform loads every `*.tf` and `*.tf.json` file in a directory and would declare every resource twice. The VM startup scripts are not uploaded: each VM downloads its script from this GitHub repository at boot (metadata `startup-script-url`).

The only required input is `project_id`; pass `region` / `zone` if needed. As a JSON variables file (for example `terraform.tfvars.json`):

```json
{ "project_id": "<CUSTOMER_PROJECT_ID>", "region": "us-west1" }
```

Manual run, for testing (either folder):

```bash
cd lab-setup/hcl          # or: cd lab-setup/json
terraform init
terraform apply -var project_id=<CUSTOMER_PROJECT_ID> -var region=us-west1
```

| Resource | Details |
| :------- | :------ |
| `customer-vpc` | Subnet `20.0.1.0/24`, Cloud Router and Cloud NAT. Firewall policy enforcement order `BEFORE_CLASSIC_FIREWALL`, so NSI interception is evaluated before the classic VPC rules. |
| `pqc-web-server` (`20.0.1.2`) | Debian 12, public IP. Startup script [`hosts-scripts/web-server-startup.sh`](hosts-scripts/web-server-startup.sh), fetched from GitHub: nginx with classical TLS only, self-signed certificate, `/tmp/ngfw-inbound-cert.p12`. |
| `pqc-compromised-host` (`20.0.1.3`) | Debian 12, no public IP. Startup script [`hosts-scripts/compromised-host-startup.sh`](hosts-scripts/compromised-host-startup.sh), fetched from GitHub: downloads `pqc-check`, installs `get-pqc-check`. |
| Classic VPC rules | IAP SSH (`35.235.240.0/20`), TCP 80/443 to the web server, intra-VPC. |

| Variable | Description | Default |
| :------- | :---------- | :------ |
| `project_id` | Customer (consumer) project | — |
| `region` | Region of the VPC. The producer must use the **same** region (NSI deployments are zonal). | `us-west1` |
| `zone` | Zone of the two VMs | `<region>-a` |
| `subnet_cidr` / `web_server_ip` / `compromised_host_ip` | Addressing used by this guide | `20.0.1.0/24` / `20.0.1.2` / `20.0.1.3` |
| `web_allow_ips` | Sources allowed to reach the web server on 80/443 | `["0.0.0.0/0"]` |
| `machine_type` / `image` | VM size and boot image | `e2-small` / `debian-cloud/debian-12` |
| `web_server_startup_script_url` | Startup script of `pqc-web-server` | `https://raw.githubusercontent.com/PaloAltoNetworks/google-cloud-nsi-pqc/main/hosts-scripts/web-server-startup.sh` |
| `compromised_host_startup_script_url` | Startup script of `pqc-compromised-host` | `https://raw.githubusercontent.com/PaloAltoNetworks/google-cloud-nsi-pqc/main/hosts-scripts/compromised-host-startup.sh` |
| `pqc_check_url` | Download URL of `pqc-check` | `https://raw.githubusercontent.com/PaloAltoNetworks/google-cloud-nsi-pqc/main/hosts-scripts/pqc-check-v4-ips-linux-amd64` |

> [!IMPORTANT]
> The startup scripts and `pqc-check` are downloaded from GitHub, so the repository must be **public** when the environment is created. If it was private at that time, the VMs boot **without** nginx / `pqc-check`. To recover, make the repository public, then on each VM run `sudo google_metadata_script_runner startup` (or reset the VMs). The guest agent fetches the script again and runs it.

<br>

## Appendix D: Troubleshooting

| Symptom | Fix |
| :------ | :-- |
| `deploy.sh`: *Customer VPC 'customer-vpc' not found* | The lab environment is missing or the wrong project is selected: `gcloud config set project <CUSTOMER_PROJECT_ID>`. |
| Consumer apply: permission denied on the deployment group | Grant `roles/networksecurity.interceptDeploymentExternalUser` on the producer project to your identity, then re-run `./deploy.sh`. |
| `01-verify-lab.sh`: health checks not `HEALTHY` | The firewall is still booting; run `./01-verify-lab.sh --wait`. If it stays unhealthy, compare the loopbacks with the forwarding rules (section 2 of the script output). |
| `02-configure-ngfw.sh`: content check fails | The firewall management interface needs DNS and internet access (Cloud NAT on the mgmt VPC). Re-run the script a few minutes later. |
| `pqc-check: command not found` | The repository was private when the VM booted. Make it public, then on the VM run `sudo get-pqc-check`. |
| nginx not running / no `get-pqc-check` on a VM | The startup script itself could not be downloaded (repository private at boot). Make it public, then run `sudo google_metadata_script_runner startup` on the VM. Check the log: `sudo journalctl -u google-startup-scripts`. |
| `curl`: *certificate verify failed* after enabling decryption | Re-run `./03-trust-ca.sh`, and check that the decryption rule uses Forward Trust `ngfw-forward-trust`. |
| Module 2: still `kex=X25519` | Check that the rule matched (**Monitor › Logs › Decryption**), that the profile has **PQC-Standard** and **PQ preferred for server side**, and that you committed. |
| Module 3: browser still classical / connection reset | Clear the exclusion cache (Task 3.4 tip); check that the certificate `Lab-Inbound-Nginx-Cert` includes its key. |
| Module 4: baseline already blocked | `No-Decrypt-OQS` must be **above** `Outbound-PQC-Forward-Proxy`, and the PQC signature exceptions must not be enabled yet. |
| Module 5: commit fails with *Vulnerable HQC Cipher in 'ake-2'* | Expected on the first commit (Task 5.7). Change **AKE-2** of `pqc-ike-lab` to `ml-kem-1024` and commit again. |
| Module 5: PQ KEM / PQ PPK options missing in the IKE gateway | The firewall runs PAN-OS older than 12.2.3; check `show system info`. |
| Module 5: IKE SA not established | Both gateways need the **same** PSK and PPK (`mandatory`), and **Fragmentation** enabled (ML-KEM messages exceed 1500 bytes). Check the **Next LR** routes with `show advanced-routing route` and the events with `show log system direction equal backward \| match vpn`. |
| `03-trust-ca.sh`: SSH fails | The VM must be `RUNNING`, the IAP rule (`35.235.240.0/20`, TCP 22) must exist, and you need `roles/iap.tunnelResourceAccessor`. |

<br>

## Appendix E: Clean up

🖥️ **Cloud Shell**:

```bash
./03-trust-ca.sh --remove      # optional, when the lab hosts are reused
./destroy.sh                   # consumer first, then producer
```

`destroy.sh` removes only what `deploy.sh` created. The `lab-setup/` resources (`customer-vpc` and the two hosts) belong to the lab platform; remove them with `terraform destroy` in the folder you applied from (`lab-setup/json/` or `lab-setup/hcl/`).

<br>

## Appendix F: Repository layout

```text
lab-setup/json/main.tf.json  single-file Terraform, JSON syntax  } lab platform: customer VPC + 2 Debian hosts
lab-setup/hcl/main.tf        single-file Terraform, HCL syntax   } (same configuration - use one of them)
lab-setup/yaml/main.tf.yaml  same configuration as YAML           } (converts 1:1 to main.tf.json)
lab-guide/                 this guide as HTML pages for lab platforms that accept HTML only: page 1
                           01-access-lab.html (lab access, hand-written), pages 2-11 generated from README.md
images/                    diagrams (topology, NSI traffic flow, Use Case 4 IPsec VPN topology)
tools/md2html.py           regenerates lab-guide/ from README.md (python3 tools/md2html.py README.md lab-guide)
tools/check_html.py        verifies lab-guide/ against README.md (python3 tools/check_html.py README.md lab-guide)
hosts-scripts/             host startup scripts + the pqc-check binary (downloaded by the VMs from GitHub)
producer/                  VM-Series, ILB, NSI deployment group, bootstrap.xml.tpl, decryption CAs
consumer/                  NSI endpoint group / association / profile / firewall policy (no compute)
lib/                       shared helpers of the lab scripts (gcloud, PAN-OS XML API, XML parsing)
deploy.sh                  Task 1.2 - producer then consumer
01-verify-lab.sh           Task 1.3 - firewall up? GCP resources healthy? (read-only)
02-configure-ngfw.sh       Task 1.4 - certificates / SSL Forward Proxy / content (XML API)
03-trust-ca.sh             Task 1.5 - lab hosts trust the decryption root CA
destroy.sh                 Appendix E - teardown (consumer, then producer)
```
