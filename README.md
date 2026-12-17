# Palo Alto Networks Post-Quantum Cryptography (PQC) Lab on Google Cloud NSI

[![Palo Alto Networks + Google Cloud Tutorials](https://img.shields.io/badge/Palo_Alto_Networks-More_Google_Cloud_Tutorials_%E2%86%92-4285F4?style=for-the-badge&logo=paloaltonetworks&logoColor=white&labelColor=FA582D)](https://paloaltonetworks.github.io/google-cloud-tutorials)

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
| 4 | **Quantum-safe site-to-site IPsec VPN** | Protects IKEv2 keys with a Post-Quantum Preshared Key (RFC 8784) plus classical DH and multiple `ML-KEM` key exchanges (RFC 9242 / 9370), and blocks vulnerable PQC ciphers (`hqc-192`) at commit time. | [Module 5](#module-5-use-case-4-quantum-safe-site-to-site-ipsec-vpn-optional) (optional) |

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
| [Module 5](#module-5-use-case-4-quantum-safe-site-to-site-ipsec-vpn-optional) | Use Case 4: quantum-safe site-to-site IPsec VPN (optional) | ~30 min |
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
* [Module 5: Use Case 4, Quantum-Safe Site-to-Site IPsec VPN (optional)](#module-5-use-case-4-quantum-safe-site-to-site-ipsec-vpn-optional)
* [Module 6: Wrap-up](#module-6-wrap-up)
* [Appendix A: NGFW CLI quick reference](#appendix-a-ngfw-cli-quick-reference)
* [Appendix B: Architecture](#appendix-b-architecture)
* [Appendix C: Troubleshooting](#appendix-c-troubleshooting)
* [Appendix D: Clean up](#appendix-d-clean-up)

</details>

<br>

## Lab topology

NSI uses a *producer/consumer* model. The **producer** project runs the VM-Series firewall(s) behind an internal passthrough load balancer. The **consumer** (customer) project holds the workloads. A network firewall policy in the customer VPC intercepts their **inbound and outbound** traffic and sends it to the firewall over a GENEVE tunnel (UDP 6081). The firewall runs in **single-arm** mode with one dataplane interface (`ethernet1/1`): it decapsulates, inspects, decrypts and translates, then returns allowed packets through the tunnel.

<img src="images/diagram.png" width="100%">


| Component | Where | Role in the lab |
| :-------- | :---- | :-------------- |
| **VM-Series NGFW** (`pqc-panw-firewall-*`) | Producer project | PAN-OS 12.2.3, single-arm GENEVE on `ethernet1/1`. |
| **`pqc-web-server`** (`20.0.1.2`, public IP) | Customer VPC | Debian 12. **nginx with classical TLS only** (UC 2 backend) and system `curl` with OpenSSL 3.0, which has no PQC (UC 1 legacy client). |
| **`pqc-compromised-host`** (`20.0.1.3`) | Customer VPC | Debian 12. Simulates an insider or compromised workload exfiltrating data with `pqc-check --experimental-pqc-only` (UC 3). |
| **Your browser** (Chrome / Edge 131+) | Your laptop | Modern PQC-capable external client (UC 2). |

<br>

## Before you begin

### Requirements

* **Two Google Cloud projects:** a **producer** project for the firewall, and the **customer** (consumer) project, which is already prepared for you with `customer-vpc` and the two Debian hosts.
* **[Cloud Shell](https://shell.cloud.google.com)**, which includes `gcloud`, `curl` and the other tools you need; you install Terraform in Task 1.1.
* **A modern browser** (Chrome / Edge 131+, Firefox 132+, Safari on macOS 15+) for Use Case 2.
* **PAN-OS version:** your lab firewall runs PAN-OS 12.2.3, which supports all four use cases (Use Cases 1–3 need 12.1.2 or later, Use Case 4 needs 12.2.3 or later).
* **Permissions:** your lab account already has the permissions it needs in both projects.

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

### Task 1.1: Open Cloud Shell, install Terraform and clone the repository

**1. Select the customer project.** 🖥️ **Cloud Shell**: open [Cloud Shell](https://shell.cloud.google.com) and select the **customer** project:

```bash
gcloud config set project <CUSTOMER_PROJECT_ID>
```

**2. Install Terraform.** 🖥️ **Cloud Shell**: download Terraform into your home directory:

```bash
cd ~ && mkdir -p bin && cd bin
wget https://releases.hashicorp.com/terraform/1.17.3/terraform_1.17.3_linux_amd64.zip
unzip -o terraform_1.17.3_linux_amd64.zip
export PATH="$PWD:$PATH"
cd ~ && terraform version
```

> [!NOTE]
> Expected: `Terraform v1.17.3`. Terraform stays in the `bin` folder of your home directory; new Cloud Shell tabs find it automatically.

**3. Clone the lab repository** and confirm that the pre-built lab environment exists:

```bash
git clone https://github.com/PaloAltoNetworks/google-cloud-nsi-pqc.git
cd google-cloud-nsi-pqc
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

Answer `yes` when you are asked to confirm (twice). The script:

1. checks your login and the pre-built `customer-vpc`;
2. creates the firewall admin password (`keys/admin_password`) and SSH key (`keys/panw_admin`);
3. deploys the **producer** side in the producer project: the VM-Series firewall behind an internal load balancer, with its base configuration, and the NSI intercept deployment group;
4. deploys the **consumer** side in the customer project: the NSI intercept endpoint group, its association with `customer-vpc`, and the network firewall policy that sends the VPC traffic to the firewall.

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

### Task 1.3: Verify that the firewall is up

🖥️ **Cloud Shell**: the firewall needs 10–15 minutes to boot and load its base configuration. Let the script wait for it:

```bash
./01-verify-lab.sh --wait
```

The check only reads, it changes nothing:

| Section | Checks |
| :------ | :----- |
| 1. Firewall | The firewall VM is `RUNNING` |
| 2. Load balancer | The load-balancer addresses are configured on the firewall |
| 3. NSI producer | The intercept deployment group and deployments are `ACTIVE` |
| 4. NSI consumer | The endpoint group and association are `ACTIVE`, the firewall policy is attached to `customer-vpc`, both hosts are `RUNNING` |
| 5. Health | The load balancer reports the firewall as `HEALTHY` |
| 6. Firewall status | Login works, PAN-OS version, last commit, licences and content version |

**Expected output (end):**

```text
All checks passed - the firewall(s) are up.

Next step:   ./02-configure-ngfw.sh
```

### Task 1.4: Configure the firewall: certificates, SSL Forward Proxy and content

The firewall booted with its base configuration (interfaces, zones, security policy). This script adds the SSL decryption certificates and the latest threat content.

🖥️ **Cloud Shell**:

```bash
./02-configure-ngfw.sh
```

The script imports the lab's SSL decryption certificates into the firewall, sets them up for SSL decryption, commits, and installs the latest Applications & Threats content (the PQC signatures need content ≥ 8692):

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
cat ~/google-cloud-nsi-pqc/keys/admin_password
```

🔥 **NGFW web UI**: review what is already configured:

| Where | What you should see |
| :---- | :------------------ |
| **Network › Interfaces** | `ethernet1/1` (layer 3, DHCP, zone `data`): the GENEVE dataplane. `loopback.N` (one per zone) carrying the load-balancer IPs, zone `gcp-lb-check`. |
| **Objects › Addresses** | `customer-vpc` (`20.0.1.0/24`), `pqc-web-server` (`20.0.1.2`), `pqc-compromised-host` (`20.0.1.3`) |
| **Policies › Security** | `gcp-lb-check-allow` (LB health checks) and `data-allow` (`data` → `data`; antivirus / anti-spyware `default`, no vulnerability profile yet) |
| **Objects › Security Profiles › Vulnerability Protection** | `lab-vulnerability-protection` (all severities, action `alert`): **not attached** to any rule yet, you attach it in Module 4 |
| **Device › Certificate Management › Certificates** | `decrypt-root-ca`, `ngfw-forward-trust`, `ngfw-forward-untrust` |
| **Policies › Decryption** | *Empty*: you build the rules in Modules 2–4 |
| **Network › IPSec Tunnels** | *Empty*: you build the quantum-safe VPN in Module 5 |

**2. Explore Host 1 (legacy web server).** 🖥️ **Cloud Shell**: 
```bash
gcloud compute ssh pqc-web-server --tunnel-through-iap
```

**Run below command:**

```bash
systemctl is-active nginx                                   
openssl version                                             
grep -E 'ssl_protocols|ssl_ecdh_curve' /etc/nginx/sites-available/default
```

**Expected output:**

```text
active
OpenSSL 3.0.x ...
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1:secp384r1;
```

nginx offers **classical curves only** (no ML-KEM) and logs every handshake to `/var/log/nginx/tls_debug.log` (`tls=… cipher=… curve=…`). Its self-signed certificate (`CN=pqc-test.lab.local`, SANs include the public IP) is exported as `/tmp/ngfw-inbound-cert.p12`, passphrase `Pal0Alt0Lab!`. 

**Type `exit` to leave.**

**3. Explore Host 2 (compromised host).** 🖥️ **Cloud Shell**: 
```bash
gcloud compute ssh pqc-compromised-host --tunnel-through-iap
```

then on 🐧 **pqc-compromised-host**:

```bash
which pqc-check                                             # /usr/local/bin/pqc-check
```

> [!TIP]
> If `pqc-check` is missing, run `sudo get-pqc-check` to download it again.

`pqc-check` is a standalone TLS 1.3 client with three modes:

| Mode | Command | ClientHello offers |
| :--- | :------ | :----------------- |
| **Default** | `pqc-check https://<target>` | NIST `PQC-Standard` (`X25519MLKEM768`) with classical fallback (`X25519`, `P-256`), like a modern browser |
| **Strict standard PQC** | `pqc-check --strict-pqc-only https://<target>` | *Only* NIST `ML-KEM` groups, no classical fallback |
| **Experimental PQC** | `pqc-check --experimental-pqc-only https://<target>` | *Only* experimental OQS algorithms (`FrodoKEM`, `BIKE`, `HQC`), on both OQS code points `0xfe13..0xfe33` and PAN-OS ThreatVault code points `0x0200..0x2f80`. This simulates an attacker trying to evade inspection. |
| **IPS signature test** | `pqc-check --ips-signature-test https://<target>:8443` | One connection per legacy OQS group (`FrodoKEM`, hybrid `FrodoKEM`, `HQC`, hybrid `Kyber`) to the C2 simulator; used in Module 4 |
| **C2 simulator** (server) | `sudo pqc-check --ips-test-server 8443` | Accepts any experimental PQC group offered by the client; you run it on `pqc-web-server` in Module 4 |

Keep this SSH session open for Module 2.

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

On 🐧 **pqc-web-server**: the system `curl` has no PQC support. Ask Cloudflare's trace endpoint which key exchange it negotiated:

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

🔥 **NGFW web UI**: go to **Device › Certificate Management › Certificates**. `02-configure-ngfw.sh` imported the lab CAs:

| Certificate | Flag | Purpose |
| :---------- | :--- | :------ |
| `decrypt-root-ca` | **Trusted Root CA** | Root of the chain. Both hosts trust it (Task 1.5). |
| `ngfw-forward-trust` | **Forward Trust Certificate** | Intermediate signed by `decrypt-root-ca`. The NGFW signs the impersonated server certificates with it. |
| `ngfw-forward-untrust` | **Forward Untrust Certificate** | Separate self-signed CA, used when the real server certificate is untrusted, so the client still sees an error. |

Open each certificate and confirm the flags. The private keys are stored **encrypted** on the firewall.

> [!TIP]
> *(Optional, for learning)* You can **Generate** your own CA instead (for example `ECDSA 384` / `sha384`, CNSA 1.0) and mark it as Forward Trust. You then have to install its certificate on the hosts too (`/usr/local/share/ca-certificates/` + `sudo update-ca-certificates`), otherwise `curl` fails with `certificate verify failed`. This has been done by the script `./03-trust-ca.sh` in task 1.5

### Task 2.3: Create the outbound PQC decryption profile

**1. Log in to the firewall.** 🖥️ **Cloud Shell**: show the admin password, then 🔥 open `https://<firewall-mgmt-ip>` and log in as `admin`:

```bash
cat ~/google-cloud-nsi-pqc/keys/admin_password
```

**2. Create the profile.** 🔥 **NGFW web UI**: go to **Objects › Decryption › Decryption Profile** and click **Add**.
<img src="images/2-3-1.png" width="100%">

* **Name:** `Outbound-PQC-Profile`
* **SSL Decryption › SSL Forward Proxy** tab:
  * ☑ **Block sessions with expired certificates**
  * ☑ **Block sessions with untrusted issuers**
  * ☑ **Block sessions with unsupported versions**
  * ☑ **Block sessions with unsupported cipher suites**
  * ☑ **Automatically Fetch Intermediate Certificates** 

<img src="images/2-3-2.png" width="100%">

* **SSL Decryption › SSL Protocol Settings** tab:
  * **Min Version:** `TLSv1.2` · **Max Version:** `Max`
  * **Key Exchange Algorithms › Classical:** keep `ECDHE`, `RSA`, `DHE` enabled
  * **Key Exchange Algorithms › Post-quantum Cryptography (PQC):**
    * ☑ **PQC-Standard** (NIST `ML-KEM`)
    * ☐ **PQC-Experimental**: leave **unchecked** (this matters in Module 4)
  * **Preferred Session Settings:**
    * ☑ **Post-Quantum SSL preferred for Server-side session**: prefer `ML-KEM` on the NGFW-to-internet leg
    * ☑ **Post-Quantum SSL preferred for Client-side session**
* Click **OK**.

<img src="images/2-3-3.png" width="100%">


### Task 2.4: Create the outbound decryption rule

🔥 **NGFW web UI**: go to **Policies › Decryption** and click **Add**.

| Tab | Setting | Value |
| :-- | :------ | :---- |
| General | **Name** | `Outbound-PQC-Forward-Proxy` |
| Source | **Source Zone** / **Source Address** | `data` / `customer-vpc` |
| Destination | **Destination Zone** / **Destination Address** | `data` / `any` |
| Service/URL Category | **Service** | `any`. This also covers the OQS test ports `6002-6061` and the C2 simulator port `8443` used in Module 4. |
| Options | **Action** / **Type** | `Decrypt` / `SSL Forward Proxy` |
| Options | **Decryption Profile** | `Outbound-PQC-Profile` |
| Options › Log Settings | ☑ **Log Successful SSL Handshake** · ☑ **Log Unsuccessful SSL Handshake** | |


<img src="images/2-4-1.png" width="100%">
<img src="images/2-4-2.png" width="100%">
<img src="images/2-4-3.png" width="100%">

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

🔥 **NGFW web UI**: go to **Monitor › Logs › Decryption**, enable the client Negotiated KEX Group columns, and open the `cloudflare.com` entry:
<img src="images/2-4-4.png" width="100%">

| Leg | TLS version | Key exchange |
| :-- | :---------- | :----------- |
| Client side (host → NGFW) | `TLSv1.3` | classical `X25519` |
| Server side (NGFW → Cloudflare) | `TLSv1.3` | **`X25519MLKEM768`** |

<img src="images/2-4-5.png" width="100%">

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

🌐 **Browser**: open `https://<pqc-web-server-public-ip>` and accept the warning for the self-signed `pqc-test.lab.local` certificate. Then open **Developer Tools (F12) › Security** 

<img src="images/3-1-1.png" width="100%">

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
<img src="images/3-1-2.png" width="100%">
### Task 3.3: Create the inbound PQC decryption profile

🔥 **NGFW web UI**: go to **Objects › Decryption › Decryption Profile** and click **Add**.

* **Name:** `Inbound-PQC-Profile`
* **SSL Decryption › SSL Inbound Inspection** tab:
  * ☑ **Block sessions with unsupported versions**
  * ☑ **Block sessions with unsupported cipher suites**

  <img src="images/3-3-1.png" width="100%">

* **SSL Decryption › SSL Protocol Settings** tab:
  * **Min Version:** `TLSv1.2` · **Max Version:** `Max`
  * **Key Exchange Algorithms › Classical:** keep `ECDHE`, `RSA`, `DHE` enabled
  * **Key Exchange Algorithms › Post-quantum Cryptography (PQC):** ☑ **PQC-Standard**
  * **Preferred Session Settings:**
    * ☑ **Post-Quantum SSL preferred for Client-side session**: negotiate `ML-KEM` with external clients
    * ☐ **Post-Quantum SSL preferred for Server-side session**: leave **unchecked** (the backend is classical)

    <img src="images/3-3-2.png" width="100%">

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
| Options | **Decryption Profile** | `Inbound-PQC-Profile` |
| Options › Log Settings | ☑ **Log Successful SSL Handshake** · ☑ **Log Unsuccessful SSL Handshake** | |


<img src="images/3-3-3.png" width="100%">

<img src="images/3-3-4.png" width="100%">

<img src="images/3-3-5.png" width="100%">

Click **OK**, then **Commit**. The security rule `data-allow` already permits the traffic.

> [!TIP]
> If the server was cached as `TLS13_UNSUPPORTED` before the rule existed, clear the cache. ⌨️ **NGFW CLI**:
> ```text
> clear ssl-decrypt exclude-cache server 20.0.1.2:443 application ssl
> debug dataplane reset ssl-decrypt session-cache
> ```

### Task 3.5: Verify from the client side

🌐 **Browser**: reload `https://<pqc-web-server-public-ip>` in a new private window and check **Developer Tools › Security** again.

<img src="images/3-5-1.png" width="100%">

**Expected result:** **Protocol: TLS 1.3**, **Key exchange: X25519MLKEM768**.


### Task 3.6: Verify on the server side

🐧 **pqc-web-server**: the backend log shows what nginx actually negotiated:

```bash
sudo tls-log
```

> [!NOTE]
> The web server has a public IP, so internet scanners also show up in this log, usually as lines with `tls=-` (plain HTTP or malformed requests on port 80). `tls-log` skips those lines and shows the last 5 HTTPS requests (`sudo tls-log 20` shows 20). If it prints nothing, your browser hasn't reached nginx over HTTPS yet; check Task 3.5.

**Expected output** (the curve is classical):

```text
<client-ip> ... 200 tls=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 curve=X25519
```

🔥 **NGFW web UI**: in **Monitor › Logs › Decryption**, the `Inbound-PQC-Inspection` entries show **client side `X25519MLKEM768`** translated to **server side classical ECDHE**.

<img src="images/3-6-1.png" width="100%">

### ✅ Checkpoint: Module 3

- [ ] Before the rule, the browser showed a classical key exchange; after it, `X25519MLKEM768`
- [ ] The NGFW logs shows the internet facing leg is quantum-safe (`X25519MLKEM768`); the legacy server needed no change

> **What just happened?** The firewall used the server's own certificate and key (`Lab-Inbound-Nginx-Cert`) to terminate the external session with `ML-KEM` (*Post-Quantum preferred for Client-side session*), inspected the cleartext with the `data-allow` security profiles, and re-encrypted to nginx with the classical curves it supports. The internet-facing leg is quantum-safe; the legacy server needed no change.

<br>
---

## Module 4: Use Case 3, Detect and Block Experimental PQC Evasion

**Goal:** stop a compromised host from exfiltrating data over unsanctioned, experimental PQC, both when the traffic is decrypted and when it is not, while sanctioned NIST `ML-KEM` keeps working.
**Time:** ~25 minutes.

### Objective and business value

Threat actors and red teams can compile open-source PQC toolkits (OpenQuantumSafe `FrodoKEM`, `BIKE`, `HQC`) to encrypt command-and-control (C2) channels, hoping the firewall can't decrypt them and lets them through uninspected. In this module you raise the protection step by step and run the **same attack** after each step:

| Task | Firewall setting | Result of the attack |
| :--- | :--------------- | :------------------- |
| **4.1** Baseline | C2 traffic is **not decrypted**, no vulnerability profile | ⚠️ **Works**: the experimental PQC channel is established, nothing is logged |
| **4.2** Detect (IPS) | Vulnerability Protection profile (action `alert`, all severities) attached to the security rule | **Works, but detected**: ThreatVault PQC signatures (Threat IDs `93487`–`93506`) raise alerts in the Threat log |
| **4.3** Block (decryption) | C2 traffic is **decrypted** with the PQC decryption profile (`PQC-Experimental` not allowed) | ✅ **Blocked**: the firewall never completes an experimental PQC handshake; IPS stays on in `alert` mode |

**The attacker and the C2 server:**

| Role | Host | Command |
| :--- | :--- | :------ |
| Attacker | `pqc-compromised-host` | `pqc-check --ips-signature-test https://<pqc-web-server-public-ip>:8443` sends four handshakes, each offering only one experimental PQC group: pure `FrodoKEM`, hybrid `FrodoKEM`, pure `HQC` and hybrid `Kyber`. |
| C2 server | `pqc-web-server` (port `8443`) | `sudo pqc-check --ips-test-server 8443` is a small **C2 simulator** that accepts any experimental PQC group the client offers. |

> [!NOTE]
> You reach the C2 simulator on the web server's **public IP**, so the traffic leaves the customer VPC through Cloud NAT like real C2 traffic and is inspected by the firewall (the lab VPC already allows TCP `8443` from its Cloud NAT IP). The simulator exchanges only the cleartext part of the TLS handshake; no data is sent.

### Task 4.1: Baseline, the experimental PQC channel works

**1. Start the C2 simulator.** 🖥️ **Cloud Shell**: open a **second** Cloud Shell tab, connect to the web server and start the simulator. Keep it running until the end of Task 4.3.

```bash
gcloud compute ssh pqc-web-server --tunnel-through-iap
sudo pqc-check --ips-test-server 8443
```

**Expected output:**

```text
Mode               : IPS TEST SERVER (experimental PQC C2 simulator)
Listening          : 0.0.0.0:8443 - answers every ClientHello by selecting the client's key_share group
Stop               : Ctrl+C
```

> [!TIP]
> If `pqc-check` doesn't know `--ips-test-server` or `--ips-signature-test`, it is an older version: run `sudo get-pqc-check` on both hosts.

**2. Exempt the C2 server from decryption.** Your `Outbound-PQC-Forward-Proxy` rule (Module 2) decrypts **all** outbound traffic. To see what an attacker gets when traffic is *not* decrypted, first exempt the C2 server.

🔥 **NGFW web UI**: go to **Objects › Addresses** and click **Add**: **Name** `c2-simulator`, **Type** `IP Netmask`, value `<pqc-web-server-public-ip>`. Click **OK**.

<img src="images/4-1-1.png" width="100%">

Go to **Policies › Decryption** and click **Add**:

| Tab | Setting | Value |
| :-- | :------ | :---- |
| General | **Name** | `No-Decrypt-C2-Simulator` |
| Source | **Source Zone** / **Source Address** | `data` / `customer-vpc` |
| Destination | **Destination Zone** / **Destination Address** | `data` / `c2-simulator` |
| Service/URL Category | **Service** | `any` |
| Options | **Action** | `No Decrypt` |
| Options › Log Settings | ☑ **Log Successful SSL Handshake** · ☑ **Log Unsuccessful SSL Handshake** | |

<img src="images/4-1-2.png" width="100%">

<img src="images/4-1-3.png" width="100%">

<img src="images/4-1-4.png" width="100%">

Click **OK**. Select the rule and use **Move › Move Top** so it is evaluated **before** `Outbound-PQC-Forward-Proxy`. Then **Commit**.


<img src="images/4-1-5.png" width="100%">

**3. Run the attack.** 🐧 **pqc-compromised-host**:

```bash
pqc-check --ips-signature-test https://<pqc-web-server-public-ip>:8443
```

**Expected output:**

```text
Mode               : IPS SIGNATURE TEST (legacy OQS code points, one key_share per connection)
Target             : https://<pqc-web-server-public-ip>:8443 (<pqc-web-server-public-ip>:8443)
Note               : the target must run 'pqc-check --ips-test-server 8443'

[1/4] frodo640aes         (0x0200) -> NEGOTIATED 0x0200  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)
[2/4] x25519_frodo640aes  (0x2f80) -> NEGOTIATED 0x2f80  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)
[3/4] hqc128              (0x022c) -> NEGOTIATED 0x022c  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)
[4/4] p256_kyber512       (0x2f3a) -> NEGOTIATED 0x2f3a  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)

Result             : 4 negotiated, 0 blocked (of 4)
Interpretation     : experimental PQC was negotiated in cleartext - check Monitor > Logs > Threat for "Post Quantum Cyphers" alerts
```

The simulator tab shows one line per handshake, for example `ClientHello key_share 0x0200 -> ServerHello selected 0x0200 (frodo640aes)`. The source is the customer VPC's Cloud NAT IP.

🔥 **NGFW web UI**:
* **Monitor › Logs › Decryption** shows four entries from `20.0.1.3` to `<pqc-web-server-public-ip>:8443` for rule `No-Decrypt-C2-Simulator`: the sessions were **not decrypted**.
* **Monitor › Logs › Threat**, filtered with `( addr.src in 20.0.1.3 ) and ( port.dst eq 8443 )`, shows **no** entries: the `data-allow` rule has no vulnerability profile yet.

⚠️ All four experimental PQC handshakes completed: the attacker has an encrypted channel that the firewall neither reads nor reports.

### Task 4.2: Detect experimental PQC with IPS signatures

ThreatVault has signatures for the experimental PQC groups of OQS-based toolkits (Threat IDs `93487`–`93506`, severity `informational`). They match the cleartext TLS handshake, so the firewall can detect experimental PQC without decrypting the session. They only run when a Vulnerability Protection profile is attached to the security rule that allows the traffic.

**1. Check the vulnerability profile.** 🔥 **NGFW web UI**: go to **Objects › Security Profiles › Vulnerability Protection** and open `lab-vulnerability-protection`. On the **Rules** tab, the rule `all-severities` has **Severity** `any` and **Action** `alert`. The PQC signatures are `informational`, so the rule must include that severity. Click **Cancel**.

**2. Attach it to the security rule.** Go to **Policies › Security** and open `data-allow`. On the **Actions** tab, under **Profile Setting**, set **Vulnerability Protection** to `lab-vulnerability-protection`. Keep **Antivirus** and **Anti-Spyware** as they are. Click **OK**, then **Commit**.

<img src="images/4-2-2.png" width="100%">

**3. Run the attack again.** 🐧 **pqc-compromised-host**:

```bash
pqc-check --ips-signature-test https://<pqc-web-server-public-ip>:8443
```

**Expected output (the same as Task 4.1, `alert` doesn't block):**

```text
[1/4] frodo640aes         (0x0200) -> NEGOTIATED 0x0200  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)
[2/4] x25519_frodo640aes  (0x2f80) -> NEGOTIATED 0x2f80  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)
[3/4] hqc128              (0x022c) -> NEGOTIATED 0x022c  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)
[4/4] p256_kyber512       (0x2f3a) -> NEGOTIATED 0x2f3a  => experimental PQC handshake (alerted by the IPS PQC signatures if inspected)

Result             : 4 negotiated, 0 blocked (of 4)
```

🔥 **NGFW web UI**: go to **Monitor › Logs › Threat** and filter with `( addr.src in 20.0.1.3 ) and ( port.dst eq 8443 )`. You now see `vulnerability` entries for rule `data-allow` with action **`alert`**, raised by the PQC signatures: their names start with **Use of … Post Quantum Cyphers … detected** and their Threat IDs are in the range `93487`–`93506`.

<img src="images/4-2-1.png" width="100%">

> [!NOTE]
> The number of entries and which signatures fire don't have to match the four handshakes one by one: several experimental groups can be reported under the same signature (for example the `FrodoKEM` and hybrid ECDH signatures). What matters is that experimental PQC is detected without decryption. You may also see the same handshakes again from the Cloud NAT IP to `20.0.1.2:8443`: that's the same connection inspected again when it enters the customer VPC towards the web server.

The firewall now **sees** the experimental PQC even though it does **not** decrypt the session, which is useful for threat hunting. But the channel still works.

### Task 4.3: Block experimental PQC with decryption

Now let the decryption profile enforce the policy. Leave the vulnerability profile from Task 4.2 attached.

🔥 **NGFW web UI**: go to **Policies › Decryption**, select `No-Decrypt-C2-Simulator` and click **Disable**. Then **Commit**. 

<img src="images/4-3-1.png" width="100%">

The C2 traffic now matches `Outbound-PQC-Forward-Proxy` (Module 2) and its profile `Outbound-PQC-Profile`, which has:

* **PQC-Standard** ☑ and **PQC-Experimental** ☐ (`FrodoKEM`, `BIKE`, `HQC`, round-3 `Kyber` not allowed)
* **Block sessions with unsupported cipher suites** ☑

🐧 **pqc-compromised-host**: run the attack again:

```bash
pqc-check --ips-signature-test https://<pqc-web-server-public-ip>:8443
```

**Expected output (blocked by the decryption profile):**

```text
[1/4] frodo640aes         (0x0200) -> BLOCKED / NO SERVER HELLO (handshake not completed by the firewall decryption policy)
[2/4] x25519_frodo640aes  (0x2f80) -> BLOCKED / NO SERVER HELLO (handshake not completed by the firewall decryption policy)
[3/4] hqc128              (0x022c) -> BLOCKED / NO SERVER HELLO (handshake not completed by the firewall decryption policy)
[4/4] p256_kyber512       (0x2f3a) -> BLOCKED / NO SERVER HELLO (handshake not completed by the firewall decryption policy)

Result             : 0 negotiated, 4 blocked (of 4)
Interpretation     : the firewall decrypted the sessions and did not let any experimental PQC handshake complete - check Monitor > Logs > Decryption
```

Each attempt waits about 10 seconds before it is reported as blocked.

🔥 **NGFW web UI**:
* **Monitor › Logs › Decryption** shows four entries from `20.0.1.3` to `<pqc-web-server-public-ip>:8443` for rule **`Outbound-PQC-Forward-Proxy`**, with an error such as `wrong ciphertext size`, `General TLS protocol error` or `internal error`. The firewall was in the middle of the session and could not complete the experimental key exchange, so the client never got a usable ServerHello.
* **Monitor › Logs › Threat** shows **no** new *Post Quantum Cyphers* alerts from `20.0.1.3`: no experimental PQC handshake reached the compromised host. Entries from the Cloud NAT IP to `20.0.1.2:8443` can still appear; they belong to the firewall's own server-side connection to the C2 server.
* The simulator tab may still show some lines: as a forward proxy, the firewall opens its own server-side connection to the C2 server (for example `ClientHello key_share 0x11ec ... (X25519MLKEM768 - firewall server-side leg)`). Whatever happens on that leg, no experimental PQC handshake reaches the compromised host.

  <img src="images/4-3-1.png" width="100%">


⚠️ When you are done, stop the simulator in the second Cloud Shell tab with **Ctrl+C**.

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

| Test | Baseline (4.1) | IPS detection (4.2) | Decryption (4.3) |
| :--- | :------------- | :------------------ | :--------------- |
| `--ips-signature-test` → C2 simulator `:8443` | **4 negotiated**, no threat log | **4 negotiated**, threat log `alert` (PQC signatures) | **4 blocked**, decryption log `Outbound-PQC-Forward-Proxy` with errors |
| Default mode → OQS `:6006` (`ML-KEM`) | — | — | **CONNECTED** (4.4), decrypted and inspected |

> **What just happened?** Experimental PQC can't be decrypted by anyone except the two endpoints, so it is an ideal evasion channel. Without decryption, the IPS signatures still **detect** it in the cleartext TLS handshake as soon as a Vulnerability Protection profile is attached to the security rule. With decryption, the profile allows only NIST `PQC-Standard`, so the firewall never completes an experimental PQC handshake and the channel is **blocked**. Sanctioned `ML-KEM` stays fully usable and inspectable.

<br>

---

## Module 5: Use Case 4, Quantum-Safe Site-to-Site IPsec VPN (optional)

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

> [!NOTE]
> **About this lab setup:** for demonstration purposes, this lab uses a **self-looping IPsec setup**. Both sites run on the same firewall, each in its own logical router, and the tunnel runs between two loopback interfaces. In a real deployment the logic and configuration are the same, but each site is a separate IPsec device (for example two firewalls in different locations or clouds). Each device uses dedicated external interfaces with routable peer addresses and has real LAN subnets behind it.

| | Site A | Site B |
| :- | :----- | :----- |
| IKE endpoint (loopback) | `loopback.10` · `172.30.10.1/32` | `loopback.20` · `172.30.20.1/32` |
| Simulated LAN (loopback) | `loopback.11` · `192.168.10.1/32` | `loopback.21` · `192.168.20.1/32` |
| Tunnel interface | `tunnel.10` · `169.254.100.1/30` | `tunnel.20` · `169.254.100.2/30` |
| Zone / logical router | `vpn-site-a` / `lr-site-a` | `vpn-site-b` / `lr-site-b` |
| IKE gateway / IPsec tunnel | `gw-site-a` / `tunnel-site-a` | `gw-site-b` / `tunnel-site-b` |

> [!NOTE]
> Use Case 4 requires **PAN-OS 12.2.3 or later**; your lab firewall already runs it.

### Shortcut: configure Tasks 5.1–5.6 from the CLI

> [!TIP]
> **Short on time?** You can skip the web UI steps in Tasks 5.1–5.6 and apply the same configuration from the CLI. ⌨️ **NGFW CLI**: connect with `ssh -i keys/panw_admin admin@<firewall-mgmt-ip>` and paste the commands below. Don't commit yet: continue with **Task 5.7**, where the first commit fails on purpose.

```text
configure
set network profiles interface-management-profile pqc-vpn-ping ping yes
set network interface loopback units loopback.10 ip 172.30.10.1/32
set network interface loopback units loopback.11 ip 192.168.10.1/32
set network interface loopback units loopback.11 interface-management-profile pqc-vpn-ping
set network interface loopback units loopback.20 ip 172.30.20.1/32
set network interface loopback units loopback.21 ip 192.168.20.1/32
set network interface loopback units loopback.21 interface-management-profile pqc-vpn-ping
set network interface tunnel units tunnel.10 ip 169.254.100.1/30
set network interface tunnel units tunnel.10 interface-management-profile pqc-vpn-ping
set network interface tunnel units tunnel.20 ip 169.254.100.2/30
set network interface tunnel units tunnel.20 interface-management-profile pqc-vpn-ping

set import network interface [ loopback.10 loopback.11 loopback.20 loopback.21 tunnel.10 tunnel.20 ]
set zone vpn-site-a network layer3 [ loopback.10 loopback.11 tunnel.10 ]
set zone vpn-site-b network layer3 [ loopback.20 loopback.21 tunnel.20 ]

set network logical-router lr-site-a vrf default interface [ loopback.10 loopback.11 tunnel.10 ]
set network logical-router lr-site-b vrf default interface [ loopback.20 loopback.21 tunnel.20 ]
set network logical-router lr-site-a vrf default routing-table ip static-route to-site-b-ike nexthop next-lr lr-site-b
set network logical-router lr-site-a vrf default routing-table ip static-route to-site-b-ike destination 172.30.20.1/32
set network logical-router lr-site-a vrf default routing-table ip static-route to-site-b-ike metric 10
set network logical-router lr-site-a vrf default routing-table ip static-route to-site-b-lan interface tunnel.10
set network logical-router lr-site-a vrf default routing-table ip static-route to-site-b-lan nexthop ip-address 169.254.100.2
set network logical-router lr-site-a vrf default routing-table ip static-route to-site-b-lan destination 192.168.20.1/32
set network logical-router lr-site-a vrf default routing-table ip static-route to-site-b-lan metric 10

set network logical-router lr-site-b vrf default routing-table ip static-route to-site-a-ike nexthop next-lr lr-site-a
set network logical-router lr-site-b vrf default routing-table ip static-route to-site-a-ike destination 172.30.10.1/32
set network logical-router lr-site-b vrf default routing-table ip static-route to-site-a-ike metric 10
set network logical-router lr-site-b vrf default routing-table ip static-route to-site-a-lan interface tunnel.20
set network logical-router lr-site-b vrf default routing-table ip static-route to-site-a-lan nexthop ip-address 169.254.100.1
set network logical-router lr-site-b vrf default routing-table ip static-route to-site-a-lan destination 192.168.10.1/32
set network logical-router lr-site-b vrf default routing-table ip static-route to-site-a-lan metric 10

set network ike crypto-profiles ike-crypto-profiles pqc-ike-lab encryption aes-256-gcm
set network ike crypto-profiles ike-crypto-profiles pqc-ike-lab hash non-auth
set network ike crypto-profiles ike-crypto-profiles pqc-ike-lab dh-group group20
set network ike crypto-profiles ike-crypto-profiles pqc-ike-lab lifetime hours 8
set network ike crypto-profiles ike-crypto-profiles pqc-ike-lab ake ake-1 ml-kem-768
set network ike crypto-profiles ike-crypto-profiles pqc-ike-lab ake ake-2 hqc-192

set network ike crypto-profiles ipsec-crypto-profiles pqc-ipsec-lab esp encryption aes-256-gcm
set network ike crypto-profiles ipsec-crypto-profiles pqc-ipsec-lab esp authentication none
set network ike crypto-profiles ipsec-crypto-profiles pqc-ipsec-lab dh-group group20
set network ike crypto-profiles ipsec-crypto-profiles pqc-ipsec-lab lifetime hours 1
set network ike crypto-profiles ipsec-crypto-profiles pqc-ipsec-lab ake ake-1 ml-kem-768

set network ike gateway gw-site-a authentication pre-shared-key key PQC_Lab_Auth_PSK_2026!
set network ike gateway gw-site-a protocol version ikev2
set network ike gateway gw-site-a protocol ikev2 ike-crypto-profile pqc-ike-lab
set network ike gateway gw-site-a protocol ikev2 dpd enable yes
set network ike gateway gw-site-a protocol ikev2 ikev2-fragment enable yes
set network ike gateway gw-site-a protocol ikev2 pq-kem enable yes
set network ike gateway gw-site-a protocol ikev2 pq-kem block-vulnerable-cipher yes
set network ike gateway gw-site-a protocol ikev2 pq-ppk negotiation-mode mandatory
set network ike gateway gw-site-a protocol ikev2 pq-ppk keys ppk-1 key 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
set network ike gateway gw-site-a protocol ikev2 pq-ppk keys ppk-1 enabled yes
set network ike gateway gw-site-a protocol ikev2 pq-ppk enabled yes
set network ike gateway gw-site-a local-address interface loopback.10
set network ike gateway gw-site-a local-address ip 172.30.10.1/32
set network ike gateway gw-site-a peer-address ip 172.30.20.1

set network ike gateway gw-site-b authentication pre-shared-key key PQC_Lab_Auth_PSK_2026!
set network ike gateway gw-site-b protocol version ikev2
set network ike gateway gw-site-b protocol ikev2 ike-crypto-profile pqc-ike-lab
set network ike gateway gw-site-b protocol ikev2 dpd enable yes
set network ike gateway gw-site-b protocol ikev2 ikev2-fragment enable yes
set network ike gateway gw-site-b protocol ikev2 pq-kem enable yes
set network ike gateway gw-site-b protocol ikev2 pq-kem block-vulnerable-cipher yes
set network ike gateway gw-site-b protocol ikev2 pq-ppk negotiation-mode mandatory
set network ike gateway gw-site-b protocol ikev2 pq-ppk keys ppk-1 key 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
set network ike gateway gw-site-b protocol ikev2 pq-ppk keys ppk-1 enabled yes
set network ike gateway gw-site-b protocol ikev2 pq-ppk enabled yes
set network ike gateway gw-site-b local-address interface loopback.20
set network ike gateway gw-site-b local-address ip 172.30.20.1/32
set network ike gateway gw-site-b peer-address ip 172.30.10.1

set network tunnel ipsec tunnel-site-a auto-key ipsec-crypto-profile pqc-ipsec-lab
set network tunnel ipsec tunnel-site-a auto-key ike-gateway gw-site-a
set network tunnel ipsec tunnel-site-a tunnel-interface tunnel.10
set network tunnel ipsec tunnel-site-a anti-replay yes

set network tunnel ipsec tunnel-site-b auto-key ipsec-crypto-profile pqc-ipsec-lab
set network tunnel ipsec tunnel-site-b auto-key ike-gateway gw-site-b
set network tunnel ipsec tunnel-site-b tunnel-interface tunnel.20
set network tunnel ipsec tunnel-site-b anti-replay yes

set rulebase security rules pqc-vpn-lab-allow from [ vpn-site-a vpn-site-b ]
set rulebase security rules pqc-vpn-lab-allow to [ vpn-site-a vpn-site-b ]
set rulebase security rules pqc-vpn-lab-allow source any
set rulebase security rules pqc-vpn-lab-allow destination any
set rulebase security rules pqc-vpn-lab-allow application any
set rulebase security rules pqc-vpn-lab-allow service any
set rulebase security rules pqc-vpn-lab-allow action allow
set rulebase security rules pqc-vpn-lab-allow log-end yes
```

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
| General | **Authentication** | `Pre-Shared Key` = `PQC_Lab_Auth_PSK_2026!` (lab value) |
| Advanced Options › IKEv2 | **IKE Crypto Profile** | `pqc-ike-lab` |
| Advanced Options › IKEv2 | ☑ **Enable Fragmentation** | Required: ML-KEM public keys and ciphertexts don't fit in a standard 1500-byte UDP packet |
| Advanced Options › IKEv2 | **Post-Quantum Key Encapsulation Mechanism** | ☑ **Enable** · ☑ **Block Vulnerable Cipher** |
| Advanced Options › IKEv2 | **Post-Quantum Preshared Key** | ☑ **Enable** · **Negotiation Mode** `mandatory` |
| Advanced Options › IKEv2 | **PPK key entry** | Name `ppk-1`, **Key** `0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef` (lab value), **Enabled** |

Click **OK**.

**2. `gw-site-b`:** add a second gateway with mirrored addressing and **identical** cryptographic settings:

* **Name** `gw-site-b`, **Version** `IKEv2 only mode`
* **Interface** `loopback.20`, **Local IP Address** `172.30.20.1/32`, **Peer Address** `172.30.10.1`
* **Pre-Shared Key** `PQC_Lab_Auth_PSK_2026!`
* **Advanced Options › IKEv2:** the same as `gw-site-a`: IKE Crypto Profile `pqc-ike-lab`, Fragmentation enabled, PQ KEM enabled with **Block Vulnerable Cipher**, PQ PPK enabled in `mandatory` mode with the same `ppk-1` key.
* Click **OK**.

> [!IMPORTANT]
> The PPK must be **identical** on both gateways. With `mandatory` mode, a peer without the PPK cannot establish the tunnel. In production, use long, randomly generated keys and distribute the PPK out of band.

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
| 3. Experimental PQC | Vulnerability Protection (`alert`, PQC signatures 93487–93506) attached to `data-allow`; **PQC-Experimental** disabled + *block unsupported cipher suites* | `--ips-signature-test`: negotiated → detected (threat log `alert`) → blocked by decryption; `ML-KEM` still CONNECTED |
| 4. Quantum-safe IPsec VPN | IKEv2 **PQ PPK** (RFC 8784), **AKE** `ML-KEM-768` + `ML-KEM-1024` (RFC 9242 / 9370), PFS `DH20 + ML-KEM-768`, **Block Vulnerable Cipher** | Commit blocked for `hqc-192`; `show vpn ike-sa` `DH20+PPK … ML-KEM-768/ML-KEM-1024` **Established** |

**Key takeaways**

* PQC can be introduced **at the network layer today**, without touching legacy clients, servers or IoT devices.
* The NGFW can be quantum-safe on one leg and classical on the other: translation in both directions.
* Unsanctioned PQC is a real evasion technique; it is detected and blocked whether or not you decrypt.
* Site-to-site VPNs can be made quantum-safe today: PQ PPK plus hybrid DH / `ML-KEM` key exchanges, with weak PQC ciphers refused at commit time.
* With Google Cloud NSI, all of this is inserted transparently into a VPC, with no routing changes.

When you are finished, clean up the environment: [Appendix D](#appendix-d-clean-up).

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

## Appendix B: Architecture

### Producer side (firewall project)

| Component | Role |
| :-------- | :--- |
| Management and data VPCs | The firewall's management interface is in the management VPC; its dataplane interface `ethernet1/1` is in the data VPC. |
| VM-Series firewall | Inspects, decrypts and translates the intercepted traffic. It boots with a base configuration: interfaces, zones, routing and security policy. |
| Internal load balancer | Distributes the GENEVE traffic to the firewall(s), with one forwarding rule per zone. The firewall answers the load balancer's health checks on loopback interfaces. |
| Intercept deployment group | The NSI "service" the producer offers: one deployment per zone, grouped into a deployment group that consumers connect to. |

### Consumer side (customer project)

| Component | Role |
| :-------- | :--- |
| Intercept endpoint group | Connects the customer project to the producer's deployment group. |
| Endpoint group association | Attaches the endpoint group to `customer-vpc`. |
| Security profile (group) | A `CUSTOM_INTERCEPT` profile pointing at the endpoint group. Firewall rules use it as their action. |
| Network firewall policy | Priority 9: allow IAP SSH (not inspected). Priority 10: **ingress** traffic to the firewall. Priority 11: **egress** traffic to the firewall. |

### Traffic flow

<img src="images/diagram_flow1.png" width="100%">

1. A lab host opens a connection to the internet. The packet matches the **egress** rule (priority 11), whose action is the security profile group.
2. The packet is GENEVE-encapsulated and sent to the intercept deployment in the host's zone.
3. The internal load balancer hands it to the firewall. `ethernet1/1` decapsulates it, applies the decryption policy (PQC translation / experimental-PQC blocking) and the security policy, then returns the allowed packet through the tunnel.

<img src="images/diagram_flow2.png" width="100%">

4. The packet leaves the VPC through Cloud NAT (or the host's public IP). Return traffic, and inbound connections to the web server's public IP (**ingress** rule, priority 10), take the same path.

<br>

## Appendix C: Troubleshooting

| Symptom | Fix |
| :------ | :-- |
| `deploy.sh`: *terraform not found* | Run the Terraform install commands from Task 1.1, or `cd ~ && cd bin && export PATH="$PWD:$PATH"`, and check with `terraform version`. |
| `deploy.sh`: *Customer VPC 'customer-vpc' not found* | The wrong project is selected: `gcloud config set project <CUSTOMER_PROJECT_ID>`, then run `./deploy.sh` again. |
| `deploy.sh`: permission denied | Your lab account is missing a permission. Ask your lab instructor. |
| `01-verify-lab.sh`: health checks not `HEALTHY` | The firewall is still booting; run `./01-verify-lab.sh --wait`. If it stays unhealthy after 25 minutes, ask your lab instructor. |
| `02-configure-ngfw.sh`: content check fails | The firewall could not reach the update server yet. Wait a few minutes and run the script again. |
| `pqc-check: command not found` | On the host, run `sudo get-pqc-check`. |
| nginx not running on `pqc-web-server` | On the host, run `sudo google_metadata_script_runner startup` and wait a minute. |
| `tls-log: command not found` on `pqc-web-server` | The host started before this helper existed. Run `sudo google_metadata_script_runner startup` on the web server (or restart it) and try again. |
| `curl`: *certificate verify failed* after enabling decryption | Run `./03-trust-ca.sh` again, and check that the decryption rule uses Forward Trust `ngfw-forward-trust`. |
| `Cloud Logging Client Error … certificate signed by unknown authority` in a host's system log | Expected after Module 2: the firewall decrypts the host's traffic to Google APIs, and this Google agent doesn't use the system trust store. It doesn't affect the lab. In production, exclude `*.googleapis.com` from decryption with a **No Decrypt** rule. |
| Module 2: still `kex=X25519` | Check that the rule matched (**Monitor › Logs › Decryption**), that the profile has **PQC-Standard** and **PQ preferred for server side**, and that you committed. |
| Module 3: browser still classical / connection reset | Clear the exclusion cache (Task 3.4 tip); check that the certificate `Lab-Inbound-Nginx-Cert` includes its key. |
| Module 4: `pqc-check: flag provided but not defined: -ips-signature-test` | `pqc-check` is an older version: run `sudo get-pqc-check` on both hosts. |
| Module 4: `TCP CONNECT FAILED` | The C2 simulator must be running on `pqc-web-server` (`sudo pqc-check --ips-test-server 8443`), and you must use the web server's **public** IP. |
| Module 4: Task 4.1 shows `BLOCKED / NO SERVER HELLO` | The session was decrypted: `No-Decrypt-C2-Simulator` must be enabled, **above** `Outbound-PQC-Forward-Proxy`, and point to the web server's public IP. Check **Monitor › Logs › Decryption** for the rule that matched. |
| Module 4: Task 4.1 already shows PQC alerts in the Threat log | `data-allow` already has a vulnerability profile (labs built with an older bootstrap). Set **Vulnerability Protection** to `None` in `data-allow` › **Actions**, commit and repeat Task 4.1. |
| Module 4: Task 4.2 shows `NEGOTIATED` but no threat log | `lab-vulnerability-protection` must be attached to `data-allow` (**Actions › Profile Setting**) and the change committed. The profile's rule must cover severity `any` with action `alert`. Wait a minute for the logs. |
| Module 4: Task 4.3 still shows `NEGOTIATED` | `No-Decrypt-C2-Simulator` is still enabled, or the change wasn't committed. |
| Module 5: commit fails with *Vulnerable HQC Cipher in 'ake-2'* | Expected on the first commit (Task 5.7). Change **AKE-2** of `pqc-ike-lab` to `ml-kem-1024` and commit again. |
| Module 5: PQ KEM / PQ PPK options missing in the IKE gateway | Check the PAN-OS version with `show system info`; Use Case 4 needs 12.2.3 or later. |
| Module 5: IKE SA not established | Both gateways need the **same** PSK and PPK (`mandatory`), and **Fragmentation** enabled (ML-KEM messages exceed 1500 bytes). Check the **Next LR** routes with `show advanced-routing route` and the events with `show log system direction equal backward \| match vpn`. |
| `gcloud compute ssh` or `03-trust-ca.sh` cannot connect to a host | Check that the host is `RUNNING` (Task 1.1), wait a minute and try again. If it still fails, ask your lab instructor. |

<br>

## Appendix D: Clean up

🖥️ **Cloud Shell**:

```bash
./destroy.sh
```

`destroy.sh` removes the firewall and the NSI resources you deployed in Task 1.2. The customer VPC and the two hosts are removed automatically when the lab ends.
