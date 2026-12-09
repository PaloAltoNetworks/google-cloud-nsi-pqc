# Palo Alto Networks Post-Quantum Cryptography (PQC) Lab Guide

## 1. Executive Summary & Value Proposition

As Cryptographically Relevant Quantum Computers (CRQCs) advance, organizations face an immediate threat from **"Harvest Now, Decrypt Later" (HNDL)** attacks, where adversaries capture encrypted traffic today to decrypt it in the future using Shor's algorithm. At the same time, major browser vendors (such as Google Chrome's March 2027 deprecation of ECDSA P-256 CA chains and default enablement of `X25519MLKEM768`) and regulatory frameworks (NIST FIPS 203/204/205, CNSA 1.0/2.0) are forcing rapid cryptographic modernization.

Migrating legacy applications, operating systems, and IoT devices to support Post-Quantum Cryptography (PQC) takes years. Meanwhile, malicious insiders or malware can easily abuse open-source experimental PQC libraries (such as OpenQuantumSafe `FrodoKEM`, `BIKE`, or `HQC`) to create uninspectable encrypted channels and evade traditional security controls.

**Palo Alto Networks Next-Generation Firewalls (NGFWs) running PAN-OS 12.1.2+ solve these challenges immediately at the network edge without requiring endpoint or application code changes:**

1. **Outbound Quantum-Safe Cipher Translation Proxy (SSL Forward Proxy):** Transparently upgrades legacy client/IoT outbound classical TLS connections to NIST-standardized PQC (`ML-KEM`) when communicating with quantum-ready external services.
2. **Inbound Quantum-Safe Cipher Translation Proxy (SSL Inbound Inspection):** Terminates modern quantum-safe (`ML-KEM`) connections from external browsers at the NGFW perimeter, inspects decrypted payloads for threats via Cloud-Delivered Security Services (CDSS), and bridges traffic to internal legacy servers using classical TLS.
3. **Unsanctioned / Experimental PQC Detection & Prevention:** Detects, audits, and blocks internal threats or red-team tools attempting to use unsanctioned or experimental open-source PQC algorithms (`FrodoKEM`, `BIKE`, `HQC`) to bypass security inspection—across both decrypted (`Decrypt`) and undecrypted (`No-Decrypt` + IPS Threat Signatures) traffic paths.

---

## 2. Lab Topology & Prerequisites (Google Cloud NSI + GENEVE Single-Arm Architecture)

### 2.1 Conceptual Architecture Diagram

![Palo Alto Networks PQC Lab Topology - Google Cloud NSI with GENEVE Single-Arm Integration](https://drive.google.com/uc?export=view&id=1sIrAcRYWvORaz42-8OawgTGv7MIe2Cuj)

* **Google Drive High-Res Diagram Link:** [View `gcp-nsi-geneve-pqc-topology.jpg` on Google Drive](https://drive.google.com/file/d/1sIrAcRYWvORaz42-8OawgTGv7MIe2Cuj/view?usp=drivesdk)

```text
External Internet                      Security Inspection                 Customer VPC (Google Cloud - NSI Protected)
                                    (GCP NSI Single-Arm Mode)
+---------------------------+
| External Modern Browser   |  TLS 1.3 + X25519MLKEM768
| (Chrome/Edge/pqc-check)   | --------------------------------+
+---------------------------+                                 |            +-----------------------------------------+
                                                              v            | Host 1: Legacy Debian Web Server        |
+---------------------------+       Upgraded ML-KEM     +-----------+      |         (20.0.1.2)                      |
| External PQC Web /        | <------------------------ |  PANW     | ===> |  - Nginx (Classical TLS only) [Inbound] |
| Cloudflare (:443)         |                           | VM-Series | <=== |  - Legacy curl (OpenSSL 3.0) [Outbound] |
+---------------------------+                           |  NGFW     |      +-----------------------------------------+
                                                        | (eth1/1)  |
+---------------------------+     BLOCKED (X)           |  GENEVE   |      +-----------------------------------------+
| External Attacker C2 /    | <---X-------------------- | (UDP 6081)| <=== | Host 2: Compromised Linux Host          |
| OQS Server (:6017/:6043)  |                           +-----------+  [X] |         (20.0.1.3)                      |
+---------------------------+                                              |  - Data Exfiltration via Experimental   |
                                                                           |    PQC (FrodoKEM/BIKE/HQC)              |
                                                                           +-----------------------------------------+
```

### 2.2 Lab Components & NSI Architecture Details

* **Google Cloud Network Security Integration (NSI) with GENEVE Encapsulation (Firewall in the Middle):**
  * Instead of traditional multi-NIC bump-in-the-wire routing (`Untrust` vs. `Trust` NICs), the VM-Series NGFW is deployed in **Single-Arm Mode** with **only one dataplane interface (`ethernet1/1`)** (plus `mgmt` for management).
  * Positioned logically in the middle of all North-South traffic, Google Cloud NSI intercepts both **Inbound** and **Outbound** traffic from the Customer VPC via a **Firewall Policy with an `apply_security_profile_group` (In-Band Intercept) rule** and encapsulates packets over a **bidirectional GENEVE tunnel (UDP port 6081)** to `ethernet1/1` behind an Internal Passthrough Network Load Balancer (ILB).
  * The VM-Series decapsulates the GENEVE header natively, performs bidirectional TLS 1.3 / PQC inspection and cipher translation on `ethernet1/1`, and returns allowed packets over the GENEVE tunnel to GCP NSI for delivery.
* **Firewall:** Palo Alto Networks VM-Series on GCP running **PAN-OS 12.1.2 or later**, with active Threat Prevention license and **Applications and Threats content version 8692 or later** installed.
* **Customer VPC Host 1 — Legacy Debian Web Server (`20.0.1.2`):** Debian 12 GCE VM inside the NSI-protected VPC.
  * Runs `nginx` configured with classical curves only (simulating a legacy internal web application for **Use Case 2: Inbound PQC Cipher Translation**).
  * Runs built-in `curl` linked against classical `OpenSSL 3.0.x` (lacks native PQC support, simulating a legacy outbound client for **Use Case 1: Outbound PQC Cipher Translation**).
* **Customer VPC Host 2 — Compromised Linux Host (`20.0.1.3`):** Second Debian GCE VM simulating an insider threat or compromised workload attempting to exfiltrate internal data to an external C2 server (`test.openquantumsafe.org:6017/:6043`) using unsanctioned experimental PQC (`FrodoKEM`, `BIKE`, `HQC`) via `pqc-check --experimental-pqc-only` (**Use Case 3**).
* **External Client / Endpoints:** Modern workstation running Google Chrome (v131+) or Microsoft Edge (v131+), Cloudflare PQC (`:443`), and OpenQuantumSafe Interoperability Server (`:6006/:6017/:6043`).

---

## 3. Environment Preparation (Customer VPC Hosts)

### 3.1 Host 1 (`20.0.1.2`): Deploy Legacy Web Server (Nginx) for Inbound Testing
Run the following commands on the Debian host (`20.0.1.2`) to install Nginx, generate a server certificate (CNSA-compliant or RSA-2048/4096), export a PKCS#12 bundle for the NGFW, and restrict Nginx to **classical key exchange curves only**:

```bash
sudo apt update && sudo apt install -y nginx openssl
sudo mkdir -p /etc/nginx/ssl

# 1. Generate self-signed server certificate (replace 1.2.3.4 with your NGFW Untrust IP)
sudo openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
  -keyout /etc/nginx/ssl/server.key \
  -out /etc/nginx/ssl/server.crt \
  -subj "/CN=pqc-test.lab.local" \
  -addext "subjectAltName=DNS:pqc-test.lab.local,IP:1.2.3.4"

# 2. Export PKCS#12 (.p12) bundle to import into the NGFW for SSL Inbound Inspection
sudo openssl pkcs12 -export \
  -out /tmp/ngfw-inbound-cert.p12 \
  -inkey /etc/nginx/ssl/server.key \
  -in /etc/nginx/ssl/server.crt \
  -passout pass:Pal0Alt0Lab!
```

Configure `/etc/nginx/sites-available/default` to log negotiated TLS parameters and enforce **classical ECDHE curves only (`X25519:prime256v1:secp384r1`)**:

```nginx
log_format tls_debug '$remote_addr - [$time_local] "$request" $status '
                     'tls=$ssl_protocol cipher=$ssl_cipher';

server {
    listen 80 default_server;
    listen 443 ssl default_server;
    server_name _;

    ssl_certificate /etc/nginx/ssl/server.crt;
    ssl_certificate_key /etc/nginx/ssl/server.key;

    # Allow TLSv1.2 and TLSv1.3 with CLASSICAL elliptic curves only (No PQC on backend)
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1:secp384r1;
    ssl_prefer_server_ciphers on;

    access_log /var/log/nginx/tls_debug.log tls_debug;

    root /var/www/html;
    index index.html;
}
```

Apply and verify Nginx:

```bash
echo "<h1>Legacy Internal Application Server (Classical Crypto Only)</h1>" | sudo tee /var/www/html/index.html
sudo nginx -t && sudo systemctl restart nginx
```

### 3.2 Host 2 (`20.0.1.3`): Install `pqc-check` on the Compromised Linux Host
Download the standalone static binary `pqc-check-v4-ips-linux-amd64` to the second Debian host (`20.0.1.3`) to simulate data exfiltration via experimental PQC:

* **Google Drive Direct Download:** `https://drive.google.com/uc?id=167YiE-v0UZgASufctgmo4qYNUG5pO2dX&export=download`

```bash
chmod +x pqc-check-v4-ips-linux-amd64
```

**Supported Modes of `pqc-check`:**
1. **Default Mode (`./pqc-check-v4-ips-linux-amd64 https://<target>`):** Offers NIST `PQC-Standard` (`X25519MLKEM768`) with classical fallback (`X25519`, `P-256`), mimicking a modern browser.
2. **Strict Standard PQC Mode (`--strict-pqc-only`):** Offers *only* NIST `ML-KEM` groups with zero classical fallback.
3. **Experimental Open-Source PQC Mode (`--experimental-pqc-only`):** Sends a custom TLS 1.3 `ClientHello` advertising *only* experimental open-source OQS algorithms (`FrodoKEM`, `BIKE`, `HQC` across both modern OQS code points `0xfe13..0xfe33` and PAN-OS ThreatVault signature code points `0x0200..0x2f80`), simulating an internal threat actor attempting to evade inspection.

---

## 4. Use Case 1: Outbound Quantum-Safe Cipher Translation (SSL Forward Proxy)

### 4.1 Objective & Business Value
Internal legacy clients, scripts, and IoT appliances rely on older cryptographic libraries (e.g., OpenSSL 3.0.x or legacy OS stacks) that cannot negotiate PQC. By acting as an **Outbound Quantum-Safe Cipher Translation Proxy**, the NGFW accepts classical TLS from the internal host and transparently upgrades the outbound internet connection to quantum-resistant **`TLS 1.3 + X25519MLKEM768`**, protecting outbound data in transit from HNDL attacks.

### 4.2 NGFW Configuration Steps

1. **Configure Forward Trust & Forward Untrust Certificates:**
   * Navigate to **`Device > Certificate Management > Custom Certificates`** (or `Certificates` in earlier releases).
   * Click **`Generate`** to create `Lab-Forward-Trust-CA`:
     * **Common Name:** `ngfw-trust.lab.local`
     * **Certificate Authority:** Checked
     * **Algorithm:** `RSA` (`4096 bits`) or `ECDSA` (`384 bits` - CNSA 1.0 compliant), **Digest:** `sha384`.
     * Open the generated certificate and check **`Forward Trust Certificate`** (and `Trusted Root CA`).
   * Click **`Generate`** to create `Lab-Forward-Untrust-CA`:
     * **Common Name:** `ngfw-untrust.lab.local`
     * **Certificate Authority:** Checked
     * Open the generated certificate and check **`Forward Untrust Certificate`**.

2. **Create the Outbound PQC Decryption Profile:**
   * Navigate to **`Objects > Decryption > Decryption Profile`** and click **`Add`**.
   * **Name:** `Outbound-PQC-Translation-Profile`
   * **`SSL Forward Proxy` Tab:**
     * Check **`Block sessions with expired certificates`** and **`Block sessions with untrusted issuers`** (or check **`Bypass Server Certificate Verification`** in lab environments to avoid untrusted test-server certificate drops).
     * Check **`Block sessions with unsupported versions`** and **`Block sessions with unsupported cipher suites`**.
     * Check **`Automatically Fetch Intermediate Certificates`** (AIA fetching).
   * **`SSL Protocol Settings` Tab:**
     * **Min Version:** `TLSv1.2`
     * **Max Version:** `Max` (or `TLSv1.3`)
     * **Key Exchange Algorithms > Classical:** Keep `ECDHE`, `RSA`, `DHE` enabled.
     * **Key Exchange Algorithms > Post-quantum Cryptography (PQC):**
       * Check **`PQC-Standard`** (enables NIST `ML-KEM`).
       * Leave **`PQC-Experimental`** **UNCHECKED**.
     * **Preferred Session Settings:**
       * Check **`Post-Quantum SSL preferred for Server-side session`** (prioritizes `ML-KEM` on the NGFW-to-Internet leg).
       * Optionally check **`Post-Quantum SSL preferred for Client-side session`**.

3. **Create the Outbound Decryption Policy Rule:**
   * Navigate to **`Policies > Decryption`** and click **`Add`**.
   * **Name:** `Outbound-PQC-Forward-Proxy`
   * **Source:** NSI Dataplane Zone (`ethernet1/1` zone, Source Address `20.0.1.2` and `20.0.1.3` — or VPC CIDR `20.0.1.0/24`)
   * **Destination:** NSI Dataplane Zone (`ethernet1/1` zone, Destination Address `any` / external)
   * **Service:** `any` (or a custom Service Object covering TCP `443,6002-6061`)
   * **Options:**
     * **Action:** `Decrypt`
     * **Type:** `SSL Forward Proxy`
     * **Decryption Profile:** `Outbound-PQC-Translation-Profile`
   * **Log Settings:** Check **`Log Successful SSL Handshakes`** and **`Log Unsuccessful SSL Handshakes`**.
   * Click **`OK`** and **`Commit`**.

### 4.3 Verification & Proof of Value

1. **Test from Legacy Client (`20.0.1.2`) Using Classical `curl` (OpenSSL 3.0.22):**
   On the Debian VM, run the system `curl` (which has zero native PQC support) against Cloudflare's cryptographic trace endpoint:
   ```bash
   curl -sk https://cloudflare.com/cdn-cgi/trace | grep -E "tls=|kex="
   ```
   **Expected Output:**
   ```text
   tls=TLSv1.3
   kex=X25519MLKEM768
   ```
   *Proof:* Even though the Debian client only spoke classical `X25519` to the NGFW, Cloudflare confirms the incoming connection from the NGFW negotiated **`X25519MLKEM768`**.

2. **Verify in NGFW Decryption Logs (`Monitor > Logs > Decryption`):**
   * Enable the **Client** and **Server** TLS columns in the log viewer.
   * **Client TLS Version / Key Exchange:** `TLSv1.3` / Classical `X25519`
   * **Server TLS Version / Key Exchange:** `TLSv1.3` / **`X25519MLKEM768`**

---

## 5. Use Case 2: Inbound Quantum-Safe Cipher Translation (SSL Inbound Inspection)

### 5.1 Objective & Business Value
External users using modern browsers (Chrome 131+, Edge 131+, Firefox 132+, Safari on macOS 15+) already support `X25519MLKEM768` by default, while internal web servers often remain on legacy classical TLS stacks. Using **SSL Inbound Inspection with Quantum-Safe Cipher Translation**, the NGFW presents a PQC-capable TLS 1.3 endpoint to external users, decrypts and inspects inbound traffic for threats, and forwards it over classical TLS to the internal Debian Nginx server.

### 5.2 NGFW Configuration Steps

1. **Import the Internal Server Certificate & Private Key:**
   * Navigate to **`Device > Certificate Management > Custom Certificates`** and click **`Import`**.
   * **Certificate Name:** `Lab-Inbound-Nginx-Cert`
   * **File Format:** `PKCS12` (upload `/tmp/ngfw-inbound-cert.p12` from Section 3.1 and enter the passphrase).

2. **Create the Inbound PQC Decryption Profile:**
   * Navigate to **`Objects > Decryption > Decryption Profile`** and click **`Add`**.
   * **Name:** `Inbound-PQC-to-Classical-Profile`
   * **`SSL Inbound Inspection` Tab:**
     * Check **`Block sessions with unsupported versions`** and **`Block sessions with unsupported cipher suites`**.
   * **`SSL Protocol Settings` Tab:**
     * **Min Version:** `TLSv1.2`
     * **Max Version:** `TLSv1.3` (or `Max`)
     * **Key Exchange Algorithms > Classical:** Keep `ECDHE`, `RSA`, `DHE` enabled.
     * **Key Exchange Algorithms > Post-quantum Cryptography (PQC):** Check **`PQC-Standard`**.
     * **Preferred Session Settings:**
       * Check **`Post-Quantum SSL preferred for Client-side session`** (instructs the NGFW to negotiate `ML-KEM` with external clients).
       * Leave **`Post-Quantum SSL preferred for Server-side session`** **UNCHECKED**.

3. **Create the Inbound Decryption Policy Rule:**
   * Navigate to **`Policies > Decryption`** and click **`Add`**.
   * **Name:** `Inbound-PQC-Inspection`
   * **Source:** NSI Dataplane Zone (`ethernet1/1` zone, Source Address `any`)
   * **Destination:** NSI Dataplane Zone (`ethernet1/1` zone, Destination Address `20.0.1.2`)
   * **Service:** `service-https` (TCP `443`)
   * **Options:**
     * **Action:** `Decrypt`
     * **Type:** `SSL Inbound Inspection`
     * **Certificates:** `Lab-Inbound-Nginx-Cert`
     * **Decryption Profile:** `Inbound-PQC-to-Classical-Profile`
   * **Log Settings:** Check **`Log Successful SSL Handshakes`** and **`Log Unsuccessful SSL Handshakes`**.
   * Ensure the GCP NSI Intercept rule and NGFW Security Policy allow inbound TCP 443 to `20.0.1.2` (Note: no DNAT is needed on the NGFW itself since GCP NSI intercepts traffic transparently via GENEVE), then click **`Commit`**.
   * *(Troubleshooting Tip)*: If the server was previously cached as `TLS13_UNSUPPORTED` during initial setup, clear the cache from the NGFW CLI:
     ```text
     clear ssl-decrypt exclude-cache server 20.0.1.2:443 application ssl
     debug dataplane reset ssl-decrypt session-cache
     ```

### 5.3 Verification & Proof of Value

1. **External Browser Verification (Chrome / Edge):**
   * Browse to `https://<NGFW_Public_IP>`.
   * Open Developer Tools (`F12`) $\rightarrow$ **`Security`** tab $\rightarrow$ select the origin.
   * **Connection Details:** Displays **`Protocol: TLS 1.3`** and **`Key exchange: X25519MLKEM768`**.
2. **CLI Verification Using `pqc-check`:**
   ```bash
   ./pqc-check-v4-ips-linux-amd64 https://<NGFW_Public_IP>
   ```
   **Expected Output:**
   ```text
   Result             : CONNECTED
   TLS Version        : TLS 1.3
   Key Exchange Group : X25519MLKEM768 (0x11ec)
   PQC Active         : true
   ```
3. **Internal Legacy Server Verification (`20.0.1.2`):**
   Check `/var/log/nginx/tls_debug.log` on the Debian server:
   ```bash
   sudo tail -n 5 /var/log/nginx/tls_debug.log
   ```
   *Proof:* The backend log confirms a classical TLS handshake (no PQC awareness required on the backend server), while the NGFW Decryption Log shows **`Client: X25519MLKEM768`** translated to **`Server: Classical ECDHE`** and global counter `show counter global name ssl_pqc_session_cnt` increments.

---

## 6. Use Case 3: Detecting & Blocking Unsanctioned / Experimental Open-Source PQC Evasion

### 6.1 Objective & Business Value
Threat actors or red teams can compile open-source PQC toolkits (e.g., OpenQuantumSafe `FrodoKEM`, `BIKE`, `HQC`) to encrypt outbound command-and-control (C2) channels, hoping the firewall cannot decrypt the traffic and will let it pass uninspected. Palo Alto Networks NGFW neutralizes this threat across two layers:
* **Layer 1 (Decrypted Traffic via SSL Forward Proxy):** Strips unauthorized PQC groups from `ClientHello` to force classical/standard-PQC decryption, or **immediately drops the session** if the client strictly refuses fallback (`--experimental-pqc-only`).
* **Layer 2 (Undecrypted / `No-Decrypt` Traffic via Vulnerability Protection IPS):** Uses ThreatVault signatures (introduced in Content 8692+, Threat IDs `93487`–`93506`) to detect and reset unsanctioned PQC handshakes in cleartext TLS handshake extensions.

### 6.2 NGFW Configuration Steps

#### Path A: Blocking via Decryption Profile (Primary Enforcement on `Decrypt` Rules)
This is already configured in **Use Case 1 (`Outbound-PQC-Translation-Profile`)**:
* Under **`SSL Protocol Settings > Post-quantum Cryptography (PQC)`**, **`PQC-Standard`** is checked, while **`PQC-Experimental`** (`FrodoKEM`, `BIKE`, `HQC`) is **UNCHECKED**.
* Under **`SSL Forward Proxy`**, **`Block sessions with unsupported cipher suites`** is **CHECKED**.
* The Decryption Policy rule (`Outbound-PQC-Forward-Proxy`) covers destination ports `443` and OQS test ports `6002-6061` (via `Service: any` or custom service object).

#### Path B: Visibility & Blocking on `No-Decrypt` Traffic (IPS Signatures + Decryption Logs)
For traffic matching a `No-Decrypt` rule:
1. **Enable Handshake Logging on `No-Decrypt` Rules:**
   * In **`Policies > Decryption`**, open the `No-Decrypt` rule and under **`Log Settings`**, check **`Log Successful SSL Handshakes`** and **`Log Unsuccessful SSL Handshakes`**.
2. **Enable PQC Signatures in Vulnerability Protection Profile:**
   * Navigate to **`Objects > Security Profiles > Vulnerability Protection`** and edit your outbound profile.
   * **`Rules` Tab:** Ensure a rule covers **`Severity: informational`** and **`low`** (since PQC detection signatures carry `informational` severity).
   * **`Exceptions` Tab:** Check **`Show all signatures`** at the bottom and search for **`quantum`**.
   * Check **`ENABLE`** on all 20 signatures (Threat IDs `93487` through `93506`, covering pure and hybrid `BIKE`, `FrodoKEM`, `HQC`, `Kyber`, `Dilithium`, `Falcon`, `SPHINCS+`) and set **`ACTION`** to **`reset-both`** (or `alert` for hunting).
   * Attach this Vulnerability Protection Profile to your outbound **`Policies > Security`** rule and click **`Commit`**.

### 6.3 Verification & Proof of Value

Run the following three comparative tests from the compromised Linux host (**Host 2: `20.0.1.3`**) against the public OpenQuantumSafe interoperability test server (`test.openquantumsafe.org`) simulating an external C2 server:

#### Step 1: Baseline Proof — Direct Connection Without NGFW Decryption Block (`No-Decrypt`)
When the traffic is not blocked by Decryption Policy, run `pqc-check` in `--experimental-pqc-only` mode against live OQS experimental ports (`6017` for pure `frodo640aes`, or `6043` for hybrid `x25519_frodo640aes`):
```bash
./pqc-check-v4-ips-linux-amd64 --experimental-pqc-only https://test.openquantumsafe.org:6017
./pqc-check-v4-ips-linux-amd64 --experimental-pqc-only https://test.openquantumsafe.org:6043
```
**Baseline Output (Without Decryption Block):**
```text
Mode               : EXPERIMENTAL OPEN-SOURCE PQC ONLY (FrodoKEM / BIKE / HQC - no classical or ML-KEM fallback)
Target             : https://test.openquantumsafe.org:6017 (test.openquantumsafe.org:6017)
Result             : CONNECTED (Server accepted Experimental PQC handshake!)
TLS Version        : TLS 1.3
Negotiated Group   : frodo640aes (0xfe23)
Experimental PQC   : true
```

#### Step 2: Active Prevention — NGFW Outbound Decryption Policy Active (`PQC-Experimental` Disabled)
With the **`Outbound-PQC-Forward-Proxy`** (`Action: Decrypt`) rule enabled covering ports `6002-6061`, re-run the exact same experimental PQC evasion command:
```bash
./pqc-check-v4-ips-linux-amd64 --experimental-pqc-only https://test.openquantumsafe.org:6017
./pqc-check-v4-ips-linux-amd64 --experimental-pqc-only https://test.openquantumsafe.org:6043
```
**Expected Output (Blocked by NGFW):**
```text
Mode               : EXPERIMENTAL OPEN-SOURCE PQC ONLY (FrodoKEM / BIKE / HQC - no classical or ML-KEM fallback)
Target             : https://test.openquantumsafe.org:6043 (test.openquantumsafe.org:6043)
Result             : BLOCKED BY TLS ALERT / DROPPED BY FIREWALL
```
* **NGFW Decryption Log (`Monitor > Logs > Decryption`):**
  * **Decryption Status:** `Failed` / `Blocked`
  * **Error:** `Client only supports Post-Quantum algorithms` / `Unsupported cipher`

#### Step 3: Side-by-Side Comparison with Sanctioned NIST Standard PQC (`ML-KEM`)
From the same internal host, connect to the OQS standard `ML-KEM` port (`6006`) or Cloudflare (`443`):
```bash
./pqc-check-v4-ips-linux-amd64 https://test.openquantumsafe.org:6006
```
**Expected Output:**
```text
Result             : CONNECTED
HTTP Status        : 200 OK
TLS Version        : TLS 1.3
Key Exchange Group : X25519MLKEM768 (0x11ec)
PQC Active         : true
```
*Proof:* The NGFW selectively permits, decrypts, and inspects sanctioned NIST `PQC-Standard` (`ML-KEM`) traffic while blocking unsanctioned experimental open-source PQC (`FrodoKEM` / `BIKE` / `HQC`) evasion attempts.

---

## 7. Quick Reference: NGFW CLI Verification & Troubleshooting Commands

| Task | PAN-OS CLI Command |
| :--- | :--- |
| **Verify total PQC TLS sessions processed** | `show counter global name ssl_pqc_session_cnt` |
| **View SSL Decryption Exclusion Cache** | `show system setting ssl-decrypt exclude-cache` |
| **Clear a server from SSL Exclusion Cache** | `clear ssl-decrypt exclude-cache server <IP:Port> application ssl` |
| **Reset Dataplane SSL Session Cache** | `debug dataplane reset ssl-decrypt session-cache` |
| **Monitor Dataplane CPU utilization** | `show running resource-monitor second last 60` |
| **Inspect Decryption Logs via CLI** | `show log decryption direction equal backward` |
