# -------------------------------------------------------------------------------------
# SSL Forward Proxy certificates (PQC lab).
#
#   decrypt-root-ca        self-signed root CA - the ONLY certificate the lab VMs trust
#                          (03-trust-ca.sh). Imported on the firewall without its key, as a
#                          Trusted Root CA.
#   ngfw-forward-trust     intermediate CA signed by the root. The firewall signs the
#                          impersonated server certificates with it (Forward Trust).
#   ngfw-forward-untrust   separate self-signed CA, NOT trusted by the VMs. Used when the
#                          real server certificate is untrusted (Forward Untrust), so the
#                          client still sees an error.
#
# The certificates are NOT rendered into bootstrap.xml: a plain-text PEM key in bootstrap
# makes every commit fail ("failed to load: can't get key"). 02-configure-ngfw.sh imports
# them through the XML API after the firewall is up, so PAN-OS stores the keys encrypted
# with its master key.
#
# NOTE: the private keys live in the Terraform state (Cloud Shell home directory). This is
# acceptable for a lab - never reuse these CAs in production.
# -------------------------------------------------------------------------------------

// Root CA
resource "tls_private_key" "root_ca" {
  algorithm = "RSA"
  rsa_bits  = 4096
}

resource "tls_self_signed_cert" "root_ca" {
  private_key_pem       = tls_private_key.root_ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = var.decrypt_ca_validity_hours

  subject {
    common_name  = "${var.decrypt_ca_common_name} Root CA"
    organization = "Palo Alto Networks PQC Lab"
  }

  allowed_uses = ["cert_signing", "crl_signing", "digital_signature"]
}

// Forward Trust (intermediate CA, signed by the root)
resource "tls_private_key" "forward_trust" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "forward_trust" {
  private_key_pem = tls_private_key.forward_trust.private_key_pem

  subject {
    common_name  = "${var.decrypt_ca_common_name} Forward Trust CA"
    organization = "Palo Alto Networks PQC Lab"
  }
}

resource "tls_locally_signed_cert" "forward_trust" {
  cert_request_pem      = tls_cert_request.forward_trust.cert_request_pem
  ca_private_key_pem    = tls_private_key.root_ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.root_ca.cert_pem
  is_ca_certificate     = true
  validity_period_hours = var.decrypt_ca_validity_hours

  allowed_uses = ["cert_signing", "crl_signing", "digital_signature"]
}

// Forward Untrust (self-signed, deliberately not trusted by the workloads)
resource "tls_private_key" "forward_untrust" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "forward_untrust" {
  private_key_pem       = tls_private_key.forward_untrust.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = var.decrypt_ca_validity_hours

  subject {
    common_name  = "${var.decrypt_ca_common_name} Forward UNTRUSTED CA"
    organization = "Palo Alto Networks PQC Lab"
  }

  allowed_uses = ["cert_signing", "crl_signing", "digital_signature"]
}
