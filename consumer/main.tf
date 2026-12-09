# -------------------------------------------------------------------------------------
# PQC lab - NSI consumer.
#
# The customer VPC and its two Debian VMs are pre-created by the lab platform
# (../lab-setup). This plan creates NO compute resources - only the NSI interception
# resources that connect the EXISTING customer VPC to the producer's deployment group:
#
#   intercept endpoint group  ->  producer intercept deployment group
#   endpoint group association (customer VPC)
#   security profile (CUSTOM_INTERCEPT) + security profile group
#   global network firewall policy (+ association with the customer VPC):
#     prio  9  allow    IAP TCP 22 (SSH / 03-trust-ca.sh, not intercepted)
#     prio 10  INGRESS  apply_security_profile_group  (inbound,  Use Case 2)
#     prio 11  EGRESS   apply_security_profile_group  (outbound, Use Cases 1 + 3)
# -------------------------------------------------------------------------------------

terraform {
  required_version = "> 1.5, < 2.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.18, < 8.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.18, < 8.0"
    }
  }
}

provider "google" {
  project               = var.project_id
  region                = var.region
  billing_project       = var.project_id
  user_project_override = true

  default_labels = {
    panw = "true"
  }
}

provider "google-beta" {
  project               = var.project_id
  region                = var.region
  billing_project       = var.project_id
  user_project_override = true

  default_labels = {
    panw = "true"
  }
}

locals {
  prefix           = var.prefix != null && var.prefix != "" ? "${var.prefix}-" : ""
  producer_project = var.producer_project_id != "" ? var.producer_project_id : var.project_id

  # Prefer the full deployment group path exported by the producer ($DEPLOYMENT_GROUP via
  # TF_VAR_deployment_group). Otherwise, reconstruct it from the individual variables.
  intercept_deployment_group = var.deployment_group != "" ? var.deployment_group : "projects/${local.producer_project}/locations/global/interceptDeploymentGroups/${var.deployment_group_id}"
}

# -------------------------------------------------------------------------------------
# Existing customer VPC (created by ../lab-setup).
# -------------------------------------------------------------------------------------

data "google_compute_network" "customer" {
  name    = var.consumer_vpc_name
  project = var.project_id
}

# -------------------------------------------------------------------------------------
# NSI consumer resources.
# -------------------------------------------------------------------------------------

resource "google_network_security_intercept_endpoint_group" "main" {
  provider                    = google-beta
  intercept_endpoint_group_id = "${local.prefix}epg"
  location                    = "global"
  intercept_deployment_group  = local.intercept_deployment_group
  description                 = "PQC lab - connects to the producer VM-Series deployment group"
}

resource "google_network_security_intercept_endpoint_group_association" "main" {
  provider                                = google-beta
  intercept_endpoint_group_association_id = "${local.prefix}epg-assoc"
  location                                = "global"
  network                                 = data.google_compute_network.customer.id
  intercept_endpoint_group                = google_network_security_intercept_endpoint_group.main.id
}

resource "google_network_security_security_profile" "main" {
  provider    = google-beta
  name        = "${local.prefix}sp"
  type        = "CUSTOM_INTERCEPT"
  parent      = "projects/${var.project_id}"
  location    = "global"
  description = "PQC lab - NSI intercept security profile"

  custom_intercept_profile {
    intercept_endpoint_group = google_network_security_intercept_endpoint_group.main.id
  }
}

resource "google_network_security_security_profile_group" "main" {
  provider                 = google-beta
  name                     = "${local.prefix}spg"
  parent                   = "projects/${var.project_id}"
  location                 = "global"
  description              = "PQC lab - NSI intercept security profile group"
  custom_intercept_profile = google_network_security_security_profile.main.id
}

resource "google_compute_network_firewall_policy" "main" {
  name        = "${local.prefix}consumer-policy"
  description = "PQC lab - intercept customer VPC traffic to the VM-Series (NSI)"
}

resource "google_compute_network_firewall_policy_association" "main" {
  name              = "${local.prefix}consumer-policy-assoc"
  attachment_target = data.google_compute_network.customer.id
  firewall_policy   = google_compute_network_firewall_policy.main.id

  # Intercept rules only take effect once the endpoint group association exists.
  depends_on = [google_network_security_intercept_endpoint_group_association.main]
}

// SSH through Identity-Aware Proxy is not intercepted (lab administration, 03-trust-ca.sh).
resource "google_compute_network_firewall_policy_rule" "iap" {
  firewall_policy = google_compute_network_firewall_policy.main.name
  priority        = 9
  action          = "allow"
  direction       = "INGRESS"
  description     = "Allow IAP SSH without inspection"
  match {
    src_ip_ranges = ["35.235.240.0/20"]
    layer4_configs {
      ip_protocol = "tcp"
      ports       = ["22"]
    }
  }
}

resource "google_compute_network_firewall_policy_rule" "ingress" {
  firewall_policy        = google_compute_network_firewall_policy.main.name
  priority               = 10
  action                 = "apply_security_profile_group"
  direction              = "INGRESS"
  description            = "Intercept inbound traffic (Use Case 2 - SSL Inbound Inspection)"
  security_profile_group = google_network_security_security_profile_group.main.id
  match {
    src_ip_ranges = var.intercept_ingress_ranges
    layer4_configs {
      ip_protocol = "all"
    }
  }
}

resource "google_compute_network_firewall_policy_rule" "egress" {
  firewall_policy        = google_compute_network_firewall_policy.main.name
  priority               = 11
  action                 = "apply_security_profile_group"
  direction              = "EGRESS"
  description            = "Intercept outbound traffic (Use Cases 1 + 3 - SSL Forward Proxy / experimental PQC)"
  security_profile_group = google_network_security_security_profile_group.main.id
  match {
    dest_ip_ranges = var.intercept_egress_ranges
    layer4_configs {
      ip_protocol = "all"
    }
  }
}

