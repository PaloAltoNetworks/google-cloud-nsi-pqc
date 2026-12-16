# PQC lab - pre-created customer environment (run by the lab platform at lab start).
# Standard Terraform (.tf) version of the lab setup.
#   customer-vpc (20.0.1.0/24) + Cloud Router / Cloud NAT (static NAT IP)
#   Host 1  pqc-web-server        20.0.1.2  legacy nginx (classical TLS only), public IP
#   Host 2  pqc-compromised-host  20.0.1.3  compromised host, pqc-check pre-downloaded
# The VM startup scripts are downloaded from GitHub (metadata startup-script-url), so this
# configuration is self-contained. The repository must be PUBLIC when the VMs are created.
# Students later attach this VPC to the VM-Series with NSI (../../consumer). The firewall policy
# enforcement order is BEFORE_CLASSIC_FIREWALL, so the NSI intercept rules are evaluated
# before the classic VPC firewall rules below.
# Inputs: project_id and region (placeholders filled in by the lab platform, see
# terraform.tfvars). All other variables have defaults (variables.tf).
# KEEP IN SYNC with ../json/main.tf.json (same configuration in JSON syntax).

terraform {
  required_version = "> 1.5, < 2.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 6.18, < 8.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
  default_labels = {
    panw = "true"
    lab  = "pqc"
  }
}

locals {
  zone = var.zone != "" ? var.zone : format("%s-a", var.region)
}

resource "google_project_service" "compute" {
  project            = var.project_id
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

# --------------------------------------------------------------------------------------
# Network
# --------------------------------------------------------------------------------------

resource "google_compute_network" "customer" {
  name                                      = var.vpc_name
  auto_create_subnetworks                   = false
  network_firewall_policy_enforcement_order = "BEFORE_CLASSIC_FIREWALL"
  depends_on                                = [google_project_service.compute]
}

resource "google_compute_subnetwork" "customer" {
  name                     = "${var.vpc_name}-${var.region}"
  ip_cidr_range            = var.subnet_cidr
  region                   = var.region
  network                  = google_compute_network.customer.id
  private_ip_google_access = true
}

resource "google_compute_router" "customer" {
  name    = "${var.vpc_name}-router"
  region  = var.region
  network = google_compute_network.customer.id
}

# Static external IP of the customer VPC Cloud NAT. Module 4 allows the IPS test port from
# this address only.
resource "google_compute_address" "nat" {
  name       = "${var.vpc_name}-nat-ip"
  region     = var.region
  depends_on = [google_project_service.compute]
}

resource "google_compute_router_nat" "customer" {
  name                               = "${var.vpc_name}-nat"
  router                             = google_compute_router.customer.name
  region                             = var.region
  nat_ip_allocate_option             = "MANUAL_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
  nat_ips                            = [google_compute_address.nat.self_link]
}

# --------------------------------------------------------------------------------------
# VPC firewall rules
# --------------------------------------------------------------------------------------

# SSH through Identity-Aware Proxy (gcloud compute ssh --tunnel-through-iap).
resource "google_compute_firewall" "iap_ssh" {
  name          = "${var.vpc_name}-allow-iap-ssh"
  network       = google_compute_network.customer.name
  source_ranges = ["35.235.240.0/20"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# Inbound HTTP/HTTPS to the legacy web server (Use Case 2). Intercepted by NSI once the
# consumer firewall policy exists (evaluated first).
resource "google_compute_firewall" "web" {
  name          = "${var.vpc_name}-allow-web"
  network       = google_compute_network.customer.name
  source_ranges = var.web_allow_ips
  target_tags   = ["pqc-web-server"]

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }
}

# Intra-VPC traffic.
resource "google_compute_firewall" "internal" {
  name          = "${var.vpc_name}-allow-internal"
  network       = google_compute_network.customer.name
  source_ranges = [var.subnet_cidr]

  allow {
    protocol = "all"
  }
}

# Module 4 (Use Case 3): the compromised host reaches the experimental PQC C2 simulator on
# the web server public IP through Cloud NAT. Intercepted by NSI first (the network firewall
# policy is evaluated before the classic VPC rules).
resource "google_compute_firewall" "ips_test" {
  name          = "${var.vpc_name}-allow-ips-test"
  network       = google_compute_network.customer.name
  source_ranges = ["${google_compute_address.nat.address}/32"]
  target_tags   = ["pqc-web-server"]

  allow {
    protocol = "tcp"
    ports    = [var.ips_test_port]
  }
}

# --------------------------------------------------------------------------------------
# Lab VMs
# --------------------------------------------------------------------------------------

# Host 1 - legacy Debian web server (nginx, classical TLS only). Public IP: external browsers
# reach it through NSI (Use Case 2).
resource "google_compute_instance" "web" {
  name                      = "pqc-web-server"
  machine_type              = var.machine_type
  zone                      = local.zone
  tags                      = ["pqc-web-server"]
  allow_stopping_for_update = true

  boot_disk {
    initialize_params {
      image = var.image
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.customer.id
    network_ip = var.web_server_ip
    access_config {}
  }

  metadata = {
    enable-oslogin     = "TRUE"
    pqc-check-url      = var.pqc_check_url
    startup-script-url = var.web_server_startup_script_url
  }

  service_account {
    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot = true
  }

  depends_on = [google_compute_router_nat.customer]
}

# Host 2 - compromised Debian host (pqc-check pre-downloaded). No public IP: egress through
# Cloud NAT (intercepted by NSI).
resource "google_compute_instance" "compromised" {
  name                      = "pqc-compromised-host"
  machine_type              = var.machine_type
  zone                      = local.zone
  tags                      = ["pqc-compromised-host"]
  allow_stopping_for_update = true

  boot_disk {
    initialize_params {
      image = var.image
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.customer.id
    network_ip = var.compromised_host_ip
  }

  metadata = {
    enable-oslogin     = "TRUE"
    pqc-check-url      = var.pqc_check_url
    startup-script-url = var.compromised_host_startup_script_url
  }

  service_account {
    scopes = ["https://www.googleapis.com/auth/cloud-platform"]
  }

  shielded_instance_config {
    enable_secure_boot = true
  }

  depends_on = [google_compute_router_nat.customer]
}

