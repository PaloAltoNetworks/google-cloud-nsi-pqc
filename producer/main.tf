# -------------------------------------------------------------------------------------
# Provider configuration
# -------------------------------------------------------------------------------------

terraform {
  required_version = "> 1.5, < 2.0"
  required_providers {
    google = {
      source = "hashicorp/google"
      # >= 6.18 is required for network_pass_through_lb_traffic_policy / zonal_affinity
      # on google_compute_region_backend_service (zonal affinity support).
      version = ">= 6.18, < 8.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = ">= 6.18, < 8.0"
    }
    # Generates the SSL Forward Proxy CA chain (see certs.tf).
    tls = {
      source  = "hashicorp/tls"
      version = ">= 4.0, < 5.0"
    }
    # Stable rule UUIDs for bootstrap.xml (PAN-OS requires a uuid on every rule).
    random = {
      source  = "hashicorp/random"
      version = ">= 3.5, < 4.0"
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


# -------------------------------------------------------------------------------------
# Localized variables
# -------------------------------------------------------------------------------------

locals {
  prefix                      = var.prefix != null && var.prefix != "" ? "${var.prefix}-" : ""
  public_key_path             = var.public_key_path != null && var.public_key_path != "" ? var.public_key_path : "${path.module}/../keys/panw_admin.pub"
  ssh_public_key              = trimspace(file(local.public_key_path))
  create_monitoring_dashboard = true

  # Zones of var.region, sorted so the index (and therefore the IP) of each zone is stable.
  zones = sort(data.google_compute_zones.available.names)

  # Internal LB forwarding-rule IP per zone. The IPs are statically assigned (host offset
  # .11, .12, ...), so the same values are rendered into bootstrap.xml as firewall loopbacks
  # BEFORE the forwarding rules exist - the LB health check (HTTPS 443 on the forwarding-rule
  # IP) is answered by the loopback that carries the same address.
  lb_ips = { for i, z in local.zones : z => cidrhost(var.subnet_cidr_data, 11 + i) }

  # Gateway of the dataplane subnet (next hop of the firewall default route).
  data_gateway = cidrhost(var.subnet_cidr_data, 1)

  loopbacks = [for i, z in local.zones : {
    name = "loopback.${i + 1}"
    zone = z
    ip   = local.lb_ips[z]
    obj  = "gcp-lb-fwd-rule-${z}"
  }]

  # Rendered firewall configuration (bootstrap_files/bootstrap.xml.tpl). Certificates are
  # NOT part of it: PAN-OS only stores private keys encrypted when they are imported over
  # the API / web UI, so 02-configure-ngfw.sh imports them after the firewall is up.
  bootstrap_xml = templatefile("${path.module}/bootstrap_files/bootstrap.xml.tpl", {
    admin_password_hash = var.admin_password_hash
    ssh_public_key_b64  = base64encode(local.ssh_public_key)
    loopbacks           = local.loopbacks
    data_gateway        = local.data_gateway
    health_check_ranges = var.health_check_ranges
    customer_cidr       = var.customer_cidr
    web_server_ip       = var.web_server_ip
    compromised_host_ip = var.compromised_host_ip
    rule_uuids          = { for k, v in random_uuid.rule : k => v.result }
  })
}

// One stable UUID per security rule rendered into bootstrap.xml.
resource "random_uuid" "rule" {
  for_each = toset(["gcp-lb-check-allow", "data-allow"])
}


# -------------------------------------------------------------------------------------
# Create management and dataplane VPCs, subnets, and firewall rules.
# -------------------------------------------------------------------------------------

// Create management VPC
resource "google_compute_network" "mgmt" {
  name                    = "${local.prefix}mgmt"
  auto_create_subnetworks = false
}

// Create dataplane VPC
resource "google_compute_network" "data" {
  name                    = "${local.prefix}data"
  auto_create_subnetworks = false
}

// Create management subnet
resource "google_compute_subnetwork" "mgmt" {
  name          = "${local.prefix}${var.region}-mgmt"
  ip_cidr_range = var.subnet_cidr_mgmt
  region        = var.region
  network       = google_compute_network.mgmt.id
}

// Create dataplane subnet
resource "google_compute_subnetwork" "data" {
  name          = "${local.prefix}${var.region}-data"
  ip_cidr_range = var.subnet_cidr_data
  region        = var.region
  network       = google_compute_network.data.id

  lifecycle {
    # Forwarding rules use host .11 + zone index. Google Cloud reserves the last two
    # addresses of a subnet, so the last forwarding rule must stay below them
    # (a /28 only fits 3 zones: .14 is reserved).
    precondition {
      condition     = 11 + length(local.zones) <= pow(2, 32 - tonumber(split("/", var.subnet_cidr_data)[1])) - 2
      error_message = "subnet_cidr_data ${var.subnet_cidr_data} is too small for the ${length(local.zones)} zones of ${var.region}: forwarding rules need host .11 to .${10 + length(local.zones)}, and Google Cloud reserves the last two addresses. Use a /26 (default) or larger."
    }
  }
}

// Firewall rule to allow management access
resource "google_compute_firewall" "mgmt" {
  name          = "${local.prefix}mgmt"
  network       = google_compute_network.mgmt.name
  source_ranges = var.mgmt_allow_ips

  allow {
    protocol = "tcp"
    ports    = ["443", "22", "3978"]
  }
}

// Allow all traffic to firewall's dataplane VPC
resource "google_compute_firewall" "data" {
  name          = "${local.prefix}data"
  network       = google_compute_network.data.name
  source_ranges = ["0.0.0.0/0"]

  allow {
    protocol = "all"
    ports    = []
  }
}

# -------------------------------------------------------------------------------------
#  Create Cloud NAT for management VPC.
# -------------------------------------------------------------------------------------

// Create cloud router for cloud NAT.
resource "google_compute_router" "main" {
  name    = "${local.prefix}${var.region}mgmt-router"
  network = google_compute_network.mgmt.id
  region  = var.region
}

// Create cloud NAT for outbound internet access.
resource "google_compute_router_nat" "main" {
  name                               = "${local.prefix}mgmt-nat"
  router                             = google_compute_router.main.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "ALL_SUBNETWORKS_ALL_IP_RANGES"
}


# -------------------------------------------------------------------------------------
#  Create internal load balancer.
# -------------------------------------------------------------------------------------

// Create health check
resource "google_compute_region_health_check" "main" {
  name = "${local.prefix}panw-hc"
  https_health_check {
    port         = 443
    request_path = "/unauth/php/health.php"
  }
}

// Create backend service.
resource "google_compute_region_backend_service" "main" {
  provider      = google-beta
  name          = "${local.prefix}panw-lb"
  protocol      = "UDP"
  network       = google_compute_network.data.id
  health_checks = [google_compute_region_health_check.main.self_link]

  backend {
    group          = google_compute_region_instance_group_manager.main.instance_group
    balancing_mode = "CONNECTION"
  }

  # Zonal affinity keeps inspection traffic within the consumer's source zone.
  # Disabled when zonal_affinity_spillover = ZONAL_AFFINITY_DISABLED.
  dynamic "network_pass_through_lb_traffic_policy" {
    for_each = var.zonal_affinity_spillover == "ZONAL_AFFINITY_DISABLED" ? [] : [1]
    content {
      zonal_affinity {
        spillover       = var.zonal_affinity_spillover
        spillover_ratio = var.zonal_affinity_spillover == "ZONAL_AFFINITY_SPILL_CROSS_ZONE" ? var.zonal_affinity_spillover_ratio : null
      }
    }
  }
}

// Create a forwarding rule for each zone within var.region so each zone has a
// zone-local inspection path (required for zonal affinity to be effective).
resource "google_compute_forwarding_rule" "main" {
  for_each               = local.lb_ips
  name                   = "${local.prefix}panw-lb-rule-${each.key}"
  region                 = var.region
  load_balancing_scheme  = "INTERNAL"
  backend_service        = google_compute_region_backend_service.main.id
  ip_address             = each.value
  all_ports              = false
  ports                  = ["6081"]
  ip_protocol            = "UDP"
  network                = google_compute_network.data.id
  subnetwork             = google_compute_subnetwork.data.id
  is_mirroring_collector = var.mirroring_mode
}

# -------------------------------------------------------------------------------------
#  Create firewall service account, instance template, MIG, and autoscaler.
# -------------------------------------------------------------------------------------

// Retrieve zones within the region.
data "google_compute_zones" "available" {
  region = var.region
}

// Create service account for firewall
resource "google_service_account" "main" {
  account_id = "${local.prefix}panw-sa"
}

// Add roles to service account
resource "google_project_iam_member" "main" {
  for_each = var.roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.main.email}"
}

// Create bootstrap bucket download dynamic content to firewall
module "bootstrap" {
  source          = "PaloAltoNetworks/swfw-modules/google//modules/bootstrap"
  version         = "~> 2.0"
  location        = "US"
  service_account = google_service_account.main.email

  files = merge(
    { "${path.module}/bootstrap_files/init-cfg.txt" = "config/init-cfg.txt" },
    # BYOL only: upload the authcodes file when it exists and is not empty.
    fileexists("${path.module}/bootstrap_files/authcodes") && try(trimspace(file("${path.module}/bootstrap_files/authcodes")), "") != "" ?
    { "${path.module}/bootstrap_files/authcodes" = "license/authcodes" } : {}
  )
}

// Upload the rendered firewall configuration (loopbacks = LB forwarding-rule IPs,
// zones, logical router, security rules). It holds the admin password HASH only.
resource "google_storage_bucket_object" "bootstrap_xml" {
  name    = "config/bootstrap.xml"
  bucket  = module.bootstrap.bucket_name
  content = local.bootstrap_xml
}

// Create instance template for the firewall
resource "google_compute_instance_template" "main" {
  name_prefix      = "${local.prefix}panw-template"
  machine_type     = var.machine_type
  min_cpu_platform = "Intel Cascade Lake"
  tags             = ["panw-tutorial"]
  can_ip_forward   = true

  metadata = {
    vmseries-bootstrap-gce-storagebucket = module.bootstrap.bucket_name
    ssh-keys                             = "admin:${local.ssh_public_key}"
    # A changed bootstrap.xml produces a new template, so new firewalls boot with it.
    bootstrap-xml-md5 = md5(local.bootstrap_xml)
  }

  network_interface {
    subnetwork = google_compute_subnetwork.mgmt.id
    dynamic "access_config" {
      for_each = var.mgmt_public_ip ? [1] : []
      content {}
    }
  }

  network_interface {
    subnetwork = google_compute_subnetwork.data.id

  }

  disk {
    source_image = "https://www.googleapis.com/compute/v1/projects/paloaltonetworksgcp-public/global/images/${var.image_name}"
    disk_type    = "pd-ssd"
    auto_delete  = true
    boot         = true
  }

  lifecycle {
    create_before_destroy = true
  }

  service_account {
    email = google_service_account.main.email
    scopes = [
      "https://www.googleapis.com/auth/compute.readonly",
      "https://www.googleapis.com/auth/cloud.useraccounts.readonly",
      "https://www.googleapis.com/auth/devstorage.read_only",
      "https://www.googleapis.com/auth/logging.write",
      "https://www.googleapis.com/auth/monitoring.write",
    ]
  }

  depends_on = [
    module.bootstrap,
    google_storage_bucket_object.bootstrap_xml,
    google_compute_router_nat.main
  ]
}


// Create regional instance group
resource "google_compute_region_instance_group_manager" "main" {
  name                      = "${local.prefix}panw-mig"
  base_instance_name        = "${local.prefix}panw-firewall"
  distribution_policy_zones = local.zones

  version {
    instance_template = google_compute_instance_template.main.id
  }
}


// Configure autoscaling policy for instance group
resource "google_compute_region_autoscaler" "main" {
  name   = "${local.prefix}panw-autoscaler"
  target = google_compute_region_instance_group_manager.main.id

  autoscaling_policy {
    max_replicas    = var.max_firewalls
    min_replicas    = var.min_firewalls
    cooldown_period = 480
    dynamic "metric" {
      for_each = var.vmseries_metrics
      content {
        name   = metric.key
        type   = "GAUGE"
        target = metric.value.target
      }
    }
  }
}


# -------------------------------------------------------------------------------------
# Create custom monitoring dashboard for VM-Series utilization metrics.
# -------------------------------------------------------------------------------------

resource "google_monitoring_dashboard" "dashboard" {
  count          = (local.create_monitoring_dashboard ? 1 : 0)
  dashboard_json = templatefile("${path.root}/bootstrap_files/dashboard.json.tpl", { dashboard_name = "VM-Series Metrics" })

  lifecycle {
    ignore_changes = [
      dashboard_json
    ]
  }
}

# -------------------------------------------------------------------------------------
# Create NSI Deployment Group and Deployment
#
# One deployment is created per zone (keyed off the per-zone forwarding rules) so that
# each zone has a dedicated inspection path. The deployment group is global and
# aggregates every zonal deployment. The deployment group ID is kept constant
# ("${local.prefix}deployment-group") so the consumer's endpoint group reference does
# not need to change when switching between intercept and mirroring modes.
# -------------------------------------------------------------------------------------

# -------------------------------------------------------------------------------------
#  If mirroring_mode = false, create the intercept deployment group and per-zone
#  intercept deployments.
# -------------------------------------------------------------------------------------

resource "google_network_security_intercept_deployment_group" "main" {
  provider                      = google-beta
  count                         = var.mirroring_mode ? 0 : 1
  intercept_deployment_group_id = "${local.prefix}deployment-group"
  location                      = "global"
  network                       = google_compute_network.data.id
}

resource "google_network_security_intercept_deployment" "main" {
  provider                   = google-beta
  for_each                   = var.mirroring_mode ? {} : google_compute_forwarding_rule.main
  intercept_deployment_id    = "${local.prefix}deployment-${each.key}"
  location                   = each.key
  intercept_deployment_group = google_network_security_intercept_deployment_group.main[0].id
  forwarding_rule            = each.value.id
}

# -------------------------------------------------------------------------------------
#  If mirroring_mode = true, create the mirroring deployment group and per-zone
#  mirroring deployments instead.
# -------------------------------------------------------------------------------------

resource "google_network_security_mirroring_deployment_group" "main" {
  provider                      = google-beta
  count                         = var.mirroring_mode ? 1 : 0
  mirroring_deployment_group_id = "${local.prefix}deployment-group"
  location                      = "global"
  network                       = google_compute_network.data.id
}

resource "google_network_security_mirroring_deployment" "main" {
  provider                   = google-beta
  for_each                   = var.mirroring_mode ? google_compute_forwarding_rule.main : {}
  mirroring_deployment_id    = "${local.prefix}deployment-${each.key}"
  location                   = each.key
  mirroring_deployment_group = google_network_security_mirroring_deployment_group.main[0].id
  forwarding_rule            = each.value.id
}
