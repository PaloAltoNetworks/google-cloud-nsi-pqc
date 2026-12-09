output "ENVIRONMENT_VARIABLES" {
  value = <<EOT

export PRODUCER_PROJECT=${var.project_id}
export DATA_VPC=${google_compute_network.data.name}
export DATA_SUBNET=${google_compute_subnetwork.data.name}
export REGION=${var.region}
export ZONE=${data.google_compute_zones.available.names[0]}
export BACKEND_SERVICE=${google_compute_region_backend_service.main.self_link}
export DEPLOYMENT_GROUP=${var.mirroring_mode ? google_network_security_mirroring_deployment_group.main[0].id : google_network_security_intercept_deployment_group.main[0].id}

export TF_VAR_producer_project_id="$PRODUCER_PROJECT"
export TF_VAR_deployment_group="$DEPLOYMENT_GROUP"
export TF_VAR_region="$REGION"
EOT

}

# Read by 01-verify-lab.sh / 02-configure-ngfw.sh.
output "forwarding_rule_ips" {
  description = "Internal LB forwarding-rule IP per zone (= firewall loopback IPs)."
  value       = { for z, r in google_compute_forwarding_rule.main : z => r.ip_address }
}

output "ngfw_loopbacks" {
  description = "Loopback IP per zone rendered into bootstrap.xml."
  value       = local.lb_ips
}

output "ngfw_bootstrap" {
  description = "Bootstrap / load balancer details used by the lab scripts."
  value = {
    project         = var.project_id
    region          = var.region
    prefix          = local.prefix
    bucket          = module.bootstrap.bucket_name
    object          = google_storage_bucket_object.bootstrap_xml.name
    data_gateway    = local.data_gateway
    backend_service = google_compute_region_backend_service.main.name
    instance_group  = google_compute_region_instance_group_manager.main.name
    mode            = var.mirroring_mode ? "mirroring" : "intercept"
  }
}

output "root_ca_pem" {
  description = "Decryption root CA certificate (public). Installed on the lab VMs by 03-trust-ca.sh."
  value       = tls_self_signed_cert.root_ca.cert_pem
}

output "decryption_bundle" {
  description = "SSL Forward Proxy certificates + keys, imported on the firewalls by 02-configure-ngfw.sh."
  sensitive   = true
  value = {
    root_ca_pem              = tls_self_signed_cert.root_ca.cert_pem
    forward_trust_cert_pem   = tls_locally_signed_cert.forward_trust.cert_pem
    forward_trust_key_pem    = tls_private_key.forward_trust.private_key_pem
    forward_untrust_cert_pem = tls_self_signed_cert.forward_untrust.cert_pem
    forward_untrust_key_pem  = tls_private_key.forward_untrust.private_key_pem
  }
}
