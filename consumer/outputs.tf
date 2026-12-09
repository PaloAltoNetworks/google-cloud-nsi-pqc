output "SET_ENV_VARS" {
  value = <<EOF

export CONSUMER_PROJECT=${var.project_id}
export CONSUMER_VPC=${data.google_compute_network.customer.name}
export REGION=${var.region}
export ENDPOINT_GROUP=${google_network_security_intercept_endpoint_group.main.id}
export FIREWALL_POLICY=${google_compute_network_firewall_policy.main.name}

EOF
}

output "endpoint_group" {
  description = "Intercept endpoint group (consumer side of NSI)."
  value       = google_network_security_intercept_endpoint_group.main.id
}

output "endpoint_group_association" {
  description = "Endpoint group association with the customer VPC."
  value       = google_network_security_intercept_endpoint_group_association.main.id
}

output "firewall_policy" {
  description = "Global network firewall policy that intercepts the customer VPC traffic."
  value       = google_compute_network_firewall_policy.main.name
}
