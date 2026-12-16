output "customer_project" {
  value = var.project_id
}

output "customer_vpc" {
  value = google_compute_network.customer.name
}

output "region" {
  value = var.region
}

output "web_server" {
  description = "Host 1 - legacy nginx web server."
  value = {
    name        = google_compute_instance.web.name
    zone        = google_compute_instance.web.zone
    internal_ip = google_compute_instance.web.network_interface[0].network_ip
    public_ip   = google_compute_instance.web.network_interface[0].access_config[0].nat_ip
  }
}

output "compromised_host" {
  description = "Host 2 - compromised host."
  value = {
    name        = google_compute_instance.compromised.name
    zone        = google_compute_instance.compromised.zone
    internal_ip = google_compute_instance.compromised.network_interface[0].network_ip
  }
}

output "nat_ip" {
  description = "Cloud NAT IP of the customer VPC (source address of the hosts' outbound traffic)."
  value       = google_compute_address.nat.address
}
