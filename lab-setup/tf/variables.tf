variable "project_id" {
  description = "Customer (consumer) project ID provided by the lab platform."
  type        = string
  default     = "GET-SUBSCRIPTION-FRIENDLY-NAME"
}

variable "region" {
  description = "Region of the customer VPC (provided by the lab platform). The producer (VM-Series) must be deployed to the same region."
  type        = string
  default     = "GET-DEPLOYMENT-REGION"
}

variable "zone" {
  description = "Zone of the two lab VMs (default: <region>-a)."
  type        = string
  default     = ""
}

variable "vpc_name" {
  description = "Name of the customer VPC (the consumer plan looks it up by this name)."
  type        = string
  default     = "customer-vpc"
}

variable "subnet_cidr" {
  description = "Customer VPC subnet."
  type        = string
  default     = "20.0.1.0/24"
}

variable "web_server_ip" {
  description = "Static internal IP of Host 1 (legacy nginx web server)."
  type        = string
  default     = "20.0.1.2"
}

variable "compromised_host_ip" {
  description = "Static internal IP of Host 2 (compromised host)."
  type        = string
  default     = "20.0.1.3"
}

variable "web_allow_ips" {
  description = "Source ranges allowed to reach the web server on TCP 80/443 (Use Case 2 test clients)."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "machine_type" {
  description = "Machine type of the lab VMs."
  type        = string
  default     = "e2-small"
}

variable "image" {
  description = "Boot image of the lab VMs (Debian 12 ships OpenSSL 3.0.x - no native PQC)."
  type        = string
  default     = "debian-cloud/debian-12"
}

variable "pqc_check_url" {
  description = "Download URL of the pqc-check tool (must be publicly reachable when the VMs boot)."
  type        = string
  default     = "https://raw.githubusercontent.com/PaloAltoNetworks/google-cloud-nsi-pqc/main/hosts-scripts/pqc-check-v4-ips-linux-amd64"
}

variable "web_server_startup_script_url" {
  description = "Startup script of Host 1, fetched by the guest agent at every boot (metadata startup-script-url)."
  type        = string
  default     = "https://raw.githubusercontent.com/PaloAltoNetworks/google-cloud-nsi-pqc/main/hosts-scripts/web-server-startup.sh"
}

variable "compromised_host_startup_script_url" {
  description = "Startup script of Host 2, fetched by the guest agent at every boot (metadata startup-script-url)."
  type        = string
  default     = "https://raw.githubusercontent.com/PaloAltoNetworks/google-cloud-nsi-pqc/main/hosts-scripts/compromised-host-startup.sh"
}

variable "ips_test_port" {
  description = "TCP port of the experimental PQC C2 simulator (pqc-check --ips-test-server) that students start on the web server in Module 4."
  type        = number
  default     = 8443
}
