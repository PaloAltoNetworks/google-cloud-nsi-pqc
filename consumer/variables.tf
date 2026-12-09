variable "project_id" {
  description = "The EXISTING consumer (customer) project ID - the project that holds the pre-created customer VPC. ../deploy.sh uses the current gcloud project."
  type        = string
}

variable "region" {
  description = "The region of the customer VPC subnet (must match the producer region)."
  default     = "us-west1"
  type        = string
}

variable "prefix" {
  description = "A string to prepend to each created resource."
  type        = string
  default     = "pqc"
}

variable "consumer_vpc_name" {
  description = "Name of the EXISTING customer VPC created by the lab platform (../lab-setup)."
  type        = string
  default     = "customer-vpc"
}

variable "intercept_ingress_ranges" {
  description = "Source ranges whose inbound traffic is intercepted to the firewall."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "intercept_egress_ranges" {
  description = "Destination ranges whose outbound traffic is intercepted to the firewall."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "producer_project_id" {
  description = "Project ID of the producer environment. Only used when deployment_group is empty."
  type        = string
  default     = ""
}

variable "deployment_group_id" {
  description = "Deployment group ID in the producer project (including its prefix). Only used when deployment_group is empty."
  type        = string
  default     = "pqc-deployment-group"
}

variable "deployment_group" {
  description = "Full resource path of the producer's intercept deployment group, e.g. projects/<producer-project>/locations/global/interceptDeploymentGroups/<name> ($DEPLOYMENT_GROUP from the producer output). ../deploy.sh sets it via TF_VAR_deployment_group."
  type        = string
  default     = ""
  validation {
    condition     = var.deployment_group == "" || can(regex("^projects/[^/]+/locations/global/interceptDeploymentGroups/[^/]+$", var.deployment_group))
    error_message = "deployment_group must look like projects/<project>/locations/global/interceptDeploymentGroups/<name> (the PQC lab uses in-line / intercept mode)."
  }
}
