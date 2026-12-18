variable "region" {
  description = "AWS region for the lab (us-east-1 keeps free-tier rates standard)"
  type        = string
  default     = "us-east-1"
}

variable "alert_email" {
  description = "Email for the $5 budget alarm and SNS security alerts"
  type        = string
  default     = "kamalshah.cys@gmail.com"
}

variable "db_password" {
  description = "Dummy lab RDS password. Supply via TF_VAR_db_password env var; never commit a real value."
  type        = string
  sensitive   = true
}

variable "admin_cidr" {
  description = "Operator public IP as /32 for SSH (FIX F-04). Supply via TF_VAR_admin_cidr, e.g. 203.0.113.10/32"
  type        = string
}
