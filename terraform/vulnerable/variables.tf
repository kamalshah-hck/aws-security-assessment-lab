variable "region" {
  description = "AWS region for the lab (us-east-1 keeps free-tier rates standard)"
  type        = string
  default     = "us-east-1"
}

variable "alert_email" {
  description = "Email for the $5 budget alarm"
  type        = string
  default     = "kamalshah.cys@gmail.com"
}

variable "db_password" {
  description = "Dummy lab RDS password. Supply via TF_VAR_db_password env var; never commit a real value."
  type        = string
  sensitive   = true
}
