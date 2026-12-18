output "app_public_ip" {
  description = "Placeholder app URL host"
  value       = aws_instance.app.public_ip
}

output "app_bucket" {
  description = "Remediated private S3 bucket name"
  value       = aws_s3_bucket.app_assets.id
}

output "rds_endpoint" {
  description = "Remediated private RDS endpoint"
  value       = aws_db_instance.lab.endpoint
}

output "app_user" {
  description = "IAM user after least-privilege remediation"
  value       = aws_iam_user.app_user.name
}
