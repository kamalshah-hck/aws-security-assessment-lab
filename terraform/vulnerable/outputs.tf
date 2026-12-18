output "app_public_ip" {
  description = "Placeholder app URL host"
  value       = aws_instance.app.public_ip
}

output "app_bucket" {
  description = "Seeded public S3 bucket name"
  value       = aws_s3_bucket.app_assets.id
}

output "rds_endpoint" {
  description = "Seeded publicly-accessible RDS endpoint"
  value       = aws_db_instance.lab.endpoint
}

output "app_user" {
  description = "IAM user carrying seeded findings F-02/F-03/F-11"
  value       = aws_iam_user.app_user.name
}
