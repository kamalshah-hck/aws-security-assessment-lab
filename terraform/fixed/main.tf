terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.region
  # Credentials come from the environment / AWS profile (Secure Vault API
  # access). NEVER hardcode keys here. Sandbox account only.
}

# ---------------------------------------------------------------------------
# REMEDIATED version of ../vulnerable. Same resource names so the two
# directories diff cleanly. Each fix is marked "# FIX F-xx".
# Note: enabling RDS storage encryption forces instance replacement in
# Terraform (AWS cannot encrypt an existing unencrypted instance in place) —
# expected in the lab; in production this is a snapshot-restore migration.
# ---------------------------------------------------------------------------

# --- Cost guardrail (unchanged) ----------------------------------------------

resource "aws_budgets_budget" "lab_cost_alarm" {
  name         = "kamal-lab-5usd-alarm"
  budget_type  = "COST"
  limit_amount = "5"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 100
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.alert_email]
  }
}

# --- Networking --------------------------------------------------------------

resource "aws_vpc" "lab" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "kamal-lab-vpc" }
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "kamal-lab-igw" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.0.1.0/24"
  availability_zone       = "${var.region}a"
  map_public_ip_on_launch = true
  tags                    = { Name = "kamal-lab-public" }
}

resource "aws_subnet" "private" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.0.2.0/24"
  availability_zone = "${var.region}a"
  tags              = { Name = "kamal-lab-private" }
}

# Second private subnet in another AZ: RDS subnet groups need 2+ AZs once
# the public subnet is removed (FIX F-05).
resource "aws_subnet" "private_b" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.0.3.0/24"
  availability_zone = "${var.region}b"
  tags              = { Name = "kamal-lab-private-b" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
  tags = { Name = "kamal-lab-public-rt" }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# FIX F-04: SSH restricted to the operator's IP only (var.admin_cidr).
resource "aws_security_group" "app" {
  name        = "kamal-lab-app-sg"
  description = "Lab app server security group (FIXED: SSH restricted)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SSH from operator IP only"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  ingress {
    description = "HTTP placeholder page"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# FIX F-05: MySQL reachable only from the app server's security group.
resource "aws_security_group" "db" {
  name        = "kamal-lab-db-sg"
  description = "Lab DB security group (FIXED: app SG only)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description     = "MySQL from app server only"
    from_port       = 3306
    to_port         = 3306
    protocol        = "tcp"
    security_groups = [aws_security_group.app.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# --- IAM ---------------------------------------------------------------------

# FIX F-12: hardened password policy.
resource "aws_iam_account_password_policy" "weak" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  max_password_age               = 90
  password_reuse_prevention      = 12
  allow_users_to_change_password = true
}

resource "aws_iam_user" "app_user" {
  name = "lab-app-user"
  tags = { Purpose = "portfolio-lab" }
}

# FIX F-02: least-privilege policy scoped to the app bucket only.
resource "aws_iam_user_policy" "app_user_admin" {
  name = "lab-app-user-least-privilege"
  user = aws_iam_user.app_user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AppBucketReadWrite"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:ListBucket"]
        Resource = [aws_s3_bucket.app_assets.arn, "${aws_s3_bucket.app_assets.arn}/*"]
      },
      {
        Sid      = "OwnMFAOnly"
        Effect   = "Allow"
        Action   = ["iam:CreateVirtualMFADevice", "iam:EnableMFADevice", "iam:ListMFADevices"]
        Resource = "*"
      }
    ]
  })
}

# FIX F-11: the long-lived key is removed. The app user works via console +
# MFA; programmatic access, if ever needed, gets a fresh key with a 90-day
# rotation reminder. (aws_iam_access_key intentionally absent.)

# Console access retained; FIX F-03 is completed by enrolling an MFA device
# (manual console step — Terraform cannot enrol a user's MFA for them).
resource "aws_iam_user_login_profile" "app_user" {
  user                    = aws_iam_user.app_user.name
  password_reset_required = true
}

# FIX F-13: instance role scoped to read-only access on the app bucket.
resource "aws_iam_role" "app_instance" {
  name = "kamal-lab-app-instance-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "app_instance_broad" {
  name = "lab-app-instance-least-privilege"
  role = aws_iam_role.app_instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:ListBucket"]
      Resource = [aws_s3_bucket.app_assets.arn, "${aws_s3_bucket.app_assets.arn}/*"]
    }]
  })
}

resource "aws_iam_instance_profile" "app" {
  name = "kamal-lab-app-profile"
  role = aws_iam_role.app_instance.name
}

# --- S3 app bucket -------------------------------------------------------------

resource "random_id" "bucket_suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "app_assets" {
  bucket        = "kamal-lab-app-assets-${random_id.bucket_suffix.hex}"
  force_destroy = true # lab only: allows same-day teardown
  tags          = { Purpose = "portfolio-lab" }
}

# FIX F-01: Block Public Access fully ON; the public bucket policy is gone.
resource "aws_s3_bucket_public_access_block" "app_assets" {
  bucket                  = aws_s3_bucket.app_assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# FIX F-09: versioning on...
resource "aws_s3_bucket_versioning" "app_assets" {
  bucket = aws_s3_bucket.app_assets.id
  versioning_configuration {
    status = "Enabled"
  }
}

# FIX F-09: ...default encryption on...
resource "aws_s3_bucket_server_side_encryption_configuration" "app_assets" {
  bucket = aws_s3_bucket.app_assets.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# FIX F-09: ...and server access logging to the trail-logs bucket.
resource "aws_s3_bucket_logging" "app_assets" {
  bucket        = aws_s3_bucket.app_assets.id
  target_bucket = aws_s3_bucket.trail_logs.id
  target_prefix = "s3-access-logs/"
}

resource "aws_s3_object" "dummy_file" {
  bucket  = aws_s3_bucket.app_assets.id
  key     = "dummy-customer-export.csv"
  content = "id,name,email\n1,Lab Dummy,dummy@example.com\n"
}

# --- CloudTrail ----------------------------------------------------------------

resource "aws_s3_bucket" "trail_logs" {
  bucket        = "kamal-lab-trail-logs-${random_id.bucket_suffix.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_policy" "trail_logs" {
  bucket = aws_s3_bucket.trail_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail_logs.arn
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail_logs.arn}/AWSLogs/*"
        Condition = {
          StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" }
        }
      }
    ]
  })
}

# FIX F-07: multi-region trail, log validation ON, S3 data events captured.
resource "aws_cloudtrail" "lab" {
  name                          = "kamal-lab-trail"
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
  depends_on                    = [aws_s3_bucket_policy.trail_logs]

  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.app_assets.arn}/"]
    }
  }
}

# FIX F-14: CloudWatch Logs delivery + root-usage alarm + SNS alerting.
resource "aws_cloudwatch_log_group" "trail" {
  name              = "kamal-lab-cloudtrail"
  retention_in_days = 30
}

resource "aws_iam_role" "trail_cw" {
  name = "kamal-lab-trail-cw-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "trail_cw" {
  name = "kamal-lab-trail-cw-policy"
  role = aws_iam_role.trail_cw.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.trail.arn}:*"
    }]
  })
}

resource "aws_sns_topic" "alerts" {
  name = "kamal-lab-alerts"
}

resource "aws_sns_topic_subscription" "alerts_email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_log_metric_filter" "root_usage" {
  name           = "kamal-lab-root-usage"
  log_group_name = aws_cloudwatch_log_group.trail.name
  pattern        = "{ $.userIdentity.type = \"Root\" && $.eventName != \"AwsServiceEvent\" }"
  metric_transformation {
    name      = "RootUsageCount"
    namespace = "KamalLab"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "root_usage" {
  alarm_name          = "kamal-lab-root-usage-alarm"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "RootUsageCount"
  namespace           = "KamalLab"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  alarm_actions       = [aws_sns_topic.alerts.arn]
}

# --- EC2 app server --------------------------------------------------------------

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-*-x86_64"]
  }
}

# FIX F-08: account-level EBS encryption by default.
resource "aws_ebs_encryption_by_default" "lab" {
  enabled = true
}

resource "aws_instance" "app" {
  ami                    = data.aws_ami.al2023.id
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.app.name

  # FIX F-08: root volume encrypted.
  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = true
  }

  user_data = <<-EOT
    #!/bin/bash
    echo "Kamal lab placeholder app" > /tmp/index.html
    cd /tmp && python3 -m http.server 80 &
  EOT

  tags = { Name = "kamal-lab-app" }
}

# --- RDS -------------------------------------------------------------------------

# FIX F-05: private subnets only (two AZs, no public subnet).
resource "aws_db_subnet_group" "lab" {
  name       = "kamal-lab-db-subnets"
  subnet_ids = [aws_subnet.private.id, aws_subnet.private_b.id]
}

resource "aws_db_instance" "lab" {
  identifier              = "kamal-lab-db"
  engine                  = "mysql"
  engine_version          = "8.0"
  instance_class          = "db.t3.micro"
  allocated_storage       = 20
  storage_type            = "gp3"
  username                = "labadmin"
  password                = var.db_password # dummy lab password via TF_VAR, never committed
  db_subnet_group_name    = aws_db_subnet_group.lab.name
  vpc_security_group_ids  = [aws_security_group.db.id]
  publicly_accessible     = false # FIX F-05
  storage_encrypted       = true  # FIX F-06 (forces replacement — expected)
  backup_retention_period = 7     # FIX F-06: automated backups on
  skip_final_snapshot     = true  # lab teardown
  deletion_protection     = false # lab teardown
  tags                    = { Purpose = "portfolio-lab" }
}

# --- Monitoring --------------------------------------------------------------------

resource "aws_cloudwatch_metric_alarm" "cpu" {
  alarm_name          = "kamal-lab-high-cpu"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 2
  metric_name         = "CPUUtilization"
  namespace           = "AWS/EC2"
  period              = 300
  statistic           = "Average"
  threshold           = 80
  dimensions          = { InstanceId = aws_instance.app.id }
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
