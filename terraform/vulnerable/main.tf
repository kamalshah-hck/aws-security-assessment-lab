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
# LAB SAFETY: This stack is INTENTIONALLY INSECURE. Every seeded weakness is
# marked "# SEEDED". Run ONLY in a dedicated sandbox account with no real
# data. Destroy the same day. See ../../lab-plan.md.
# ---------------------------------------------------------------------------

# --- Cost guardrail: created first, alerts at $5 ---------------------------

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

# SEEDED F-04: SSH open to the whole internet; HTTP open (app is public by
# design in the lab, but SSH must never be world-open).
resource "aws_security_group" "app" {
  name        = "kamal-lab-app-sg"
  description = "Lab app server security group (SEEDED: SSH world-open)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SEEDED F-04: SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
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

# SEEDED F-05 (part): DB security group allows MySQL from anywhere, and the
# DB subnet group includes the PUBLIC subnet.
resource "aws_security_group" "db" {
  name        = "kamal-lab-db-sg"
  description = "Lab DB security group (SEEDED: MySQL world-open)"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SEEDED F-05: MySQL from anywhere"
    from_port   = 3306
    to_port     = 3306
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

# --- IAM ---------------------------------------------------------------------

# SEEDED F-12: weak account password policy.
resource "aws_iam_account_password_policy" "weak" {
  minimum_password_length        = 6
  require_lowercase_characters   = false
  require_uppercase_characters   = false
  require_numbers                = false
  require_symbols                = false
  max_password_age               = 0
  password_reuse_prevention      = 0
  allow_users_to_change_password = true
}

# The "app team" user whose access the assessment reviews.
resource "aws_iam_user" "app_user" {
  name = "lab-app-user"
  tags = { Purpose = "portfolio-lab" }
}

# SEEDED F-02: wildcard admin policy on a regular user.
resource "aws_iam_user_policy" "app_user_admin" {
  name = "lab-app-user-admin"
  user = aws_iam_user.app_user.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}

# SEEDED F-11: long-lived access key, no rotation practice.
# (Report honestly: key is created for the lab; the finding is the missing
# rotation policy, not a fabricated key age.)
resource "aws_iam_access_key" "app_user" {
  user = aws_iam_user.app_user.name
}

# SEEDED F-03: console access with no MFA device attached.
resource "aws_iam_user_login_profile" "app_user" {
  user                    = aws_iam_user.app_user.name
  password_reset_required = true
}

# SEEDED F-13: EC2 instance role with broad S3 + EC2 permissions.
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
  name = "lab-app-instance-broad"
  role = aws_iam_role.app_instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:*", "ec2:*"]
      Resource = "*"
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

# SEEDED F-01: Block Public Access fully OFF...
resource "aws_s3_bucket_public_access_block" "app_assets" {
  bucket                  = aws_s3_bucket.app_assets.id
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# SEEDED F-01: ...and a bucket policy granting public read to everyone.
resource "aws_s3_bucket_policy" "app_assets_public" {
  bucket = aws_s3_bucket.app_assets.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "PublicRead"
      Effect    = "Allow"
      Principal = "*"
      Action    = "s3:GetObject"
      Resource  = "${aws_s3_bucket.app_assets.arn}/*"
    }]
  })
}

# SEEDED F-09: no aws_s3_bucket_versioning, no server access logging, and no
# explicit SSE configuration resources exist for this bucket.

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

# SEEDED F-07: single-region trail, log validation OFF, no data events.
# SEEDED F-14: no CloudWatch Logs integration / root-usage alarm attached.
resource "aws_cloudtrail" "lab" {
  name                          = "kamal-lab-trail"
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  is_multi_region_trail         = false
  enable_log_file_validation    = false
  include_global_service_events = true
  depends_on                    = [aws_s3_bucket_policy.trail_logs]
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

resource "aws_instance" "app" {
  ami                    = data.aws_ami.al2023.id
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.app.name

  # SEEDED F-08: root volume explicitly unencrypted.
  root_block_device {
    volume_size = 8
    volume_type = "gp3"
    encrypted   = false
  }

  user_data = <<-EOT
    #!/bin/bash
    echo "Kamal lab placeholder app" > /tmp/index.html
    cd /tmp && python3 -m http.server 80 &
  EOT

  tags = { Name = "kamal-lab-app" }
}

# --- RDS -------------------------------------------------------------------------

# SEEDED F-05 (part): DB subnet group includes the public subnet.
resource "aws_db_subnet_group" "lab" {
  name       = "kamal-lab-db-subnets"
  subnet_ids = [aws_subnet.public.id, aws_subnet.private.id]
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
  publicly_accessible     = true  # SEEDED F-05
  storage_encrypted       = false # SEEDED F-06
  backup_retention_period = 0     # SEEDED F-06: no automated backups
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
}
