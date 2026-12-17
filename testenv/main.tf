# Deliberately misconfigured test environment for the auditor.
# Nothing here exposes real data: the bucket is empty, the security group is attached
# to no machine and the disk is empty. Run `terraform destroy` when done.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "profile" {
  description = "AWS CLI profile of the deployer user (NOT the read-only auditor)"
  type        = string
  default     = "terraform-deployer"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

provider "aws" {
  region  = var.region
  profile = var.profile

  default_tags {
    tags = { Purpose = "auditor-test", ManagedBy = "terraform" }
  }
}

data "aws_caller_identity" "current" {}
data "aws_availability_zones" "available" { state = "available" }
data "aws_vpc" "default" { default = true }

# S3-001: Block Public Access switched off (no public policy, no data).
resource "aws_s3_bucket" "open" {
  bucket        = "audit-test-open-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "open" {
  bucket                  = aws_s3_bucket.open.id
  block_public_acls       = false
  ignore_public_acls      = false
  block_public_policy     = false
  restrict_public_buckets = false
}

# EC2-001 and EC2-002: SSH and RDP open to the whole internet.
resource "aws_security_group" "open_admin_ports" {
  name        = "audit-test-open-admin-ports"
  description = "Auditor test: SSH and RDP open to the world"
  vpc_id      = data.aws_vpc.default.id

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "RDP from anywhere"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# EBS-001: unencrypted 1 GB volume.
resource "aws_ebs_volume" "unencrypted" {
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  encrypted         = false
}

# CT-001 needs nothing here: a fresh account has no CloudTrail trail, so the
# auditor reports it on its own.
