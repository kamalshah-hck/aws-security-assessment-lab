# AWS Security Assessment — Self-Built Lab

A hands-on AWS security lab by **Kamal Shah**: build a small AWS stack with Terraform, assess it read-only, remediate, and verify — the same workflow used in my fixed-scope AWS security reviews.

## What's here
- `AWS-Security-Assessment-Report.pdf` — the full assessment report (17 pages)
- `assessment-checklist.md` — the read-only CLI checks behind every finding
- `terraform/vulnerable/` — the seeded-misconfiguration stack
- `terraform/fixed/` — the remediated stack (same resource names, clean diffs)

## Lab outcome (19 Dec 2026)
- 9 IAM-side resources went live on a free-plan account; VPC/S3/RDS creation was blocked by the free-plan service control policy, so network/database findings are documented as design-reviewed in the report.
- Live findings assessed with CLI evidence: F-01 Critical (admin IAM user + active key, no MFA), F-02 High (weak password policy), F-03 High (over-broad instance role), F-04 Critical (root MFA off), F-05–F-09 mediums/info.
- Remediation applied and verified: key deactivated then user deleted, strong password policy (14 chars + complexity + 90-day expiry), least-privilege role, EBS encryption-by-default. Lab torn down; spend $0.

> Honesty note: this is a self-built lab with seeded findings in my own sandbox account — not client work. It demonstrates methodology and report quality.

## About
Kamal Shah — Cloud Security & AWS DevOps. Fixed-scope, read-only AWS configuration reviews (IAM, exposure, logging) for small SaaS teams.
LinkedIn: https://www.linkedin.com/in/kamal-shah-hck/
