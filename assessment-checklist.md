# Assessment Checklist — AWS Portfolio Lab

The read-only review Jemi runs against the lab, mapped 1:1 to the 14 seeded findings in `lab-plan.md`. This is the same checklist structure sold in the Fiverr gigs (IAM, exposure, logging, backups).

**Method:** read-only AWS CLI + console inspection. No configuration is changed during assessment. Evidence is saved under `evidence/` (scrub account ID before publishing). Run the full list twice: once against `terraform/vulnerable/` (expect 14 FAILs) and once after `terraform/fixed/` (expect 14 PASSes).

**Evidence naming:** `F-xx-before.<ext>` / `F-xx-after.<ext>` (`.json` for CLI output, `.png` for console screenshots).

---

## Identity & access (IAM)

### F-02 — IAM wildcard admin policy · Critical
- **Check:** `aws iam list-user-policies --user-name lab-app-user` → `aws iam get-user-policy --user-name lab-app-user --policy-name lab-app-user-admin`
- **FAIL looks like:** `"Action": "*", "Resource": "*"`
- **Evidence:** `F-02-before.json` (policy document) + console screenshot of the policy.
- **After fix:** policy scoped to the app bucket ARN; save `F-02-after.json`.

### F-03 — Console user without MFA · High
- **Check:** `aws iam list-mfa-devices --user-name lab-app-user` + `aws iam get-login-profile --user-name lab-app-user`
- **FAIL looks like:** login profile exists, MFA device list empty.
- **Evidence:** `F-03-before.json` + IAM console screenshot (user → Security credentials → MFA: none).
- **After fix:** MFA device listed; `F-03-after.json`.

### F-10 — Root account MFA not enabled · Critical
- **Check:** `aws iam get-account-summary` → `AccountMFAEnabled`
- **FAIL looks like:** `"AccountMFAEnabled": 0`
- **Evidence:** `F-10-before.json` + console screenshot (IAM dashboard security recommendations).
- **After fix:** `AccountMFAEnabled: 1` (Kamal enables root MFA manually); `F-10-after.json`.

### F-11 — Access key with no rotation practice · Medium
- **Check:** `aws iam list-access-keys --user-name lab-app-user` (note `CreateDate`, `Status`)
- **FAIL looks like:** an Active key exists with no rotation policy/reminder. **Report honestly:** the key was created for this lab — the finding is the missing rotation practice, not a fabricated 90-day age.
- **Evidence:** `F-11-before.json`.
- **After fix:** key deleted (empty list); `F-11-after.json`.

### F-12 — Weak password policy · Medium
- **Check:** `aws iam get-account-password-policy`
- **FAIL looks like:** `MinimumPasswordLength: 6`, complexity flags false, `MaxPasswordAge` absent/0.
- **Evidence:** `F-12-before.json`.
- **After fix:** 14+ chars, all classes true, max age 90; `F-12-after.json`.

### F-13 — Over-permissive EC2 instance role · High
- **Check:** `aws iam list-role-policies --role-name kamal-lab-app-instance-role` → get policy document.
- **FAIL looks like:** `s3:*` + `ec2:*` on `Resource: "*"`.
- **Evidence:** `F-13-before.json`.
- **After fix:** `s3:GetObject`/`ListBucket` on the app bucket only; `F-13-after.json`.

## Exposure (network & storage)

### F-01 — Public S3 bucket · Critical
- **Check:** `aws s3api get-public-access-block --bucket <app-bucket>`; `aws s3api get-bucket-policy --bucket <app-bucket>`; then an **unauthenticated** GET of `dummy-customer-export.csv` (curl without credentials).
- **FAIL looks like:** all four Block Public Access flags false; policy `Principal: "*"`; anonymous curl returns the file contents (HTTP 200).
- **Evidence:** `F-01-before.json` + console screenshot (bucket → Permissions → "Publicly accessible" banner) + curl output showing the dummy CSV.
- **After fix:** flags true, no public policy, anonymous curl returns `AccessDenied` (HTTP 403) — **the portfolio money shot**; `F-01-after.json` + screenshot.

### F-04 — SSH open to 0.0.0.0/0 · High
- **Check:** `aws ec2 describe-security-groups --group-names kamal-lab-app-sg`
- **FAIL looks like:** ingress tcp/22 with `CidrIp: 0.0.0.0/0`.
- **Evidence:** `F-04-before.json` + console SG screenshot.
- **After fix:** tcp/22 limited to operator /32; `F-04-after.json`.

### F-05 — Publicly accessible RDS · High
- **Check:** `aws rds describe-db-instances --db-instance-identifier kamal-lab-db` → `PubliclyAccessible`, subnet group, SG rules (`aws ec2 describe-security-groups --group-names kamal-lab-db-sg`).
- **FAIL looks like:** `PubliclyAccessible: true`; DB SG allows 3306 from 0.0.0.0/0; subnet group includes the public subnet.
- **Evidence:** `F-05-before.json` (trimmed) + console screenshot (RDS → Connectivity: Publicly accessible Yes).
- **After fix:** `PubliclyAccessible: false`, private subnets only, SG source = app SG; `F-05-after.json`.

## Data protection

### F-06 — RDS unencrypted, backups off · High
- **Check:** same `describe-db-instances` output → `StorageEncrypted`, `BackupRetentionPeriod`.
- **FAIL looks like:** `StorageEncrypted: false`, `BackupRetentionPeriod: 0`.
- **Evidence:** `F-06-before.json` (can share the F-05 file; keep separate extracts for the report).
- **After fix:** `StorageEncrypted: true`, retention 7; `F-06-after.json`. Note in report: enabling encryption required instance replacement.

### F-08 — Unencrypted EBS · Medium
- **Check:** `aws ec2 describe-volumes --filters Name=attachment.instance-id,Values=<app-id>` → `Encrypted`; `aws ec2 get-ebs-encryption-by-default`.
- **FAIL looks like:** root volume `Encrypted: false`; account default disabled.
- **Evidence:** `F-08-before.json`.
- **After fix:** volume encrypted + default enabled; `F-08-after.json`.

### F-09 — S3 bucket hygiene (versioning / logging / encryption) · Medium
- **Check:** `aws s3api get-bucket-versioning`, `get-bucket-logging`, `get-bucket-encryption` on the app bucket.
- **FAIL looks like:** versioning status absent, logging absent, no SSE rule (or AWS-default only with no explicit config).
- **Evidence:** `F-09-before.json` (three outputs combined).
- **After fix:** versioning Enabled, logging to trail-logs bucket, SSE-S3 rule present; `F-09-after.json`.

## Logging & monitoring

### F-07 — Weak CloudTrail configuration · Medium
- **Check:** `aws cloudtrail describe-trails` + `aws cloudtrail get-event-selectors --trail-name kamal-lab-trail`
- **FAIL looks like:** `IsMultiRegionTrail: false`, `LogFileValidationEnabled: false`, no data-event selectors.
- **Evidence:** `F-07-before.json` + console screenshot (CloudTrail → trail details).
- **After fix:** multi-region true, validation true, S3 data events for app bucket; `F-07-after.json`.

### F-14 — No root-usage alerting · Medium
- **Check:** `aws cloudwatch describe-alarms` + `aws logs describe-metric-filters`; confirm trail has no CloudWatch Logs delivery (`describe-trails` → `CloudWatchLogsLogGroupArn` absent).
- **FAIL looks like:** only the CPU alarm exists; no root-usage metric filter/alarm; no SNS topic.
- **Evidence:** `F-14-before.json`.
- **After fix:** metric filter + root-usage alarm + SNS email subscription present (confirm subscription email clicked); `F-14-after.json`.

---

## Run record

| Run | Date | Findings FAIL | Findings PASS | Assessor |
|---|---|---|---|---|
| Before (vulnerable) | _to fill_ | _/14_ | _/14_ | Jemi (read-only) |
| After (fixed) | _to fill_ | _/14_ | _/14_ | Jemi (read-only) |

**Lab honesty note:** all findings were seeded by the lab author in a sandbox account. This checklist demonstrates assessment method and evidence quality; it is not a client engagement.
