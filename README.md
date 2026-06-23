# AWS Infrastructure Monitor

A production-grade Python automation tool that audits the health and compliance of AWS infrastructure across EC2, RDS, S3, and EKS — flagging misconfigurations, compliance gaps, and resource anomalies — and delivers reports via Slack or email.

Built from real-world experience managing AWS infrastructure for payments and telecom platforms, including on-premises to AWS migrations using DMS and multi-environment Terraform deployments.

---

## Problem It Solves

In cloud environments with dozens of services and multiple teams, infrastructure compliance gaps accumulate silently:

- EC2 instances missing required cost-allocation or ownership tags inflate billing and complicate incident ownership
- RDS instances without Multi-AZ or adequate backup retention are silent disaster recovery risks
- S3 buckets with disabled versioning or incomplete public-access blocks are compliance violations
- EKS clusters running end-of-life Kubernetes versions are security vulnerabilities

Manual auditing across multiple AWS accounts and regions is unsustainable. This tool automates continuous infrastructure compliance checking and surfaces issues before they become incidents.

---

## Features

- **EC2 audit**: detects missing required tags, stopped instances, and instances exceeding age thresholds
- **RDS audit**: checks DB status, Multi-AZ configuration, backup retention, and public accessibility
- **S3 audit**: validates versioning, public access block completeness, and server-side encryption
- **EKS audit**: checks cluster status, Kubernetes version compliance, and node group health
- Supports scoped audits (specific services only) via `--services` flag
- Generates timestamped CSV and JSON reports
- Sends formatted Slack alerts with per-resource issue detail
- Sends colour-coded HTML email digests
- Dry-run mode for testing without sending notifications
- Supports AWS named profiles and IAM role-based authentication

---

## Tech Stack

| Tool | Purpose |
|------|---------|
| Python 3.9+ | Core scripting |
| `boto3` | AWS SDK — EC2, RDS, S3, EKS APIs |
| `requests` | Slack webhook integration |
| `pyyaml` | Configuration management |
| `smtplib` | Email delivery |
| `csv` / `json` | Structured report output |

---

## Project Structure

```
aws-infra-monitor/
├── aws_infra_monitor.py   # Main script
├── config.yaml            # AWS, threshold, and notification config
├── requirements.txt       # Python dependencies
├── reports/               # Auto-created — stores CSV and JSON reports
└── aws_infra_monitor.log  # Auto-created — execution log
```

---

## Setup

### Prerequisites

- Python 3.9+
- AWS credentials configured via one of:
  - `~/.aws/credentials` and `~/.aws/config` (local development)
  - Named profile in `config.yaml`
  - IAM role attached to EC2/EKS node (production)
- IAM permissions: `ec2:Describe*`, `rds:Describe*`, `s3:List*`, `s3:GetBucket*`, `eks:List*`, `eks:Describe*`

### Installation

```bash
git clone https://github.com/Prashansa0108/aws-infra-monitor.git
cd aws-infra-monitor
pip install -r requirements.txt
```

### Configuration

Edit `config.yaml`:

```yaml
aws:
  region: "ap-south-1"
  profile: "my-aws-profile"    # or leave blank for default

required_tags:
  - Name
  - Environment
  - Owner

thresholds:
  ec2_max_age_days: 180
  rds_min_backup_retention_days: 7
  eks_min_k8s_version: "1.27"

slack:
  webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"

email:
  smtp_host: "smtp.gmail.com"
  smtp_port: 465
  sender: "devops@yourdomain.com"
  password: "your_app_password"
  recipient: "team@yourdomain.com"
```

---

## Usage

### Audit all services

```bash
python aws_infra_monitor.py
```

### Audit specific services only

```bash
python aws_infra_monitor.py --services ec2 rds
python aws_infra_monitor.py --services s3
python aws_infra_monitor.py --services eks
```

### With Slack notification

```bash
python aws_infra_monitor.py --slack
```

### With email report

```bash
python aws_infra_monitor.py --email
```

### Dry run (no notifications)

```bash
python aws_infra_monitor.py --dry-run --slack
```

### Custom config and output

```bash
python aws_infra_monitor.py --config /path/to/config.yaml --output /path/to/reports
```

---

## Sample Output

### Slack Alert

```
🚨 AWS Infrastructure Audit — 2025-11-14 10:42:17 UTC
   Total Resources : 23
   Healthy         : 18
   Unhealthy       : 5

⚠️ Resources Requiring Attention:
   • `[EC2] payment-worker-prod` — MISSING_TAGS:Owner,Environment
   • `[RDS] billing-db-prod` — NO_MULTI_AZ | LOW_BACKUP_RETENTION:3days
   • `[S3] raw-events-bucket` — VERSIONING_DISABLED | NO_PUBLIC_ACCESS_BLOCK
   • `[EKS] payments-cluster` — OLD_K8S_VERSION:1.24
```

### CSV Report

| resource_type | name | state | detail | age_days | status | issues |
|--------------|------|-------|--------|----------|--------|--------|
| EC2 | payment-worker-prod | running | t3.medium | 210 | UNHEALTHY | MISSING_TAGS:Owner,Environment \| OLD_INSTANCE:210days |
| RDS | billing-db-prod | available | mysql 8.0.35 | — | UNHEALTHY | NO_MULTI_AZ \| LOW_BACKUP_RETENTION:3days |
| S3 | raw-events-bucket | active | bucket | — | UNHEALTHY | VERSIONING_DISABLED \| NO_PUBLIC_ACCESS_BLOCK |
| EKS | payments-cluster | ACTIVE | k8s 1.24 | — | UNHEALTHY | OLD_K8S_VERSION:1.24 |
| EC2 | auth-service-prod | running | t3.large | 45 | HEALTHY | — |

---

## CI/CD Integration

Run as a scheduled CloudWatch Events / EventBridge target or as a Jenkins cron stage:

```groovy
stage('AWS Infra Compliance Audit') {
    steps {
        withAWS(credentials: 'aws-prod-credentials', region: 'ap-south-1') {
            sh '''
                pip install -r requirements.txt
                python aws_infra_monitor.py --slack --output reports/
            '''
        }
    }
    post {
        always {
            archiveArtifacts artifacts: 'reports/*.csv', fingerprint: true
        }
    }
}
```

Or as a daily cron job:

```bash
# Run at 7:00 AM IST every day
0 1 * * * cd /opt/aws-infra-monitor && python aws_infra_monitor.py --slack --email
```

---

## IAM Policy (Minimum Required)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeInstances",
        "rds:DescribeDBInstances",
        "s3:ListAllMyBuckets",
        "s3:GetBucketVersioning",
        "s3:GetBucketEncryption",
        "s3:GetPublicAccessBlock",
        "eks:ListClusters",
        "eks:DescribeCluster",
        "eks:ListNodegroups",
        "eks:DescribeNodegroup"
      ],
      "Resource": "*"
    }
  ]
}
```

---

## Real-World Use Case

This tool was built to address compliance drift across a multi-account AWS environment supporting a payments platform post on-premises-to-AWS migration. With 100+ EC2 instances, multiple RDS clusters, and 30+ S3 buckets spread across Dev, Staging, and Production, manual compliance tracking was impractical. Automated daily auditing surfaced tag coverage gaps (reducing untagged resources), identified an RDS instance with single-AZ configuration, and flagged an S3 bucket with a disabled public access block — all before they were raised in a formal cloud audit.

---

## Author

**Prashansa Srivastava**  
Senior DevOps Engineer — 9.5+ years  
[LinkedIn](https://www.linkedin.com/in/prashansa-srivastava-8206b0b2/)
