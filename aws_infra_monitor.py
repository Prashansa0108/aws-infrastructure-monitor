#!/usr/bin/env python3
"""
AWS Infrastructure Monitor
---------------------------
Uses boto3 to audit the health and compliance of AWS infrastructure:
- EC2 instances (state, age, missing tags)
- RDS instances (status, Multi-AZ, backup retention)
- S3 buckets (versioning, public access, encryption)
- EKS clusters (version, node group status)

Generates CSV/JSON reports and sends Slack or email alerts.

Author: Prashansa Srivastava
"""

import argparse
import csv
import json
import logging
import smtplib
from datetime import datetime, timezone, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

import boto3
import requests
import yaml
from botocore.exceptions import ClientError, NoCredentialsError

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("aws_infra_monitor.log"),
        logging.StreamHandler(),
    ],
)
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Config loader
# ---------------------------------------------------------------------------
def load_config(path: str) -> dict:
    with open(path, "r") as f:
        config = yaml.safe_load(f)
    logger.info(f"Config loaded from {path}")
    return config


# ---------------------------------------------------------------------------
# AWS helpers
# ---------------------------------------------------------------------------
def get_session(config: dict):
    aws_cfg = config.get("aws", {})
    profile = aws_cfg.get("profile")
    region = aws_cfg.get("region", "ap-south-1")
    if profile:
        session = boto3.Session(profile_name=profile, region_name=region)
    else:
        session = boto3.Session(region_name=region)
    return session


# ---------------------------------------------------------------------------
# EC2 Auditor
# ---------------------------------------------------------------------------
class EC2Auditor:
    def __init__(self, session, config: dict):
        self.ec2 = session.client("ec2")
        self.thresholds = config.get("thresholds", {})
        self.required_tags = config.get("required_tags", ["Name", "Environment", "Owner"])
        self.max_instance_age_days = self.thresholds.get("ec2_max_age_days", 180)

    def audit(self) -> list:
        logger.info("Auditing EC2 instances...")
        results = []
        try:
            paginator = self.ec2.get_paginator("describe_instances")
            pages = paginator.paginate(
                Filters=[{"Name": "instance-state-name", "Values": ["running", "stopped", "stopping"]}]
            )
            for page in pages:
                for reservation in page["Reservations"]:
                    for inst in reservation["Instances"]:
                        results.append(self._check_instance(inst))
        except (ClientError, NoCredentialsError) as e:
            logger.error(f"EC2 audit failed: {e}")
        logger.info(f"EC2: {len(results)} instances checked")
        return results

    def _check_instance(self, inst: dict) -> dict:
        instance_id = inst["InstanceId"]
        state = inst["State"]["Name"]
        instance_type = inst.get("InstanceType", "unknown")
        launch_time = inst.get("LaunchTime")
        tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
        name = tags.get("Name", instance_id)

        issues = []

        # Missing tags
        missing_tags = [t for t in self.required_tags if t not in tags]
        if missing_tags:
            issues.append(f"MISSING_TAGS:{','.join(missing_tags)}")

        # Instance age
        age_days = None
        if launch_time:
            age_days = (datetime.now(timezone.utc) - launch_time).days
            if age_days > self.max_instance_age_days:
                issues.append(f"OLD_INSTANCE:{age_days}days")

        # Stopped instance
        if state == "stopped":
            issues.append("STOPPED_INSTANCE")

        return {
            "resource_type": "EC2",
            "resource_id": instance_id,
            "name": name,
            "state": state,
            "detail": instance_type,
            "age_days": age_days,
            "issues": issues,
            "status": "HEALTHY" if not issues else "UNHEALTHY",
        }


# ---------------------------------------------------------------------------
# RDS Auditor
# ---------------------------------------------------------------------------
class RDSAuditor:
    def __init__(self, session, config: dict):
        self.rds = session.client("rds")
        self.thresholds = config.get("thresholds", {})
        self.min_backup_retention = self.thresholds.get("rds_min_backup_retention_days", 7)

    def audit(self) -> list:
        logger.info("Auditing RDS instances...")
        results = []
        try:
            paginator = self.rds.get_paginator("describe_db_instances")
            for page in paginator.paginate():
                for db in page["DBInstances"]:
                    results.append(self._check_db(db))
        except (ClientError, NoCredentialsError) as e:
            logger.error(f"RDS audit failed: {e}")
        logger.info(f"RDS: {len(results)} instances checked")
        return results

    def _check_db(self, db: dict) -> dict:
        db_id = db["DBInstanceIdentifier"]
        status = db["DBInstanceStatus"]
        engine = f"{db.get('Engine','?')} {db.get('EngineVersion','')}"
        multi_az = db.get("MultiAZ", False)
        backup_retention = db.get("BackupRetentionPeriod", 0)
        publicly_accessible = db.get("PubliclyAccessible", False)

        issues = []

        if status != "available":
            issues.append(f"STATUS:{status}")
        if not multi_az:
            issues.append("NO_MULTI_AZ")
        if backup_retention < self.min_backup_retention:
            issues.append(f"LOW_BACKUP_RETENTION:{backup_retention}days")
        if publicly_accessible:
            issues.append("PUBLICLY_ACCESSIBLE")

        return {
            "resource_type": "RDS",
            "resource_id": db_id,
            "name": db_id,
            "state": status,
            "detail": engine,
            "age_days": None,
            "issues": issues,
            "status": "HEALTHY" if not issues else "UNHEALTHY",
        }


# ---------------------------------------------------------------------------
# S3 Auditor
# ---------------------------------------------------------------------------
class S3Auditor:
    def __init__(self, session, config: dict):
        self.s3 = session.client("s3")
        self.watched_buckets = config.get("watched_buckets", [])

    def audit(self) -> list:
        logger.info("Auditing S3 buckets...")
        results = []
        try:
            if self.watched_buckets:
                buckets = [{"Name": b} for b in self.watched_buckets]
            else:
                resp = self.s3.list_buckets()
                buckets = resp.get("Buckets", [])

            for bucket in buckets:
                results.append(self._check_bucket(bucket["Name"]))
        except (ClientError, NoCredentialsError) as e:
            logger.error(f"S3 audit failed: {e}")
        logger.info(f"S3: {len(results)} buckets checked")
        return results

    def _check_bucket(self, name: str) -> dict:
        issues = []

        # Versioning
        try:
            v = self.s3.get_bucket_versioning(Bucket=name)
            if v.get("Status") != "Enabled":
                issues.append("VERSIONING_DISABLED")
        except ClientError:
            issues.append("VERSIONING_CHECK_FAILED")

        # Public access block
        try:
            pub = self.s3.get_public_access_block(Bucket=name)
            config = pub.get("PublicAccessBlockConfiguration", {})
            if not all([
                config.get("BlockPublicAcls"),
                config.get("IgnorePublicAcls"),
                config.get("BlockPublicPolicy"),
                config.get("RestrictPublicBuckets"),
            ]):
                issues.append("PUBLIC_ACCESS_NOT_FULLY_BLOCKED")
        except ClientError as e:
            if "NoSuchPublicAccessBlockConfiguration" in str(e):
                issues.append("NO_PUBLIC_ACCESS_BLOCK")

        # Encryption
        try:
            self.s3.get_bucket_encryption(Bucket=name)
        except ClientError as e:
            if "ServerSideEncryptionConfigurationNotFoundError" in str(e):
                issues.append("ENCRYPTION_DISABLED")

        return {
            "resource_type": "S3",
            "resource_id": name,
            "name": name,
            "state": "active",
            "detail": "bucket",
            "age_days": None,
            "issues": issues,
            "status": "HEALTHY" if not issues else "UNHEALTHY",
        }


# ---------------------------------------------------------------------------
# EKS Auditor
# ---------------------------------------------------------------------------
class EKSAuditor:
    def __init__(self, session, config: dict):
        self.eks = session.client("eks")
        self.thresholds = config.get("thresholds", {})
        self.min_k8s_version = self.thresholds.get("eks_min_k8s_version", "1.27")

    def audit(self) -> list:
        logger.info("Auditing EKS clusters...")
        results = []
        try:
            cluster_names = self.eks.list_clusters().get("clusters", [])
            for name in cluster_names:
                results.append(self._check_cluster(name))
        except (ClientError, NoCredentialsError) as e:
            logger.error(f"EKS audit failed: {e}")
        logger.info(f"EKS: {len(results)} clusters checked")
        return results

    def _check_cluster(self, name: str) -> dict:
        issues = []
        try:
            cluster = self.eks.describe_cluster(name=name)["cluster"]
            status = cluster.get("status", "UNKNOWN")
            version = cluster.get("version", "0")

            if status != "ACTIVE":
                issues.append(f"STATUS:{status}")

            if self._version_lt(version, self.min_k8s_version):
                issues.append(f"OLD_K8S_VERSION:{version}")

            # Node groups
            ng_list = self.eks.list_nodegroups(clusterName=name).get("nodegroups", [])
            for ng_name in ng_list:
                ng = self.eks.describe_nodegroup(clusterName=name, nodegroupName=ng_name)["nodegroup"]
                ng_status = ng.get("status", "UNKNOWN")
                if ng_status != "ACTIVE":
                    issues.append(f"NODEGROUP_{ng_name}:{ng_status}")

            return {
                "resource_type": "EKS",
                "resource_id": name,
                "name": name,
                "state": status,
                "detail": f"k8s {version}",
                "age_days": None,
                "issues": issues,
                "status": "HEALTHY" if not issues else "UNHEALTHY",
            }
        except ClientError as e:
            return {
                "resource_type": "EKS",
                "resource_id": name,
                "name": name,
                "state": "ERROR",
                "detail": str(e),
                "age_days": None,
                "issues": ["API_ERROR"],
                "status": "UNHEALTHY",
            }

    @staticmethod
    def _version_lt(v1: str, v2: str) -> bool:
        try:
            a = tuple(int(x) for x in v1.split("."))
            b = tuple(int(x) for x in v2.split("."))
            return a < b
        except ValueError:
            return False


# ---------------------------------------------------------------------------
# Reporter
# ---------------------------------------------------------------------------
class Reporter:
    def __init__(self, config: dict, results: list, output_dir: str, dry_run: bool = False):
        self.config = config
        self.results = results
        self.output_dir = Path(output_dir)
        self.dry_run = dry_run
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d_%H-%M-%S")
        self.unhealthy = [r for r in results if r["status"] == "UNHEALTHY"]

    def save_csv(self):
        path = self.output_dir / f"aws_infra_report_{self.timestamp}.csv"
        fields = ["resource_type", "resource_id", "name", "state", "detail", "age_days", "status", "issues"]
        with open(path, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields)
            writer.writeheader()
            for r in self.results:
                row = {k: r.get(k) for k in fields}
                row["issues"] = " | ".join(r.get("issues", []))
                writer.writerow(row)
        logger.info(f"CSV report saved: {path}")
        return path

    def save_json(self):
        path = self.output_dir / f"aws_infra_report_{self.timestamp}.json"
        payload = {
            "generated_at": self.timestamp,
            "total_resources": len(self.results),
            "healthy": len(self.results) - len(self.unhealthy),
            "unhealthy": len(self.unhealthy),
            "resources": self.results,
        }
        with open(path, "w") as f:
            json.dump(payload, f, indent=2)
        logger.info(f"JSON report saved: {path}")

    def send_slack(self):
        webhook = self.config.get("slack", {}).get("webhook_url", "")
        if not webhook:
            logger.warning("Slack webhook not configured — skipping")
            return

        healthy_count = len(self.results) - len(self.unhealthy)
        icon = "✅" if not self.unhealthy else "🚨"

        lines = [
            f"{icon} *AWS Infrastructure Audit — {self.timestamp} UTC*",
            f"   Total Resources : {len(self.results)}",
            f"   Healthy         : {healthy_count}",
            f"   Unhealthy       : {len(self.unhealthy)}",
        ]

        if self.unhealthy:
            lines.append("\n⚠️ *Resources Requiring Attention:*")
            for r in self.unhealthy:
                issues_str = " | ".join(r["issues"])
                lines.append(f"   • `[{r['resource_type']}] {r['name']}` — {issues_str}")

        message = {"text": "\n".join(lines)}

        if self.dry_run:
            logger.info(f"[DRY-RUN] Slack message:\n{json.dumps(message, indent=2)}")
            return

        try:
            resp = requests.post(webhook, json=message, timeout=10)
            resp.raise_for_status()
            logger.info("Slack alert sent")
        except Exception as e:
            logger.error(f"Slack send failed: {e}")

    def send_email(self):
        email_cfg = self.config.get("email", {})
        if not email_cfg.get("smtp_host"):
            logger.warning("Email not configured — skipping")
            return

        healthy_count = len(self.results) - len(self.unhealthy)
        rows = ""
        for r in self.results:
            colour = "#d4edda" if r["status"] == "HEALTHY" else "#f8d7da"
            issues_str = "<br>".join(r["issues"]) if r["issues"] else "—"
            rows += f"""
            <tr style="background:{colour}">
                <td>{r['resource_type']}</td>
                <td>{r['name']}</td>
                <td>{r['state']}</td>
                <td>{r['detail']}</td>
                <td>{r['age_days'] or '—'}</td>
                <td>{issues_str}</td>
            </tr>"""

        html = f"""
        <html><body>
        <h2>AWS Infrastructure Audit — {self.timestamp} UTC</h2>
        <p>Total: <b>{len(self.results)}</b> | Healthy: <b>{healthy_count}</b> | Unhealthy: <b>{len(self.unhealthy)}</b></p>
        <table border="1" cellpadding="6" cellspacing="0" style="border-collapse:collapse;font-family:monospace;font-size:13px">
            <tr style="background:#232f3e;color:#ff9900">
                <th>Type</th><th>Name</th><th>State</th><th>Detail</th><th>Age (days)</th><th>Issues</th>
            </tr>
            {rows}
        </table>
        </body></html>"""

        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"AWS Infrastructure Audit — {self.timestamp}"
        msg["From"] = email_cfg["sender"]
        msg["To"] = email_cfg["recipient"]
        msg.attach(MIMEText(html, "html"))

        if self.dry_run:
            logger.info("[DRY-RUN] Email would be sent to: " + email_cfg["recipient"])
            return

        try:
            with smtplib.SMTP_SSL(email_cfg["smtp_host"], email_cfg.get("smtp_port", 465)) as server:
                server.login(email_cfg["sender"], email_cfg["password"])
                server.sendmail(email_cfg["sender"], email_cfg["recipient"], msg.as_string())
            logger.info("Email report sent")
        except Exception as e:
            logger.error(f"Email send failed: {e}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def parse_args():
    parser = argparse.ArgumentParser(description="AWS Infrastructure Monitor")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--output", default="reports")
    parser.add_argument("--slack", action="store_true")
    parser.add_argument("--email", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument(
        "--services",
        nargs="+",
        choices=["ec2", "rds", "s3", "eks"],
        default=["ec2", "rds", "s3", "eks"],
        help="Services to audit (default: all)"
    )
    return parser.parse_args()


def main():
    args = parse_args()
    config = load_config(args.config)
    session = get_session(config)

    all_results = []

    auditors = {
        "ec2": EC2Auditor,
        "rds": RDSAuditor,
        "s3": S3Auditor,
        "eks": EKSAuditor,
    }

    logger.info(f"Starting AWS Infrastructure Monitor — services: {args.services}")
    for svc in args.services:
        auditor = auditors[svc](session, config)
        all_results.extend(auditor.audit())

    reporter = Reporter(config, all_results, args.output, dry_run=args.dry_run)
    reporter.save_csv()
    reporter.save_json()

    if args.slack:
        reporter.send_slack()
    if args.email:
        reporter.send_email()

    unhealthy = [r for r in all_results if r["status"] == "UNHEALTHY"]
    logger.info(f"Done — {len(all_results)} resources checked, {len(unhealthy)} unhealthy")

    if unhealthy:
        logger.warning("Unhealthy resources:")
        for r in unhealthy:
            logger.warning(f"  [{r['resource_type']}] {r['name']} → {' | '.join(r['issues'])}")


if __name__ == "__main__":
    main()
