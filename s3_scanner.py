"""
S3 Security Scanner (Local CLI Version)

Audits all S3 buckets in the target AWS account for two critical misconfigurations:
- Incomplete or disabled S3 Public Access Block configuration
- Missing default server-side encryption configuration

Uses a dedicated, read-only IAM CLI profile ("s3scanner") rather than administrative credentials.
"""

import json
import boto3

session = boto3.Session(profile_name="s3scanner")
s3 = session.client("s3")

response = s3.list_buckets()
findings = []

for bucket in response["Buckets"]:
    name = bucket["Name"]
    result = {"bucket": name}

    try:
        pab = s3.get_public_access_block(Bucket=name)
        config = pab["PublicAccessBlockConfiguration"]
        result["public_access_blocked"] = all(config.values())
    except s3.exceptions.ClientError:
        result["public_access_blocked"] = False

    try:
        s3.get_bucket_encryption(Bucket=name)
        result["encryption_enabled"] = True
    except s3.exceptions.ClientError:
        result["encryption_enabled"] = False

    findings.append(result)

print(json.dumps(findings, indent=2))

with open("s3_scan_report.json", "w", encoding="utf-8") as f:
    json.dump(findings, f, indent=2)
