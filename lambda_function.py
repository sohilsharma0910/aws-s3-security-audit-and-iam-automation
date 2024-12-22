"""
S3 Security Scanner (AWS Lambda Version)

Performs the same S3 compliance checks as s3_scanner.py, adapted for serverless
execution in AWS Lambda on an Amazon EventBridge schedule (e.g., daily).

Permissions are provided by the Lambda function's IAM execution role rather than
a local CLI profile (see s3-scanner-policy.json for the required permissions).
"""

import json
import boto3

s3 = boto3.client("s3")


def lambda_handler(event, context):
    """Scan all S3 buckets for Public Access Block and default encryption."""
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
    return findings
