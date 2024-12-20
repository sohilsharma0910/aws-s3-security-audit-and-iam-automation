import json
import boto3

s3 = boto3.client("s3")


def lambda_handler(event, context):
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
