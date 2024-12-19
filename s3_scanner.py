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

    findings.append(result)

print(json.dumps(findings, indent=2))
