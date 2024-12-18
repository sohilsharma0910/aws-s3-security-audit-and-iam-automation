# AWS S3 Bucket Security & IAM Automation

An automated AWS security baseline and compliance scanner built to enforce least-privilege IAM access and continuously detect misconfigured S3 buckets.

## Overview

Misconfigured Amazon S3 buckets—such as missing Public Access Block settings or disabled default encryption—remain one of the most frequent causes of cloud data exposure. This project combines preventive S3/IAM policies with an automated Python (`boto3`) scanner designed to run locally or serverlessly on AWS Lambda.

## Planned Components

- Least-privilege IAM scanner policy (read-only configuration metadata)
- Hardened S3 bucket policy (TLS and encryption enforcement)
- Local S3 misconfiguration audit script
- Serverless AWS Lambda scanner for scheduled EventBridge runs
