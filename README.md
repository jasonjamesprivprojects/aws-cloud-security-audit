# AWS Cloud Security Audit Tool

## Project Overview

A Python-based security auditing tool that uses the AWS Boto3 SDK
to identify potential security misconfigurations involving Amazon
S3 public access settings and IAM permissions.

The tool supports both simulated security scenarios and live AWS
configuration auditing.

## Technologies Used

- Python
- AWS Boto3 SDK
- AWS CLI
- Amazon S3
- AWS Identity and Access Management (IAM)
- AWS CloudFormation
- JSON
- PowerShell

## Features

- Automated S3 Block Public Access configuration checks.
- Detection of potentially public S3 bucket policies.
- Identification of IAM policies containing wildcard actions
  combined with unrestricted resources.
- Read-only AWS configuration inspection.
- Simulated security misconfiguration testing.
- Security findings and reporting.

## Security Checks

| Security Check | Purpose |
|---|---|
| S3 Block Public Access | Verify all four public access protections |
| S3 Bucket Policy | Identify potentially public bucket policies |
| IAM Policy Analysis | Detect broad wildcard permissions |

## How It Works

1. Authenticates using existing AWS credentials.
2. Establishes connections to AWS services through Boto3.
3. Retrieves S3 bucket security configurations.
4. Retrieves the active version of an IAM managed policy.
5. Evaluates configurations against security rules.
6. Generates PASS, REVIEW or ERROR results.

## Installation

Install Python and AWS CLI, then install Boto3.

```bash
pip install "boto3[crt]"
```

## Running the Tool

### Demonstration Mode

Uses simulated configurations to test detection capabilities
without requiring an AWS connection.

```bash
python aws_security_audit.py --demo
```

### Live AWS Audit

Authenticate with AWS and provide the target bucket name
and managed IAM policy ARN.

```bash
python aws_security_audit.py --region us-east-2 --bucket YOUR_BUCKET_NAME --policy-arn YOUR_POLICY_ARN
```

## Testing and Results

### Simulated Security Testing

| Test Scenario | Result |
|---|---|
| Disabled S3 public access protections | Detected |
| Public S3 bucket policy | Detected |
| Excessive IAM wildcard permissions | Detected |
| Secure sample configurations | Passed |

### Live AWS Security Audit

The tool was tested against a deployed AWS security lab
in the Ohio region (us-east-2).

| Security Check | Result |
|---|---|
| S3 Block Public Access | PASS |
| S3 Bucket Policy Status | PASS |
| IAM Wildcard Permission Check | PASS |

All three implemented checks passed during live testing.

## Project Files

| File | Description |
|---|---|
| aws_security_audit.py | Python security auditing script |
| demo-output.txt | Simulated security testing results |
| live-audit.txt | Live AWS security audit results |
| README.md | Project documentation |

## Security Considerations

- Uses read-only API operations.
- Contains no hardcoded AWS credentials.
- Uses existing AWS authentication sessions.
- Evaluates selected security configurations.
- Findings require further investigation to determine actual risk.

## Related Project

The AWS environment used for live testing was deployed
using CloudFormation.

[Secure AWS Infrastructure Deployment](https://github.com/jasonjamesprivprojects/aws-secure-infrastructure)

## Skills Demonstrated

- Python programming
- Cloud security automation
- AWS API integration
- IAM policy analysis
- Security configuration auditing
- JSON data processing
- Error handling
- Security testing and documentation

## Future Improvements

- Automated scanning of multiple S3 buckets.
- EC2 security group auditing.
- IAM MFA status verification.
- CSV and JSON report generation.
- Scheduled security assessments.
