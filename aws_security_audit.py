"""Read-only checks for one S3 bucket and one managed IAM policy."""

import argparse
import json
from urllib.parse import unquote

BLOCK_SETTINGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def check_s3(block_settings, public_policy):
    disabled = [name for name in BLOCK_SETTINGS if not block_settings.get(name)]
    if disabled:
        print("REVIEW S3 bucket-level settings disabled: " + ", ".join(disabled))
    else:
        print("PASS All four bucket-level Block Public Access settings are enabled.")
    if public_policy:
        print("REVIEW AWS classifies the bucket policy as public.")
    else:
        print("PASS AWS did not report a public bucket policy.")


def check_iam(document):
    statements = document["Statement"]
    if isinstance(statements, dict):
        statements = [statements]

    flagged = []
    for index, statement in enumerate(statements, start=1):
        if statement["Effect"] != "Allow":
            continue
        actions = statement.get("Action", [])
        resources = statement.get("Resource", [])
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if "*" in resources and any("*" in action for action in actions):
            flagged.append(index)
            print(f"REVIEW IAM statement {index} allows wildcard actions on all resources.")

    if not flagged:
        print("PASS No Allow statement matched the wildcard action and resource rule.")
    return flagged


def read_s3_configuration(s3, bucket, owner, client_error):
    try:
        block_settings = s3.get_public_access_block(
            Bucket=bucket, ExpectedBucketOwner=owner
        )["PublicAccessBlockConfiguration"]
    except client_error as error:
        if error.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
            raise
        block_settings = {}

    try:
        public_policy = s3.get_bucket_policy_status(
            Bucket=bucket, ExpectedBucketOwner=owner
        )["PolicyStatus"]["IsPublic"]
    except client_error as error:
        if error.response["Error"]["Code"] != "NoSuchBucketPolicy":
            raise
        public_policy = False

    return block_settings, public_policy


def read_iam_policy(iam, policy_arn):
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version = iam.get_policy_version(
        PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"]
    )["PolicyVersion"]
    document = version["Document"]
    if isinstance(document, str):
        document = json.loads(unquote(document))
    return document


def demo():
    print("DEMO Synthetic configurations only. No AWS connection.")
    print("\nPrivate bucket and narrow IAM policy")
    check_s3(dict.fromkeys(BLOCK_SETTINGS, True), False)
    narrow = {"Effect": "Allow", "Action": "s3:GetBucketLocation",
              "Resource": "arn:aws:s3:::example-lab-bucket"}
    check_iam({"Statement": narrow})

    print("\nPublic bucket policy and broad IAM policy")
    check_s3({}, True)
    broad = {"Effect": "Allow", "Action": ["s3:*"], "Resource": ["*"]}
    check_iam({"Statement": [broad]})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--demo", action="store_true", help="Run with sample inputs.")
    parser.add_argument("--bucket", help="Name of a general-purpose S3 bucket you own.")
    parser.add_argument("--policy-arn", help="ARN of a managed IAM policy to review.")
    parser.add_argument("--region", default="ca-central-1", help="Region of the S3 bucket.")
    args = parser.parse_args()

    if args.demo:
        demo()
        return 0
    if not args.bucket or not args.policy_arn:
        parser.error("provide --bucket and --policy-arn, or use --demo")

    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError:
        parser.exit(2, "Install Boto3 with python3 -m pip install --user boto3.\n")

    session = boto3.Session(region_name=args.region)
    try:
        account = session.client("sts").get_caller_identity()["Account"]
    except (BotoCoreError, ClientError) as error:
        print(f"ERROR Could not identify the current AWS session: {error}")
        return 1

    failures = 0
    try:
        settings, public_policy = read_s3_configuration(
            session.client("s3"), args.bucket, account, ClientError
        )
        check_s3(settings, public_policy)
    except (BotoCoreError, ClientError) as error:
        print(f"ERROR S3 check incomplete: {error}")
        failures += 1

    try:
        check_iam(read_iam_policy(session.client("iam"), args.policy_arn))
    except (BotoCoreError, ClientError) as error:
        print(f"ERROR IAM check incomplete: {error}")
        failures += 1

    print("Scope: bucket-level settings, bucket policy status, and one IAM policy rule.")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
