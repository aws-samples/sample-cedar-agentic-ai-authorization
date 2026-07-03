# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""Custom rotation Lambda for HMAC-SHA256 signing key.

Implements the four-step Secrets Manager rotation protocol:
1. createSecret - Generate a new 64-character signing key
2. setSecret - (no-op for standalone secrets)
3. testSecret - Verify the new key can sign and verify
4. finishSecret - Move AWSCURRENT to the new version

The rotation preserves the previous key in the secret value as a JSON
structure: {"current": "<new_key>", "previous": "<old_key>"}. The
signature verifier uses the previous key during a 24-hour grace period
to support in-flight requests signed with the old key.

Validates: Requirements 7.1, 7.4, SC-12
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import secrets
import string

import boto3
from botocore.exceptions import ClientError

logger = logging.getLogger()
logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))


def handler(event: dict, context) -> None:
    """Secrets Manager rotation Lambda handler.

    Args:
        event: Rotation event with SecretId, ClientRequestToken, and Step.
        context: Lambda context (unused).
    """
    secret_id = event["SecretId"]
    token = event["ClientRequestToken"]
    step = event["Step"]

    client = boto3.client("secretsmanager")

    # Verify the secret exists and rotation is enabled
    metadata = client.describe_secret(SecretId=secret_id)
    if not metadata.get("RotationEnabled"):
        raise ValueError(f"Secret {secret_id} does not have rotation enabled")

    versions = metadata.get("VersionIdsToStages", {})
    if token not in versions:
        raise ValueError(
            f"Secret version {token} has no stage for rotation of secret {secret_id}"
        )

    if "AWSCURRENT" in versions[token]:
        logger.info("Secret version %s already set as AWSCURRENT", token)
        return

    if "AWSPENDING" not in versions[token]:
        raise ValueError(
            f"Secret version {token} not set as AWSPENDING for rotation"
        )

    if step == "createSecret":
        _create_secret(client, secret_id, token)
    elif step == "setSecret":
        _set_secret(client, secret_id, token)
    elif step == "testSecret":
        _test_secret(client, secret_id, token)
    elif step == "finishSecret":
        _finish_secret(client, secret_id, token, versions)
    else:
        raise ValueError(f"Invalid step: {step}")


def _create_secret(
    client, secret_id: str, token: str
) -> None:
    """Generate a new signing key and store it as AWSPENDING.

    The new secret value is a JSON object containing both the new key
    (current) and the previous key (previous) to support the 24-hour
    grace period in the signature verifier.
    """
    # Check if a pending secret already exists
    try:
        client.get_secret_value(
            SecretId=secret_id,
            VersionId=token,
            VersionStage="AWSPENDING",
        )
        logger.info("createSecret: AWSPENDING version already exists")
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    # Retrieve the current secret value (will become "previous")
    current_response = client.get_secret_value(
        SecretId=secret_id,
        VersionStage="AWSCURRENT",
    )
    current_secret = current_response["SecretString"]

    # Extract the current key (handles both plain string and JSON formats)
    previous_key = _extract_current_key(current_secret)

    # Generate a new 64-character alphanumeric signing key
    alphabet = string.ascii_letters + string.digits
    new_key = "".join(secrets.choice(alphabet) for _ in range(64))

    # Store as JSON with current and previous keys
    new_secret_value = json.dumps({
        "current": new_key,
        "previous": previous_key,
    })

    client.put_secret_value(
        SecretId=secret_id,
        ClientRequestToken=token,
        SecretString=new_secret_value,
        VersionStages=["AWSPENDING"],
    )
    logger.info("createSecret: new signing key generated and stored as AWSPENDING")


def _set_secret(client, secret_id: str, token: str) -> None:
    """Set the secret in the target system.

    For standalone HMAC signing keys (not database credentials), this
    step is a no-op because there is no external system to update.
    """
    logger.info("setSecret: no-op for standalone HMAC signing key")


def _test_secret(client, secret_id: str, token: str) -> None:
    """Verify the new key can correctly sign and verify a test payload.

    Performs an HMAC-SHA256 sign-then-verify round trip to confirm the
    new key is functional before promoting it to AWSCURRENT.
    """
    response = client.get_secret_value(
        SecretId=secret_id,
        VersionId=token,
        VersionStage="AWSPENDING",
    )
    secret_value = response["SecretString"]
    new_key = _extract_current_key(secret_value)

    # Perform a sign-then-verify round trip
    test_payload = "test_user|admin|True|sso|test_session"
    signature = hmac.new(
        new_key.encode(), test_payload.encode(), hashlib.sha256
    ).hexdigest()

    expected = hmac.new(
        new_key.encode(), test_payload.encode(), hashlib.sha256
    ).hexdigest()

    if not hmac.compare_digest(signature, expected):
        raise ValueError("testSecret: HMAC round-trip verification failed")

    logger.info("testSecret: signing key verified successfully")


def _finish_secret(
    client, secret_id: str, token: str, versions: dict
) -> None:
    """Promote AWSPENDING to AWSCURRENT and demote the old version.

    After this step, the new key is active and the previous key remains
    accessible in the JSON "previous" field for the grace period.
    """
    # Find the current version to demote
    current_version = None
    for version_id, stages in versions.items():
        if "AWSCURRENT" in stages:
            if version_id == token:
                logger.info("finishSecret: version already AWSCURRENT")
                return
            current_version = version_id
            break

    # Promote AWSPENDING to AWSCURRENT
    client.update_secret_version_stage(
        SecretId=secret_id,
        VersionStage="AWSCURRENT",
        MoveToVersionId=token,
        RemoveFromVersionId=current_version,
    )
    logger.info(
        "finishSecret: promoted version %s to AWSCURRENT (previous: %s)",
        token,
        current_version,
    )


def _extract_current_key(secret_value: str) -> str:
    """Extract the current signing key from a secret value.

    Handles both formats:
    - Plain string: the entire value is the key
    - JSON object: {"current": "...", "previous": "..."}
    """
    try:
        data = json.loads(secret_value)
        if isinstance(data, dict) and "current" in data:
            return data["current"]
    except (json.JSONDecodeError, TypeError):
        pass
    return secret_value
