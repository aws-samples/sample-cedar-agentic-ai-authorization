# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""CDK construct for AWS Secrets Manager HMAC-SHA256 signing key.

Creates an AWS Secrets Manager secret for the HMAC-SHA256 signing key
used to sign and verify the Originating User Context. The secret supports
automatic rotation via a custom rotation Lambda that preserves the
previous key for a 24-hour grace period.

Rotation is configured post-deployment using the AWS CLI or console to
avoid circular CDK cross-stack dependencies between KmsStack and
LambdaStack. See the deployment README for rotation setup instructions.

Validates: Requirements 7.1, 7.4
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import aws_cdk as cdk
import aws_cdk.aws_iam as iam
import aws_cdk.aws_kms as kms
import aws_cdk.aws_lambda as _lambda
import aws_cdk.aws_secretsmanager as secretsmanager
from constructs import Construct

_ROTATION_LAMBDA_DIR = str(
    Path(__file__).resolve().parent.parent / "lambda" / "rotation"
)


class ContextSigner(Construct):
    """CDK construct for the HMAC-SHA256 signing key in AWS Secrets Manager.

    Creates the signing key secret and a rotation Lambda function. The
    rotation Lambda generates a new 64-character alphanumeric key on each
    rotation cycle and stores the previous key in a JSON structure that the
    signature verifier uses during the 24-hour grace period.

    Rotation schedule is configured post-deployment to avoid circular
    cross-stack CDK dependencies. The rotation Lambda is deployed and
    granted the necessary permissions.

    Args:
        scope: CDK construct scope.
        construct_id: Logical ID for this construct.
        secret_name: AWS Secrets Manager secret name
            (default: "agent-authz/signing-key").
        rotation_days: Automatic rotation period in days (default: 90).
        encryption_key: Optional AWS KMS key for encrypting the secret.
            When provided, the secret uses this key instead of the
            default AWS-managed key.
    """

    def __init__(
        self,
        scope: Construct,
        construct_id: str,
        *,
        secret_name: str = "agent-authz/signing-key",
        rotation_days: int = 90,
        encryption_key: Optional[kms.IKey] = None,
    ) -> None:
        super().__init__(scope, construct_id)

        self.secret = secretsmanager.Secret(
            self,
            "Key",
            secret_name=secret_name,
            description="HMAC-SHA256 signing key for Originating User Context",
            generate_secret_string=secretsmanager.SecretStringGenerator(
                password_length=64,
                exclude_punctuation=True,
            ),
            encryption_key=encryption_key,
        )

        # ── Rotation Lambda ──────────────────────────────────────
        # Deployed alongside the secret. Rotation schedule is configured
        # post-deployment via AWS CLI to avoid CDK cross-stack cycles:
        #   aws secretsmanager rotate-secret \
        #     --secret-id agent-authz/signing-key \
        #     --rotation-lambda-arn <RotationFunctionArn output> \
        #     --rotation-rules AutomaticallyAfterDays=90
        self._rotation_function = _lambda.Function(
            self,
            "RotationFunction",
            runtime=_lambda.Runtime.PYTHON_3_12,
            handler="rotation_handler.handler",
            code=_lambda.Code.from_asset(_ROTATION_LAMBDA_DIR),
            timeout=cdk.Duration.seconds(30),
            description="Rotates HMAC-SHA256 signing key with previous key grace period",
        )

        # Grant the rotation Lambda permissions to manage the secret
        self._rotation_function.add_to_role_policy(
            iam.PolicyStatement(
                actions=[
                    "secretsmanager:GetSecretValue",
                    "secretsmanager:PutSecretValue",
                    "secretsmanager:DescribeSecret",
                    "secretsmanager:UpdateSecretVersionStage",
                ],
                resources=[self.secret.secret_arn],
                effect=iam.Effect.ALLOW,
            )
        )

        # Allow Secrets Manager to invoke the rotation Lambda
        self._rotation_function.add_permission(
            "SecretsManagerInvoke",
            principal=iam.ServicePrincipal("secretsmanager.amazonaws.com"),
            action="lambda:InvokeFunction",
        )

        # Output the rotation function ARN for post-deployment setup
        cdk.CfnOutput(
            cdk.Stack.of(self),
            "RotationFunctionArn",
            value=self._rotation_function.function_arn,
            description="Rotation Lambda ARN for signing key auto-rotation setup",
            export_name="MasolRotationFunctionArn",
        )

    @property
    def secret_arn(self) -> str:
        """Return the signing key secret ARN."""
        return self.secret.secret_arn

    @property
    def secret_name_value(self) -> str:
        """Return the signing key secret name."""
        return self.secret.secret_name
