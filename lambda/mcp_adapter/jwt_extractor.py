# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""JWT claim extraction for originating user context.

Validates a signed JWT from the API Gateway event (Authorization header
or Cognito authorizer claims) and maps token claims to Cedar context
attributes as described in the blog architecture:

    JWT sub claim         -> context.originating_user.user_id
    JWT role claim        -> context.originating_user.role
    JWT amr claim (MFA)   -> context.originating_user.mfa_verified
    JWT amr claim         -> context.originating_user.authentication_method
    JWT sid claim         -> context.originating_user.session_id

When the Cognito authorizer has already validated the token at API Gateway,
the verified claims are available in event.requestContext.authorizer.claims.
This module extracts user context from those pre-verified claims, avoiding
redundant signature verification in the Lambda.

For deployments without a Cognito authorizer (IAM auth path), this module
falls back to extracting user context from the MCP _meta.user_context field.

Validates: Requirements 2.1, 5.2
"""

from __future__ import annotations

import importlib
import logging
from typing import Any, Optional

logger = logging.getLogger(__name__)

_parser_mod = importlib.import_module("mcp_adapter.mcp_parser")
UserContext = _parser_mod.UserContext


class JwtExtractionError(Exception):
    """Raised when JWT claims cannot be extracted or are incomplete."""

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


def extract_user_context_from_jwt(event: dict[str, Any]) -> Optional[UserContext]:
    """Extract originating user context from verified JWT claims.

    Amazon API Gateway with a Cognito Authorizer validates the JWT
    signature against the user pool's public keys and passes verified
    claims in event.requestContext.authorizer.claims. This function
    maps those claims to the Cedar context attributes.

    Claim mapping:
        sub                         -> user_id
        custom:role OR cognito:groups -> role
        amr (contains MFA method)   -> mfa_verified = True
        amr                         -> authentication_method
        sid OR custom:session_id    -> session_id

    Args:
        event: The API Gateway proxy integration event.

    Returns:
        UserContext if JWT claims are available and complete, None otherwise.
    """
    claims = _extract_claims_from_event(event)
    if claims is None:
        return None

    try:
        user_id = _extract_user_id(claims)
        role = _extract_role(claims)
        mfa_verified = _extract_mfa_verified(claims)
        authentication_method = _extract_authentication_method(claims)
        session_id = _extract_session_id(claims)

        return UserContext(
            user_id=user_id,
            role=role,
            mfa_verified=mfa_verified,
            authentication_method=authentication_method,
            session_id=session_id,
        )
    except JwtExtractionError as exc:
        logger.warning("JWT claim extraction incomplete: %s", exc.message)
        return None


def _extract_claims_from_event(event: dict[str, Any]) -> Optional[dict[str, Any]]:
    """Extract verified claims from the API Gateway event.

    API Gateway Cognito authorizer places verified JWT claims in:
    event.requestContext.authorizer.claims

    Returns None if no claims are present (e.g., IAM auth path).
    """
    request_context = event.get("requestContext")
    if not isinstance(request_context, dict):
        return None

    authorizer = request_context.get("authorizer")
    if not isinstance(authorizer, dict):
        return None

    claims = authorizer.get("claims")
    if not isinstance(claims, dict) or not claims:
        return None

    return claims


def _extract_user_id(claims: dict[str, Any]) -> str:
    """Extract user_id from JWT sub claim.

    The 'sub' claim is the unique identifier for the authenticated user
    issued by the OIDC-compliant identity provider.
    """
    sub = claims.get("sub")
    if not sub or not isinstance(sub, str):
        raise JwtExtractionError("Missing required 'sub' claim in JWT")
    return sub


def _extract_role(claims: dict[str, Any]) -> str:
    """Extract role from JWT claims.

    Checks in order:
    1. custom:role - Custom Cognito attribute
    2. cognito:groups - First group as role (common pattern)
    3. role - Standard custom claim
    """
    # Check custom:role attribute
    role = claims.get("custom:role")
    if role and isinstance(role, str):
        return role

    # Check cognito:groups (comma-separated or first element)
    groups = claims.get("cognito:groups")
    if groups:
        if isinstance(groups, str):
            # Groups can be comma-separated in some configurations
            return groups.split(",")[0].strip()
        if isinstance(groups, list) and groups:
            return str(groups[0])

    # Check standard 'role' claim
    role = claims.get("role")
    if role and isinstance(role, str):
        return role

    raise JwtExtractionError(
        "Missing role claim: expected 'custom:role', 'cognito:groups', or 'role'"
    )


def _extract_mfa_verified(claims: dict[str, Any]) -> bool:
    """Extract MFA verification status from JWT amr claim.

    The Authentication Methods References (amr) claim contains a list of
    authentication methods used. If it includes a TOTP or MFA method
    identifier, the user has completed multi-factor authentication.

    Amazon Cognito includes amr values such as:
    - "pwd" for password authentication
    - "mfa" for TOTP MFA
    - "sw:totp" for software TOTP

    Returns True if any MFA method is present in the amr claim.
    """
    amr = claims.get("amr")

    if amr is None:
        # Check alternative Cognito-specific claim
        token_use = claims.get("token_use")
        # If auth_time exists and custom:mfa_verified is set
        mfa_custom = claims.get("custom:mfa_verified")
        if mfa_custom and str(mfa_custom).lower() in ("true", "1", "yes"):
            return True
        return False

    # amr can be a JSON string representation of a list or a list
    if isinstance(amr, str):
        amr_lower = amr.lower()
        return any(
            method in amr_lower
            for method in ("mfa", "totp", "sw:totp", "otp", "hwk")
        )

    if isinstance(amr, list):
        amr_values = [str(v).lower() for v in amr]
        mfa_methods = {"mfa", "totp", "sw:totp", "otp", "hwk"}
        return bool(mfa_methods.intersection(amr_values))

    return False


def _extract_authentication_method(claims: dict[str, Any]) -> str:
    """Extract authentication method from JWT amr claim.

    Maps the amr claim to a human-readable authentication method string.
    Defaults to "password" if no amr claim is present.
    """
    amr = claims.get("amr")

    if amr is None:
        return "password"

    if isinstance(amr, str):
        # Return the raw amr string
        return amr

    if isinstance(amr, list):
        # Join multiple methods
        methods = [str(v) for v in amr if v]
        if methods:
            return ",".join(methods)

    return "password"


def _extract_session_id(claims: dict[str, Any]) -> str:
    """Extract session_id from JWT claims.

    Checks in order:
    1. sid - Standard session ID claim
    2. custom:session_id - Custom Cognito attribute
    3. jti - JWT ID as fallback (unique per token)
    4. event_id - Cognito event ID
    """
    sid = claims.get("sid")
    if sid and isinstance(sid, str):
        return sid

    custom_sid = claims.get("custom:session_id")
    if custom_sid and isinstance(custom_sid, str):
        return custom_sid

    jti = claims.get("jti")
    if jti and isinstance(jti, str):
        return jti

    event_id = claims.get("event_id")
    if event_id and isinstance(event_id, str):
        return event_id

    raise JwtExtractionError(
        "Missing session_id claim: expected 'sid', 'custom:session_id', 'jti', or 'event_id'"
    )
