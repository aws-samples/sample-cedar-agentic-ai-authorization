# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0

"""Unit tests for JWT claim extraction from API Gateway Cognito authorizer.

Validates that verified JWT claims in requestContext.authorizer.claims
are correctly mapped to Cedar context attributes.
"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

import pytest

_project_root = Path(__file__).resolve().parent.parent.parent
_lambda_dir = _project_root / "lambda"
if str(_lambda_dir) not in sys.path:
    sys.path.insert(0, str(_lambda_dir))

_jwt_mod = importlib.import_module("mcp_adapter.jwt_extractor")
extract_user_context_from_jwt = _jwt_mod.extract_user_context_from_jwt


# ---------------------------------------------------------------------------
# Helper: build API Gateway event with Cognito authorizer claims
# ---------------------------------------------------------------------------


def _make_event_with_claims(claims: dict) -> dict:
    """Build a minimal API Gateway proxy event with authorizer claims."""
    return {
        "requestContext": {
            "authorizer": {
                "claims": claims,
            },
        },
        "body": "{}",
    }


# ---------------------------------------------------------------------------
# Tests: Successful extraction
# ---------------------------------------------------------------------------


class TestSuccessfulExtraction:
    """Test JWT claim extraction with complete and valid claims."""

    def test_extracts_all_fields_from_standard_claims(self):
        """Standard Cognito claims are mapped correctly."""
        claims = {
            "sub": "user-123-abc",
            "custom:role": "admin",
            "amr": '["pwd", "mfa"]',
            "sid": "session-xyz-001",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.user_id == "user-123-abc"
        assert result.role == "admin"
        assert result.mfa_verified is True
        assert result.session_id == "session-xyz-001"

    def test_role_from_cognito_groups(self):
        """Role extracted from cognito:groups when custom:role is absent."""
        claims = {
            "sub": "user-456",
            "cognito:groups": "finance_manager,viewers",
            "amr": '["pwd"]',
            "sid": "sess-002",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.role == "finance_manager"

    def test_role_from_role_claim(self):
        """Role extracted from standard 'role' claim as fallback."""
        claims = {
            "sub": "user-789",
            "role": "support",
            "amr": '["pwd"]',
            "sid": "sess-003",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.role == "support"

    def test_mfa_verified_with_totp_in_amr(self):
        """MFA detected when amr contains 'totp'."""
        claims = {
            "sub": "user-mfa",
            "custom:role": "admin",
            "amr": '["pwd", "sw:totp"]',
            "sid": "sess-mfa",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.mfa_verified is True

    def test_mfa_not_verified_password_only(self):
        """MFA not verified when amr only contains 'pwd'."""
        claims = {
            "sub": "user-nomfa",
            "custom:role": "support",
            "amr": '["pwd"]',
            "sid": "sess-nomfa",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.mfa_verified is False

    def test_mfa_verified_from_amr_list(self):
        """MFA detected when amr is a native list (not JSON string)."""
        claims = {
            "sub": "user-list",
            "custom:role": "admin",
            "amr": ["pwd", "mfa"],
            "sid": "sess-list",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.mfa_verified is True

    def test_session_id_from_jti_fallback(self):
        """Session ID extracted from jti when sid is absent."""
        claims = {
            "sub": "user-jti",
            "custom:role": "admin",
            "amr": '["pwd", "mfa"]',
            "jti": "jwt-unique-id-123",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.session_id == "jwt-unique-id-123"

    def test_session_id_from_event_id_fallback(self):
        """Session ID extracted from event_id when sid and jti are absent."""
        claims = {
            "sub": "user-event",
            "custom:role": "admin",
            "amr": '["pwd", "mfa"]',
            "event_id": "cognito-event-456",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.session_id == "cognito-event-456"

    def test_authentication_method_from_amr_string(self):
        """Authentication method is the raw amr string."""
        claims = {
            "sub": "user-auth",
            "custom:role": "admin",
            "amr": '["pwd", "sw:totp"]',
            "sid": "sess-auth",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert "pwd" in result.authentication_method or "totp" in result.authentication_method

    def test_authentication_method_from_amr_list(self):
        """Authentication method joined from amr list."""
        claims = {
            "sub": "user-auth-list",
            "custom:role": "admin",
            "amr": ["pwd", "mfa"],
            "sid": "sess-auth-list",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.authentication_method == "pwd,mfa"

    def test_mfa_verified_from_custom_attribute(self):
        """MFA verified via custom:mfa_verified when amr is absent."""
        claims = {
            "sub": "user-custom-mfa",
            "custom:role": "admin",
            "custom:mfa_verified": "true",
            "sid": "sess-custom-mfa",
        }
        event = _make_event_with_claims(claims)
        result = extract_user_context_from_jwt(event)

        assert result is not None
        assert result.mfa_verified is True


# ---------------------------------------------------------------------------
# Tests: Returns None when no claims available
# ---------------------------------------------------------------------------


class TestNoClaims:
    """Test that extraction returns None when no JWT claims are present."""

    def test_no_request_context(self):
        """Returns None when requestContext is missing."""
        event = {"body": "{}"}
        assert extract_user_context_from_jwt(event) is None

    def test_no_authorizer(self):
        """Returns None when authorizer is missing."""
        event = {"requestContext": {}, "body": "{}"}
        assert extract_user_context_from_jwt(event) is None

    def test_no_claims_in_authorizer(self):
        """Returns None when claims dict is empty."""
        event = {"requestContext": {"authorizer": {"claims": {}}}, "body": "{}"}
        assert extract_user_context_from_jwt(event) is None

    def test_authorizer_not_dict(self):
        """Returns None when authorizer is not a dict."""
        event = {"requestContext": {"authorizer": "invalid"}, "body": "{}"}
        assert extract_user_context_from_jwt(event) is None


# ---------------------------------------------------------------------------
# Tests: Incomplete claims (returns None gracefully)
# ---------------------------------------------------------------------------


class TestIncompleteClaims:
    """Test graceful handling of incomplete JWT claims."""

    def test_missing_sub_returns_none(self):
        """Returns None when sub claim is missing."""
        claims = {
            "custom:role": "admin",
            "amr": '["pwd"]',
            "sid": "sess-001",
        }
        event = _make_event_with_claims(claims)
        assert extract_user_context_from_jwt(event) is None

    def test_missing_role_returns_none(self):
        """Returns None when no role claim is available."""
        claims = {
            "sub": "user-no-role",
            "amr": '["pwd"]',
            "sid": "sess-002",
        }
        event = _make_event_with_claims(claims)
        assert extract_user_context_from_jwt(event) is None

    def test_missing_session_id_returns_none(self):
        """Returns None when no session ID claim is available."""
        claims = {
            "sub": "user-no-sid",
            "custom:role": "admin",
            "amr": '["pwd"]',
        }
        event = _make_event_with_claims(claims)
        assert extract_user_context_from_jwt(event) is None
