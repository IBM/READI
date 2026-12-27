"""Tests for the secrets and credential detector pack.

Every secret in this module is synthetic and generated for testing only.
"""

from __future__ import annotations

import base64
import re

import pytest

from risk_assessment.masking.play import Play, PlayConfigurationError
from risk_assessment.secrets import (
    SecretDetector,
    SecretScanner,
    SecretsEntityExtractor,
    is_placeholder,
    mask_secrets,
    scan_secrets,
    shannon_entropy,
)

# Fixtures are assembled from fragments so that no complete credential is
# present in the source file (and trip secret scanners).
AWS_KEY_ID = "AKIA" + "ABCDEFGHIJKLMNOP"  # pragma: allowlist secret
AWS_SECRET = "abcdEFGHijklMNOP" + "qrstUVWXyz0123456789ABCD"  # pragma: allowlist secret
GITHUB_TOKEN = "ghp_" + "a1" * 18  # pragma: allowlist secret
SLACK_TOKEN = "xoxb-" + "123456789012-" * 2 + "abcdefghijklmnopqrstuvwx"  # pragma: allowlist secret
GOOGLE_API_KEY = "AIza" + "A1" * 17 + "B"  # pragma: allowlist secret
STRIPE_KEY = "sk_live_" + "ab12" * 6  # pragma: allowlist secret
PRIVATE_KEY = (
    "-----BEGIN RSA " + "PRIVATE KEY-----\n"  # pragma: allowlist secret
    "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8" + "Qu\n"  # pragma: allowlist secret
    "-----END RSA " + "PRIVATE KEY-----"  # pragma: allowlist secret
)
ENV_VALUE = "abcd1234" + "efgh5678"  # pragma: allowlist secret
GENERIC_VALUE = "a1b2c3d4" + "e5f6g7h8"  # pragma: allowlist secret
CONNECTION_URI = "postgres://user:" + "s3cr3tPass" + "@db.example.com:5432/app"  # pragma: allowlist secret
CONNECTION_MATCH = "postgres://user:" + "s3cr3tPass" + "@db.example.com:5432"  # pragma: allowlist secret


def _b64url(payload: bytes) -> str:
    return base64.urlsafe_b64encode(payload).rstrip(b"=").decode()


def _jwt(header: bytes) -> str:
    payload = _b64url(b'{"sub":"1234567890"}')
    signature = "A" * 20
    return f"{_b64url(header)}.{payload}.{signature}"


class TestBuiltinDetectors:
    def test_aws_access_key_id(self):
        findings = scan_secrets(f"aws key {AWS_KEY_ID} here")

        assert len(findings) == 1
        assert findings[0].secret_type == "AWSAccessKeyID"
        assert findings[0].text == AWS_KEY_ID
        assert findings[0].detector == "aws_access_key_id"
        assert findings[0].confidence == 0.97

    def test_aws_secret_access_key(self):
        findings = scan_secrets(f'aws_secret_access_key = "{AWS_SECRET}"')

        assert [finding.secret_type for finding in findings] == ["AWSSecretAccessKey"]
        assert findings[0].text == AWS_SECRET

    def test_github_token(self):
        findings = scan_secrets(f"token: {GITHUB_TOKEN}")

        assert [finding.secret_type for finding in findings] == ["GitHubToken"]
        assert findings[0].text == GITHUB_TOKEN

    def test_slack_token(self):
        findings = scan_secrets(SLACK_TOKEN)

        assert [finding.secret_type for finding in findings] == ["SlackToken"]

    def test_google_api_key(self):
        findings = scan_secrets(GOOGLE_API_KEY)

        assert [finding.secret_type for finding in findings] == ["GoogleAPIKey"]

    def test_stripe_key(self):
        findings = scan_secrets(STRIPE_KEY)

        assert [finding.secret_type for finding in findings] == ["StripeKey"]

    def test_private_key_block(self):
        findings = scan_secrets(f"before\n{PRIVATE_KEY}\nafter")

        assert len(findings) == 1
        assert findings[0].secret_type == "PrivateKey"
        assert findings[0].text == PRIVATE_KEY

    def test_connection_string(self):
        findings = scan_secrets(CONNECTION_URI)

        assert [finding.secret_type for finding in findings] == ["ConnectionString"]
        assert findings[0].text == CONNECTION_MATCH

    def test_jwt(self):
        token = _jwt(b'{"alg":"HS256","typ":"JWT"}')

        findings = scan_secrets(token)

        assert [finding.secret_type for finding in findings] == ["JSONWebToken"]
        assert findings[0].text == token

    def test_jwt_without_alg_header_is_rejected(self):
        token = _jwt(b'{"foo":"bar"}')

        assert scan_secrets(token) == []

    def test_env_assignment(self):
        findings = scan_secrets(f"export API_TOKEN={ENV_VALUE}")

        assert [finding.secret_type for finding in findings] == ["EnvSecret"]
        assert findings[0].text == ENV_VALUE

    def test_generic_assignment(self):
        findings = scan_secrets(f'api_key = "{GENERIC_VALUE}"')

        assert [finding.secret_type for finding in findings] == ["GenericSecret"]
        assert findings[0].text == GENERIC_VALUE


class TestFalsePositiveControls:
    def test_plain_text_has_no_findings(self):
        assert scan_secrets("The quick brown fox jumps over the lazy dog.") == []

    def test_placeholder_values_are_ignored(self):
        assert scan_secrets('api_key = "' + "your_api_key_here" + '"') == []
        assert scan_secrets('password = "' + "changeme" + '"') == []

    def test_low_entropy_values_are_ignored(self):
        assert scan_secrets('api_key = "' + "a" * 16 + '"') == []
        assert scan_secrets("PASSWORD=" + "hunter2") == []

    def test_placeholder_helpers(self):
        assert is_placeholder("changeme")
        assert is_placeholder("your_api_key_here")
        assert is_placeholder("<insert_key>")
        assert not is_placeholder("a1b2c3d4e5f6g7h8")

    def test_shannon_entropy(self):
        assert shannon_entropy("") == 0.0
        assert shannon_entropy("aaaa") == 0.0
        assert shannon_entropy("abcd") == 2.0


class TestScannerCustomization:
    def test_custom_detector(self):
        detector = SecretDetector(
            name="internal_token",
            pattern=re.compile(r"\bINT-[A-Z0-9]{8}\b"),
            entity_type="InternalToken",
        )
        scanner = SecretScanner(detectors=[detector])

        findings = scanner.scan("token INT-ABC12345")

        assert [finding.secret_type for finding in findings] == ["InternalToken"]

    def test_detector_validation(self):
        with pytest.raises(ValueError, match="confidence"):
            SecretDetector(name="bad", pattern=re.compile("x"), entity_type="X", confidence=1.5)
        with pytest.raises(ValueError, match="group"):
            SecretDetector(name="bad", pattern=re.compile("x"), entity_type="X", group=-1)

    def test_findings_are_sorted_and_non_overlapping(self):
        text = f"{AWS_KEY_ID} and {GITHUB_TOKEN}"

        findings = scan_secrets(text)

        assert [finding.secret_type for finding in findings] == ["AWSAccessKeyID", "GitHubToken"]
        assert findings[0].end <= findings[1].start


class TestIntegrations:
    def test_mask_secrets(self):
        assert mask_secrets(f"aws key {AWS_KEY_ID}") == "aws key XXX"

    def test_mask_secrets_with_custom_action(self):
        masked = mask_secrets(
            f"aws key {AWS_KEY_ID}",
            action=lambda entity_type, text: f"[{entity_type}]",
        )

        assert masked == "aws key [AWSAccessKeyID]"

    def test_secrets_entity_extractor(self):
        entities = SecretsEntityExtractor().extract(f"key {AWS_KEY_ID}")

        assert len(entities) == 1
        assert entities[0].entity_type == "AWSAccessKeyID"
        assert entities[0].source == frozenset({"SECRETS"})
        assert entities[0].start == 4

    def test_play_secrets_cue(self):
        policy = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "secrets"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    }
                ],
            }
        }

        assert Play.from_dict(policy).run(f"key {AWS_KEY_ID}") == "key XXX"

    def test_play_secrets_cue_entity_type_filter(self):
        policy = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "secrets", "entity_types": ["GitHubToken"]},
                        "next": {"scene": "mask", "disguise": "redact"},
                    }
                ],
            }
        }

        masked = Play.from_dict(policy).run(f"{AWS_KEY_ID} {GITHUB_TOKEN}")

        assert AWS_KEY_ID in masked
        assert GITHUB_TOKEN not in masked
        assert masked.endswith("XXX")

    def test_play_secrets_cue_rejects_invalid_entity_types(self):
        policy = {
            "root": {
                "scene": "text",
                "cues": [
                    {
                        "select": {"type": "secrets", "entity_types": "GitHubToken"},
                        "next": {"scene": "mask", "disguise": "redact"},
                    }
                ],
            }
        }

        with pytest.raises(PlayConfigurationError, match="entity_types"):
            Play.from_dict(policy)
