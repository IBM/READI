"""Built-in detectors for common cloud keys, tokens and config formats.

All fixtures used to test these detectors are synthetic.  The patterns are
deliberately conservative: known formats use high-confidence regexes, while
generic assignments require a secret-like key name, a quoted value and a
minimum Shannon entropy.  Placeholder values (``changeme``,
``your_api_key_here``…) are filtered by the scanner.
"""

from __future__ import annotations

import base64
import binascii
import json
import re

from risk_assessment.secrets.base import SecretDetector


def _valid_jwt(value: str) -> bool:
    """Return True when ``value`` is a JWT with a decodable JSON header."""
    parts = value.split(".")
    if len(parts) != 3:
        return False
    header_segment = parts[0]
    padding = "=" * (-len(header_segment) % 4)
    try:
        header = json.loads(base64.urlsafe_b64decode(header_segment + padding))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and "alg" in header


def builtin_detectors() -> list[SecretDetector]:
    """Return the built-in secret detector pack."""
    return [
        SecretDetector(
            name="aws_access_key_id",
            pattern=re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}(?![A-Z0-9])"),
            entity_type="AWSAccessKeyID",
            confidence=0.97,
            description="AWS access key ID",
        ),
        SecretDetector(
            name="aws_secret_access_key",
            pattern=re.compile(
                r"\baws[_-]?secret[_-]?access[_-]?key\b\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})",
                re.IGNORECASE,
            ),
            entity_type="AWSSecretAccessKey",
            group=1,
            confidence=0.97,
            min_entropy=3.5,
            description="AWS secret access key assignment",
        ),
        SecretDetector(
            name="github_token",
            pattern=re.compile(
                r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_])"
            ),
            entity_type="GitHubToken",
            confidence=0.97,
            description="GitHub personal access token",
        ),
        SecretDetector(
            name="slack_token",
            pattern=re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"),
            entity_type="SlackToken",
            confidence=0.95,
            description="Slack API token",
        ),
        SecretDetector(
            name="google_api_key",
            pattern=re.compile(r"(?<![0-9A-Za-z_-])AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"),
            entity_type="GoogleAPIKey",
            confidence=0.95,
            description="Google API key",
        ),
        SecretDetector(
            name="stripe_key",
            pattern=re.compile(r"(?<![A-Za-z0-9])(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}(?![A-Za-z0-9])"),
            entity_type="StripeKey",
            confidence=0.95,
            description="Stripe secret or restricted key",
        ),
        SecretDetector(
            name="private_key_block",
            pattern=re.compile(
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----"
                r".*?"
                r"-----END (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----",
                re.DOTALL,
            ),
            entity_type="PrivateKey",
            confidence=0.99,
            description="PEM private key block",
        ),
        SecretDetector(
            name="jwt",
            pattern=re.compile(
                r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?![A-Za-z0-9_-])"
            ),
            entity_type="JSONWebToken",
            confidence=0.85,
            validator=_valid_jwt,
            description="JSON Web Token with a decodable header",
        ),
        SecretDetector(
            name="connection_string",
            pattern=re.compile(
                r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?|mssql|oracle)"
                r"://[^\s:/?#'\"]+:[^\s:/?#'\"]+@[^\s/?#'\"]+"
            ),
            entity_type="ConnectionString",
            confidence=0.9,
            description="Database or broker URI with embedded credentials",
        ),
        SecretDetector(
            name="env_assignment",
            pattern=re.compile(
                r"^[ \t]*(?:export[ \t]+)?[A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Z0-9_]*"
                r"[ \t]*=[ \t]*(['\"]?)([^\s'\"]+)\1",
                re.MULTILINE,
            ),
            entity_type="EnvSecret",
            group=2,
            confidence=0.75,
            min_entropy=3.0,
            description="Secret-like assignment in a dotenv file",
        ),
        SecretDetector(
            name="generic_assignment",
            pattern=re.compile(
                r"\b(?:api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key|auth[_-]?token|client[_-]?secret)\b"
                r"\s*[:=]\s*(['\"])([^\s'\"]{8,})\1",
                re.IGNORECASE,
            ),
            entity_type="GenericSecret",
            group=2,
            confidence=0.6,
            min_entropy=3.5,
            description="Quoted secret-like assignment in source or config",
        ),
    ]
