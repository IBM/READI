"""Column-name and sampled-value PII detectors.

Metadata detection is cheap and runs on every column. Sample detection runs
only on values read from the database; values are classified in memory and
never leave the scanner, so reports contain counts, not raw PII.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class MetadataRule:
    """A column-name pattern mapped to a PII type."""

    pii_type: str
    pattern: re.Pattern[str]


METADATA_RULES: tuple[MetadataRule, ...] = (
    MetadataRule("Email", re.compile(r"e_?mail")),
    MetadataRule("Phone", re.compile(r"phone|mobile|telephone|cell_?phone|^fax$|fax_?number")),
    MetadataRule("NationalIdentity", re.compile(r"ssn|social_?security|national_?insurance|^nin$|tax_?id")),
    MetadataRule(
        "Person",
        re.compile(
            r"first_?name|last_?name|sur_?name|full_?name|given_?name|family_?name"
            r"|customer_?name|contact_?name|^name$"
        ),
    ),
    MetadataRule(
        "Address",
        re.compile(
            r"^address$|address_?line|street|^city$|zip_?code|postal_?code"
            r"|mailing_?address|home_?address|billing_?address|shipping_?address|^zip$|^state$|^country$"
        ),
    ),
    MetadataRule("DateOfBirth", re.compile(r"date_?of_?birth|birth_?date|^dob$|birthday")),
    MetadataRule(
        "Financial",
        re.compile(r"credit_?card|card_?number|^cvv$|iban|bank_?account|account_?number|routing_?number|salary|income"),
    ),
    MetadataRule("IPAddress", re.compile(r"ip_?address|^ip$|ipv4|ipv6")),
    MetadataRule("GovernmentID", re.compile(r"passport|driver_?licen[cs]e|licen[cs]e_?(number|no)")),
    MetadataRule("Demographic", re.compile(r"gender|^sex$|ethnicity|^race$|religion|nationality")),
    MetadataRule("Credentials", re.compile(r"user_?name|user_?id|^login$|password|passwd|api_?key|secret")),
)

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PHONE_RE = re.compile(r"^\+?[0-9][0-9\s().-]{6,}[0-9]$")
_SSN_RE = re.compile(r"^\d{3}-\d{2}-\d{4}$")
_IBAN_RE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$")
_IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")


def _normalize(column: str) -> tuple[str, str]:
    normalized = re.sub(r"[^a-z0-9]+", "_", column.lower()).strip("_")
    return normalized, normalized.replace("_", "")


def detect_metadata(column: str) -> tuple[str, ...]:
    """Return PII types implied by a column name."""
    normalized, compact = _normalize(column)
    if not normalized:
        return ()
    matches = [
        rule.pii_type for rule in METADATA_RULES if rule.pattern.search(normalized) or rule.pattern.search(compact)
    ]
    return tuple(dict.fromkeys(matches))


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        value = int(char)
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _is_credit_card(value: str) -> bool:
    digits = re.sub(r"[ -]", "", value)
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    return _luhn_valid(digits)


def _is_ipv4(value: str) -> bool:
    match = _IPV4_RE.match(value)
    if match is None:
        return False
    return all(0 <= int(octet) <= 255 for octet in match.groups())


def detect_value(value: str) -> tuple[str, ...]:
    """Return PII types detected in a single sampled value."""
    text = value.strip()
    if not text:
        return ()
    matches: list[str] = []
    if _EMAIL_RE.match(text):
        matches.append("Email")
    if _SSN_RE.match(text):
        matches.append("NationalIdentity")
    is_credit_card = _is_credit_card(text)
    if is_credit_card or _IBAN_RE.match(text.upper()):
        matches.append("Financial")
    is_ipv4 = _is_ipv4(text)
    if is_ipv4:
        matches.append("IPAddress")
    if _PHONE_RE.match(text) and not _SSN_RE.match(text) and not is_credit_card and not is_ipv4:
        matches.append("Phone")
    return tuple(matches)


def detect_column(values: Iterable[str], threshold: float) -> tuple[dict[str, float], int]:
    """Classify sampled values from one column.

    Returns a mapping of PII type to the fraction of values that matched, and
    the number of values that matched at least one detector. Types below
    ``threshold`` are omitted.
    """
    counts: dict[str, int] = {}
    total = 0
    matched = 0
    for value in values:
        total += 1
        types = detect_value(value)
        if types:
            matched += 1
        for pii_type in types:
            counts[pii_type] = counts.get(pii_type, 0) + 1
    if total == 0:
        return {}, 0
    confidences = {pii_type: count / total for pii_type, count in counts.items() if count / total >= threshold}
    return confidences, matched
