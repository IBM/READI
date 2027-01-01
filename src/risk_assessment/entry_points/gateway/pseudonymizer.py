"""Request pseudonymization and response deanonymization."""

from __future__ import annotations

import re
from typing import Any

from risk_assessment.entry_points.gateway.config import GatewayPolicy
from risk_assessment.entry_points.gateway.sessions import GatewaySession
from risk_assessment.entry_points.rest.service import AsyncDetectionService


def _token_pattern(tokens: set[str]) -> re.Pattern[str] | None:
    if not tokens:
        return None
    return re.compile("|".join(re.escape(token) for token in sorted(tokens, key=len, reverse=True)))


def _selected_entities(entities: list[Any], policy: GatewayPolicy) -> list[Any]:
    """Filter by policy and drop overlapping spans."""
    filtered = [
        entity for entity in entities if policy.entity_types is None or entity.entity_type in policy.entity_types
    ]
    ordered = sorted(filtered, key=lambda entity: (entity.start, entity.end))
    selected = []
    last_end = -1
    for entity in ordered:
        if entity.start >= last_end:
            selected.append(entity)
            last_end = entity.end
    return selected


async def pseudonymize_text(
    service: AsyncDetectionService,
    session: GatewaySession,
    text: str,
    policy: GatewayPolicy,
) -> tuple[str, dict[str, int]]:
    """Replace detected entities with session-stable surrogate tokens."""
    if not text:
        return text, {}

    detection = await service.detect(text)
    selected = _selected_entities(detection.entities, policy)
    counts: dict[str, int] = {}
    masked = text
    for entity in reversed(selected):
        token = session.vault.get_or_create(entity.entity_type, entity.text)
        session.remember(token)
        masked = masked[: entity.start] + token + masked[entity.end :]
        counts[entity.entity_type] = counts.get(entity.entity_type, 0) + 1
    return masked, counts


async def pseudonymize_messages(
    service: AsyncDetectionService,
    session: GatewaySession,
    messages: list[Any],
    policy: GatewayPolicy,
) -> tuple[list[Any], dict[str, int]]:
    """Pseudonymize the text content of OpenAI-style chat messages."""
    pseudonymized: list[Any] = []
    totals: dict[str, int] = {}
    for message in messages:
        if not isinstance(message, dict):
            pseudonymized.append(message)
            continue
        content = message.get("content")
        if isinstance(content, str):
            new_content, counts = await pseudonymize_text(service, session, content, policy)
            for entity_type, count in counts.items():
                totals[entity_type] = totals.get(entity_type, 0) + count
            pseudonymized.append({**message, "content": new_content})
        elif isinstance(content, list):
            new_parts = []
            for part in content:
                if isinstance(part, dict) and part.get("type") == "text" and isinstance(part.get("text"), str):
                    new_text, counts = await pseudonymize_text(service, session, part["text"], policy)
                    for entity_type, count in counts.items():
                        totals[entity_type] = totals.get(entity_type, 0) + count
                    new_parts.append({**part, "text": new_text})
                else:
                    new_parts.append(part)
            pseudonymized.append({**message, "content": new_parts})
        else:
            pseudonymized.append(message)
    return pseudonymized, totals


def deanonymize_text(session: GatewaySession, text: str) -> str:
    """Replace session tokens in ``text`` with their original values."""
    pattern = _token_pattern(session.tokens)
    if pattern is None or not text:
        return text

    def replace(match: re.Match[str]) -> str:
        entry = session.vault.resolve(match.group(0))
        return entry.original_text if entry is not None else match.group(0)

    return pattern.sub(replace, text)


class StreamingDeanonymizer:
    """Incrementally deanonymize text without splitting surrogate tokens.

    A trailing fragment that could be the prefix of a known token is held
    until the next chunk completes it.  ``flush`` releases any remainder at
    end of input.
    """

    def __init__(self, session: GatewaySession) -> None:
        self.session = session
        self.buffer = ""

    def feed(self, text: str) -> str:
        """Add a chunk and return the safe, deanonymized prefix."""
        self.buffer += text
        emit_end = self._safe_end()
        if emit_end <= 0:
            return ""
        emitted = deanonymize_text(self.session, self.buffer[:emit_end])
        self.buffer = self.buffer[emit_end:]
        return emitted

    def flush(self) -> str:
        """Release all remaining text at end of input."""
        emitted = deanonymize_text(self.session, self.buffer)
        self.buffer = ""
        return emitted

    def _safe_end(self) -> int:
        tokens = self.session.tokens
        if not tokens or not self.buffer:
            return len(self.buffer)

        # Only a suffix after the last complete token can be a partial token;
        # suffixes inside a complete token are already accounted for.
        last_complete_end = 0
        pattern = _token_pattern(tokens)
        if pattern is not None:
            for match in pattern.finditer(self.buffer):
                last_complete_end = match.end()

        max_length = max(len(token) for token in tokens)
        scan_from = max(last_complete_end, len(self.buffer) - max_length)
        partial_start = len(self.buffer)
        for token in tokens:
            for start in range(scan_from, len(self.buffer)):
                suffix = self.buffer[start:]
                if len(suffix) < len(token) and token.startswith(suffix):
                    partial_start = min(partial_start, start)
                    break
        return partial_start
