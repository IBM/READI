"""Streaming redaction contract for the REST API.

The streaming endpoint accepts text incrementally and emits redacted segments
as soon as they are *safe*: a segment is only released when no entity can
still grow into it.  Two rules define a safe boundary:

1. **Entity rule** — a boundary never falls strictly inside a detected
   entity.  Entities that cross the current end of the buffer are held back
   until they complete.
2. **Token rule** — a boundary never splits a whitespace-delimited token.
   Emails, URLs, IP addresses and keys contain no whitespace, so they are
   always held and redacted whole, even when longer than the window.

To bound latency, at most ``trailing_window`` characters are held back once
the buffer is large enough.  A multi-token entity longer than
``trailing_window`` (for example a long postal address) can, however, be
split across ``chunk`` events; the final ``done`` event always carries the
authoritative, fully redacted text and detection report.

The module is transport-agnostic: :class:`StreamingRedactor` is a synchronous
state machine, and the REST layer adapts it to Server-Sent Events.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

DEFAULT_TRAILING_WINDOW = 256
MAX_TRAILING_WINDOW = 65_536


@dataclass(frozen=True, slots=True)
class DetectedSpan:
    """A detected entity span, using offsets relative to the analysed text."""

    entity_type: str
    start: int
    end: int
    confidence: float | None = None
    sources: tuple[str, ...] = ()
    text: str = ""


@dataclass(frozen=True, slots=True)
class StreamSegment:
    """One redacted, contiguous piece of the input stream.

    Attributes:
        index: Zero-based segment index.
        start: Absolute start offset in the original stream.
        end: Absolute end offset (exclusive) in the original stream.
        masked_text: The redacted text for ``start:end``.
        entities: Entities redacted inside this segment, with absolute
            offsets in the original stream.
    """

    index: int
    start: int
    end: int
    masked_text: str
    entities: tuple[DetectedSpan, ...] = ()


Detector = Callable[[str], Sequence[DetectedSpan]]
MaskAction = Callable[[str, str], str]


def _is_space(char: str) -> bool:
    """Return True for whitespace characters (token separators)."""
    return char.isspace()


class StreamingRedactor:
    """Incremental, boundary-safe redaction state machine.

    Args:
        detect: Callable returning entity spans for a piece of text.
        mask: ``(entity_type, entity_text) -> replacement`` masking action.
        trailing_window: Maximum number of characters held back while
            waiting for entities to complete.  Must be non-negative.

    The concatenation of all emitted ``masked_text`` values, including the
    final flush, is exactly the redaction of the full input whenever every
    multi-token entity spans at most ``trailing_window`` characters
    (single-token entities are always safe).  Regardless, the final flush
    always redacts every entity the detector reports.
    """

    def __init__(
        self,
        detect: Detector,
        mask: MaskAction,
        *,
        trailing_window: int = DEFAULT_TRAILING_WINDOW,
    ) -> None:
        if trailing_window < 0:
            raise ValueError("trailing_window must be non-negative")
        self._detect = detect
        self._mask = mask
        self._trailing_window = trailing_window
        self._buffer = ""
        self._base = 0
        self._next_index = 0
        self._masked_parts: list[str] = []
        self._entities: list[DetectedSpan] = []

    @property
    def buffered_chars(self) -> int:
        """Number of characters currently held back."""
        return len(self._buffer)

    @property
    def masked_text(self) -> str:
        """Authoritative redaction of all input seen so far."""
        return "".join(self._masked_parts)

    @property
    def entities(self) -> tuple[DetectedSpan, ...]:
        """All redacted entities, with absolute stream offsets."""
        return tuple(self._entities)

    @property
    def chunk_count(self) -> int:
        """Number of segments emitted so far."""
        return self._next_index

    def feed(self, text: str) -> list[StreamSegment]:
        """Add text to the stream and return any newly safe segments."""
        if not text:
            return []
        self._buffer += text
        return self._emit(final=False)

    def finish(self) -> list[StreamSegment]:
        """Flush the remaining buffer at end of input."""
        return self._emit(final=True)

    def _emit(self, *, final: bool) -> list[StreamSegment]:
        segments: list[StreamSegment] = []
        while self._buffer:
            spans = sorted(self._detect(self._buffer), key=lambda span: (span.start, span.end))
            if final:
                emit_end = len(self._buffer)
            else:
                limit = max(0, len(self._buffer) - self._trailing_window)
                if limit == 0:
                    break
                emit_end = self._safe_end(spans, limit)
                if emit_end <= 0:
                    break

            masked, redacted = self._mask_prefix(self._buffer, spans, emit_end)
            segment = StreamSegment(
                index=self._next_index,
                start=self._base,
                end=self._base + emit_end,
                masked_text=masked,
                entities=tuple(redacted),
            )
            segments.append(segment)
            self._masked_parts.append(masked)
            self._entities.extend(redacted)
            self._next_index += 1
            self._buffer = self._buffer[emit_end:]
            self._base += emit_end

            if not final:
                break
        return segments

    def _safe_end(self, spans: Sequence[DetectedSpan], limit: int) -> int:
        """Largest safe emission offset at or before ``limit``."""
        emit_end = limit

        # Entity rule: never split a detected entity.
        for span in spans:
            if span.start < emit_end < span.end:
                emit_end = span.start

        # Token rule: never split a whitespace-delimited token.
        if (
            0 < emit_end < len(self._buffer)
            and not _is_space(self._buffer[emit_end - 1])
            and not _is_space(self._buffer[emit_end])
        ):
            token_start = emit_end
            while token_start > 0 and not _is_space(self._buffer[token_start - 1]):
                token_start -= 1
            emit_end = token_start

        # The token adjustment may have moved the boundary into an entity.
        for span in spans:
            if span.start < emit_end < span.end:
                emit_end = span.start

        return emit_end

    def _mask_prefix(
        self,
        text: str,
        spans: Sequence[DetectedSpan],
        emit_end: int,
    ) -> tuple[str, list[DetectedSpan]]:
        """Redact the entities fully contained in ``text[:emit_end]``."""
        inside = [span for span in spans if span.end <= emit_end]
        masked = text[:emit_end]
        for span in reversed(inside):
            replacement = self._mask(span.entity_type, text[span.start : span.end])
            masked = masked[: span.start] + replacement + masked[span.end :]

        absolute = [
            DetectedSpan(
                entity_type=span.entity_type,
                start=self._base + span.start,
                end=self._base + span.end,
                confidence=span.confidence,
                sources=span.sources,
                text=span.text,
            )
            for span in inside
        ]
        return masked, absolute
