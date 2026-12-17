"""Free-text protection: detect sensitive spans and swap them for tokens.

FreeTextProtector uses an injected Detector to find spans and an injected
TokenStore to mint scoped placeholders. Existing placeholders stay exactly as
they are: they are blanked out before detection (same length, so offsets hold)
and any detection is clipped around them. Tokens are minted in reading order
and spans replaced right to left, so earlier offsets stay valid. The same value in the same scope and category gets
the same token as in structured data.

Detection and replacement are separate steps (plan, then apply) so a caller
can detect everything first and mint tokens only once all text is known good.
Results hold the protected text and category counts; errors carry fixed
reasons only. Nothing is logged or stored here.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from dlp_gateway.detector import Detection, DetectionResult, Detector, DetectorError
from dlp_gateway.store import TOKEN_PATTERN, TokenScope, TokenStore

__all__ = ["FreeTextError", "FreeTextProtector", "FreeTextResult"]


class FreeTextError(Exception):
    """Free text could not be protected; reason is fixed text only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class FreeTextResult:
    """Protected text plus how many spans each category replaced."""

    text: str
    category_counts: Mapping[str, int]


class FreeTextProtector:
    """Detects and tokenizes sensitive spans in free text."""

    def __init__(self, detector: Detector, store: TokenStore) -> None:
        if not isinstance(detector, Detector) or not isinstance(store, TokenStore):
            raise FreeTextError("invalid free-text configuration")
        self._detector = detector
        self._store = store

    def plan(self, text: str) -> tuple[Detection, ...]:
        """Return the spans to replace in text; nothing is minted."""
        if not isinstance(text, str):
            raise FreeTextError("text: expected a string")
        if not text:
            return ()
        placeholders = [(m.start(), m.end()) for m in TOKEN_PATTERN.finditer(text)]
        masked = text
        for start, end in placeholders:
            masked = masked[:start] + " " * (end - start) + masked[end:]
        try:
            result = self._detector.detect(masked)
        except Exception:
            raise FreeTextError("detector failure") from None
        if not isinstance(result, DetectionResult) or result.text_length != len(text):
            raise FreeTextError("malformed detection")
        spans: list[Detection] = []
        for detection in result.detections:
            spans.extend(_outside(detection, placeholders, text))
        return tuple(spans)

    def apply(
        self, text: str, spans: tuple[Detection, ...], scope: TokenScope
    ) -> FreeTextResult:
        """Replace planned spans with tokens from scope's store mappings."""
        if not isinstance(scope, TokenScope):
            raise FreeTextError("missing token scope")
        if not isinstance(text, str):
            raise FreeTextError("text: expected a string")
        ordered = sorted(spans, key=lambda d: getattr(d, "start", -1))
        previous_end = 0
        for span in ordered:
            if not isinstance(span, Detection) or span.start < previous_end or span.end > len(text):
                raise FreeTextError("malformed detection")
            previous_end = span.end
        # Mint in reading order (first mention gets the lowest counter), then
        # replace right to left so earlier offsets stay valid.
        tokens = []
        counts: dict[str, int] = {}
        for span in ordered:
            try:
                token = self._store.get_or_create(scope, span.category, text[span.start : span.end])
            except Exception:
                raise FreeTextError("token store failure") from None
            if not isinstance(token, str) or not TOKEN_PATTERN.fullmatch(token):
                raise FreeTextError("token store failure")
            tokens.append(token)
            counts[span.category] = counts.get(span.category, 0) + 1
        protected = text
        for span, token in reversed(list(zip(ordered, tokens))):
            protected = protected[: span.start] + token + protected[span.end :]
        return FreeTextResult(protected, MappingProxyType(dict(sorted(counts.items()))))

    def protect(self, text: str, scope: TokenScope) -> FreeTextResult:
        """Plan and apply in one step."""
        return self.apply(text, self.plan(text), scope)


def _outside(
    detection: Detection, placeholders: list[tuple[int, int]], text: str
) -> list[Detection]:
    """Return the parts of detection outside placeholders, whitespace-trimmed."""
    pieces = [(detection.start, detection.end)]
    for p_start, p_end in placeholders:
        next_pieces = []
        for start, end in pieces:
            if p_end <= start or p_start >= end:
                next_pieces.append((start, end))
                continue
            if start < p_start:
                next_pieces.append((start, p_start))
            if p_end < end:
                next_pieces.append((p_end, end))
        pieces = next_pieces
    result = []
    for start, end in pieces:
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        if start < end:
            try:
                result.append(Detection(start, end, detection.category))
            except DetectorError:
                raise FreeTextError("malformed detection") from None
    return result
