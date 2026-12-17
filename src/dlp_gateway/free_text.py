"""Free-text protection: detect sensitive spans and swap them for tokens.

FreeTextProtector uses an injected Detector to find spans and an injected
KnownValueTokenStore to mint scoped placeholders. Existing placeholders stay
exactly as they are: they are blanked out before detection (same length, so offsets hold)
and any detection is clipped around them. Tokens are minted in reading order
and spans replaced right to left, so earlier offsets stay valid. The same value in the same scope and category gets
the same token as in structured data.

A known-value sweep also finds values the scope has already tokenized
(KnownValueTokenStore.known_values, optionally plus values the caller is
about to tokenize) as exact literals: no case folding or fuzzy matching, longest value
first, and a match must not continue an alphanumeric word at either end
("Blake Sample" does not match inside "Blake Samples"). Values with no letter
or digit (such as "-", "." or " ") are never swept, and a match never overlaps
a placeholder. Leading and trailing whitespace and zero-width characters are
not part of a swept value: " Blake Sample " is swept as "Blake Sample", the
matched text is minted exactly like any stored value, and the padded value
keeps its own token. So a name Presidio misses is still caught once the scope
has seen it, and other scopes' values are never consulted.

The detectors see the text with only placeholders blanked, never with known
values removed, so a known value inside a longer sensitive value (a "1001"
inside an SSN) cannot split it. Detector spans are clipped around
placeholders, then merged with known spans: overlapping spans become one span
with the category of the longest member, and on a tie the known value's
stored category wins.

Detection and replacement are separate steps (plan, then apply) so a caller
can detect everything first and mint tokens only once all text is known good.
Results hold the protected text and category counts; errors carry fixed
reasons only. Nothing is logged or stored here.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType

from dlp_gateway.detector import (
    Detection,
    DetectionResult,
    Detector,
    DetectorError,
    merge_detections,
)
from dlp_gateway.store import TOKEN_PATTERN, KnownValueTokenStore, TokenScope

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

    def __init__(self, detector: Detector, store: KnownValueTokenStore) -> None:
        if not isinstance(detector, Detector) or not isinstance(store, KnownValueTokenStore):
            raise FreeTextError("invalid free-text configuration")
        self._detector = detector
        self._store = store

    def plan(
        self,
        text: str,
        scope: TokenScope,
        extra_known: Iterable[tuple[str, str]] = (),
    ) -> tuple[Detection, ...]:
        """Return the spans to replace in text, in order; nothing is minted.

        extra_known adds (category, value) pairs the caller will tokenize in
        the same step, so they are matched like values already in the store.
        """
        if not isinstance(text, str):
            raise FreeTextError("text: expected a string")
        if not isinstance(scope, TokenScope):
            raise FreeTextError("missing token scope")
        if not text:
            return ()
        placeholders = [(m.start(), m.end()) for m in TOKEN_PATTERN.finditer(text)]
        masked = _blank(text, placeholders)
        known = _known_spans(masked, self._known(scope, extra_known), placeholders)
        try:
            result = self._detector.detect(masked)
        except Exception:
            raise FreeTextError("detector failure") from None
        if not isinstance(result, DetectionResult) or result.text_length != len(text):
            raise FreeTextError("malformed detection")
        detected = []
        for detection in result.detections:
            detected.extend(_outside(detection, placeholders, text))
        # Spans on either side of a placeholder never overlap each other, so a
        # merged span cannot cover a placeholder.
        return merge_detections([known, detected])

    def _known(
        self, scope: TokenScope, extra: Iterable[tuple[str, str]]
    ) -> list[tuple[str, str]]:
        try:
            pairs = list(self._store.known_values(scope)) + list(extra)
        except Exception:
            raise FreeTextError("token store failure") from None
        for pair in pairs:
            if not (
                isinstance(pair, tuple)
                and len(pair) == 2
                and all(isinstance(part, str) for part in pair)
            ):
                raise FreeTextError("token store failure")
        # Longest value first, then category and value, for a stable result.
        # Padding is not part of the phrase: " Blake Sample " is swept as
        # "Blake Sample", so a match does not swallow neighbouring spaces and
        # the matched text (not the padded value) is what gets tokenized. A
        # value with no letter or digit ("-", ".", " ") would match inside
        # unrelated text, so it is never swept.
        unique = {(category, _core(value)) for category, value in pairs}
        unique = {(category, value) for category, value in unique if any(c.isalnum() for c in value)}
        return sorted(unique, key=lambda pair: (-len(pair[1]), pair[0], pair[1]))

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
        return self.apply(text, self.plan(text, scope), scope)


def _core(value: str) -> str:
    """Strip leading and trailing whitespace and zero-width format characters."""
    start, end = 0, len(value)
    while start < end and _is_padding(value[start]):
        start += 1
    while end > start and _is_padding(value[end - 1]):
        end -= 1
    return value[start:end]


def _is_padding(char: str) -> bool:
    return char.isspace() or unicodedata.category(char) == "Cf"


def _blank(text: str, ranges: list[tuple[int, int]]) -> str:
    """Replace each range with spaces of the same length (offsets are kept)."""
    for start, end in ranges:
        text = text[:start] + " " * (end - start) + text[end:]
    return text


def _known_spans(
    masked: str, known: list[tuple[str, str]], placeholders: list[tuple[int, int]]
) -> list[Detection]:
    """Find exact known values in masked text; earlier (longer) values win.

    A match overlapping a placeholder range is skipped, so placeholders stay
    exactly as they are.

    Pairs whose category is not a detection category (a custom policy
    category) are skipped, so they rely on the detectors as before.
    """
    claimed: list[Detection] = []
    for category, value in known:
        try:
            Detection(0, 1, category)
        except DetectorError:
            continue
        start = masked.find(value)
        while start != -1:
            end = start + len(value)
            if (
                _at_boundary(masked, start, end)
                and not any(start < p_end and p_start < end for p_start, p_end in placeholders)
                and not any(start < other.end and other.start < end for other in claimed)
            ):
                claimed.append(Detection(start, end, category))
            start = masked.find(value, start + 1)
    return claimed


def _at_boundary(text: str, start: int, end: int) -> bool:
    """A match must not extend an alphanumeric word on either side."""
    before = start > 0 and text[start - 1].isalnum() and text[start].isalnum()
    after = end < len(text) and text[end].isalnum() and text[end - 1].isalnum()
    return not (before or after)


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
