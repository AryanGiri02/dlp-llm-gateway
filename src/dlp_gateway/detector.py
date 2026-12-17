"""Free-text PII detection behind a small Detector interface.

A Detector returns where sensitive text is (start/end offsets plus a gateway
category such as NAME or EMAIL), never the text itself. PresidioDetector adapts
Microsoft Presidio's AnalyzerEngine (MIT) running a local spaCy model (spaCy
and en_core_web_sm are MIT); no text is sent to a hosted service or an LLM.

from_spacy_model also keeps the engine offline and quiet:
* it sets TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS="" unless the caller already set
  it, so Presidio's email recognizer uses tldextract's bundled suffix list
  instead of downloading the public list. tldextract reads this when it is
  first imported, so set it yourself if tldextract was imported earlier;
* it raises the "presidio-analyzer" logger to WARNING (stricter levels are
  kept), because that logger's DEBUG output includes raw text. The root
  logger is not touched.

Presidio and spaCy are optional: they are imported only by
PresidioDetector.from_spacy_model, so this module and its tests work without
them. A missing package or model raises a fixed DetectorError with an install
hint; the model is never downloaded implicitly.

The adapter analyzes the caller's text as given (offsets refer to it), keeps
only mapped entity types at or above the score threshold, and merges
overlapping spans so no detected character is left uncovered. Results are
ordered by offset. Text is never logged or stored, and DetectorError carries a
fixed reason only, never text or analyzer messages. Detection finds spans; it
does not decide who may see data (authorization stays with the HR system).

Detection is best effort (PDF C1a). See KNOWN_GAPS for what the real engine
missed when measured; integration must add pattern recognizers for any
synthetic formats it relies on, and must not treat "nothing detected" as
"no PII".
"""

from __future__ import annotations

import logging
import math
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

__all__ = [
    "CompositeDetector",
    "ContactNameDetector",
    "DEFAULT_ENTITY_CATEGORIES",
    "DEFAULT_SCORE_THRESHOLD",
    "Detection",
    "DetectionResult",
    "Detector",
    "DetectorError",
    "KNOWN_GAPS",
    "PatternDetector",
    "PresidioDetector",
    "SYNTHETIC_PATTERNS",
]

DEFAULT_ENTITY_CATEGORIES: Mapping[str, str] = MappingProxyType(
    {
        "PERSON": "NAME",
        "EMAIL_ADDRESS": "EMAIL",
        "PHONE_NUMBER": "PHONE",
        "US_SSN": "GOV_ID",
        "US_PASSPORT": "GOV_ID",
        "US_DRIVER_LICENSE": "GOV_ID",
        "US_ITIN": "GOV_ID",
        "UK_NINO": "GOV_ID",
        "IBAN_CODE": "BANK",
        "US_BANK_NUMBER": "BANK",
        "CREDIT_CARD": "BANK",
    }
)
"""Presidio entity type -> gateway category. SYS_ID has no Presidio entity."""

_CATEGORIES = frozenset({"NAME", "GOV_ID", "BANK", "EMAIL", "PHONE", "SYS_ID"})
# Presidio scores a phone number without context words at 0.4 (checked with
# presidio-analyzer 2.2.366), so a 0.5 default would silently drop phones.
DEFAULT_SCORE_THRESHOLD = 0.35

KNOWN_GAPS: tuple[str, ...] = (
    # Measured with presidio-analyzer 2.2.366, spaCy 3.8.21, en_core_web_sm 3.8.0.
    "email on a reserved TLD such as .test is not detected",
    "phone numbers phonenumbers rejects as invalid, such as +1-555-01xx, are not detected",
    "SSNs starting with 000 are rejected by Presidio's SSN recognizer",
    "lower-case names can be missed (for example a fully lower-case first and last name)",
    "non-Latin names (for example Polish diacritics or CJK) are missed by en_core_web_sm",
    "capitalized non-names (for example a department such as Platform) can be flagged as NAME",
    "there is no Presidio entity for internal system ids (SYS_ID)",
    "a PERSON span can swallow a neighbouring word (for example a leading verb)",
    "id-like strings such as E-12345, E-1001-X or ABC-1234 can be flagged as NAME",
    "the local E-#### SYS_ID pattern also matches other E-#### codes (for example invoice numbers)",
    "a bare 555-0100 without the +1 prefix is not detected",
    "SSNs Presidio considers invalid, such as 123-45-6789, are not detected",
    "multi-word names in emergency-contact sentences (for example 'for X as emergency contact', "
    "'Please make X my emergency contact') are often not tagged PERSON; ContactNameDetector covers these frames",
    "a name with a no-break space, line break, thin or ideographic space, or zero-width character inside it "
    "can be missed; ContactNameDetector only accepts spaces and tabs between words",
    "the known-value sweep matches exact text only: a stored value typed in another case, with other inner "
    "whitespace or format characters, or in another Unicode normalization form (NFD vs NFC) is not swept",
)
"""Measured best-effort limits; cover required synthetic formats with patterns."""

_PSL_URLS_ENV = "TLDEXTRACT_PUBLIC_SUFFIX_LIST_URLS"
_PRESIDIO_LOGGER = "presidio-analyzer"
_INSTALL_HINT = (
    "detector unavailable: install presidio-analyzer and the spaCy model "
    "en_core_web_sm"
)


class DetectorError(Exception):
    """Detection failed or was misconfigured; reason is fixed text only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True, slots=True)
class Detection:
    """One sensitive span [start, end) of the analyzed text and its category."""

    start: int
    end: int
    category: str

    def __post_init__(self) -> None:
        if not (_is_int(self.start) and _is_int(self.end) and 0 <= self.start < self.end):
            raise DetectorError("detection: invalid span")
        if self.category not in _CATEGORIES:
            raise DetectorError("detection: unknown category")


@dataclass(frozen=True, slots=True)
class DetectionResult:
    """Ordered, non-overlapping detections within a text of text_length chars."""

    text_length: int
    detections: tuple[Detection, ...] = ()

    def __post_init__(self) -> None:
        if not _is_int(self.text_length) or self.text_length < 0:
            raise DetectorError("result: invalid text length")
        detections = tuple(self.detections)
        previous_end = 0
        for detection in detections:
            if not isinstance(detection, Detection):
                raise DetectorError("result: invalid detection")
            if detection.start < previous_end or detection.end > self.text_length:
                raise DetectorError("result: spans overlap or exceed the text")
            previous_end = detection.end
        object.__setattr__(self, "detections", detections)


@runtime_checkable
class Detector(Protocol):
    """Finds sensitive spans in free text."""

    def detect(self, text: str) -> DetectionResult:
        """Return ordered, non-overlapping detections for text."""
        ...


class PresidioDetector:
    """Detector backed by an injected Presidio-compatible analyzer.

    analyzer needs analyze(text=, language=, entities=, score_threshold=)
    returning objects with entity_type, start, end and score, as Presidio's
    AnalyzerEngine does.
    """

    def __init__(
        self,
        analyzer: Any,
        *,
        language: str = "en",
        entity_categories: Mapping[str, str] = DEFAULT_ENTITY_CATEGORIES,
        score_threshold: float = DEFAULT_SCORE_THRESHOLD,
    ) -> None:
        if not callable(getattr(analyzer, "analyze", None)):
            raise DetectorError("invalid detector configuration")
        if not isinstance(language, str) or not language:
            raise DetectorError("invalid detector configuration")
        if not isinstance(entity_categories, Mapping) or not entity_categories:
            raise DetectorError("invalid detector configuration")
        for entity, category in entity_categories.items():
            if not isinstance(entity, str) or not entity or category not in _CATEGORIES:
                raise DetectorError("invalid detector configuration")
        if not _is_score(score_threshold):
            raise DetectorError("invalid detector configuration")
        self._analyzer = analyzer
        self._language = language
        self._categories = MappingProxyType(dict(entity_categories))
        self._entities = sorted(self._categories)
        self._threshold = float(score_threshold)

    def __repr__(self) -> str:
        return f"PresidioDetector(language={self._language!r}, entities={len(self._entities)})"

    @classmethod
    def from_spacy_model(
        cls,
        model_name: str = "en_core_web_sm",
        *,
        language: str = "en",
        entity_categories: Mapping[str, str] = DEFAULT_ENTITY_CATEGORIES,
        score_threshold: float = DEFAULT_SCORE_THRESHOLD,
    ) -> PresidioDetector:
        """Build Presidio's AnalyzerEngine on an installed local spaCy model.

        Raises DetectorError if presidio-analyzer, spaCy or the model is not
        installed; nothing is downloaded.
        """
        # Offline by default: an empty list stops tldextract's suffix-list
        # download. Must happen before tldextract is imported via Presidio.
        os.environ.setdefault(_PSL_URLS_ENV, "")
        # Presidio's DEBUG logs contain raw analyzed text (PII); keep them off.
        presidio_logger = logging.getLogger(_PRESIDIO_LOGGER)
        if presidio_logger.level < logging.WARNING:
            presidio_logger.setLevel(logging.WARNING)
        try:
            import spacy.util
            from presidio_analyzer import AnalyzerEngine
            from presidio_analyzer.nlp_engine import NlpEngineProvider
        except ImportError:
            raise DetectorError(_INSTALL_HINT) from None
        if not spacy.util.is_package(model_name):
            raise DetectorError(_INSTALL_HINT)
        try:
            provider = NlpEngineProvider(
                nlp_configuration={
                    "nlp_engine_name": "spacy",
                    "models": [{"lang_code": language, "model_name": model_name}],
                }
            )
            analyzer = AnalyzerEngine(
                nlp_engine=provider.create_engine(), supported_languages=[language]
            )
        except Exception:
            raise DetectorError("detector unavailable: engine failed to load") from None
        return cls(
            analyzer,
            language=language,
            entity_categories=entity_categories,
            score_threshold=score_threshold,
        )

    def detect(self, text: str) -> DetectionResult:
        if not isinstance(text, str):
            raise DetectorError("text: expected a string")
        if not text:
            return DetectionResult(text_length=0)
        try:
            raw = self._analyzer.analyze(
                text=text,
                language=self._language,
                entities=list(self._entities),
                score_threshold=self._threshold,
            )
        except Exception:
            raise DetectorError("analyzer failure") from None
        spans = self._spans(raw, len(text))
        return DetectionResult(text_length=len(text), detections=_merge(spans))

    def _spans(self, raw: object, length: int) -> list[tuple[int, int, float, str]]:
        if isinstance(raw, (str, bytes, Mapping)) or not isinstance(raw, Sequence):
            raise DetectorError("malformed analyzer result")
        spans = []
        for item in raw:
            entity = getattr(item, "entity_type", None)
            start = getattr(item, "start", None)
            end = getattr(item, "end", None)
            score = getattr(item, "score", None)
            if not (isinstance(entity, str) and _is_int(start) and _is_int(end) and _is_score(score)):
                raise DetectorError("malformed analyzer result")
            if not 0 <= start < end <= length:
                raise DetectorError("malformed analyzer result")
            category = self._categories.get(entity)
            if category is None or score < self._threshold:
                continue
            spans.append((start, end, float(score), category))
        return spans


def _is_score(value: object) -> bool:
    return (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and 0.0 <= value <= 1.0
    )


def _merge(spans: list[tuple[int, int, float, str]]) -> tuple[Detection, ...]:
    """Merge overlapping spans; the merged span takes the strongest category.

    Strongest means highest score, then longest span, then category name, so
    the result does not depend on the analyzer's output order.
    """
    merged: list[list[Any]] = []
    for start, end, score, category in sorted(spans):
        rank = (score, end - start, category)
        if merged and start < merged[-1][1]:
            group = merged[-1]
            group[1] = max(group[1], end)
            group[2] = max(group[2], rank)
        else:
            merged.append([start, end, rank])
    return tuple(Detection(start, end, rank[2]) for start, end, rank in merged)


SYNTHETIC_PATTERNS: tuple[tuple[str, str], ...] = (
    # Local regexes for formats Presidio misses (see KNOWN_GAPS), including the
    # project's synthetic data. Email is generic so .test domains are covered.
    ("EMAIL", r"(?<![\w.%+-])[A-Za-z0-9][A-Za-z0-9._%+-]*@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
              r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+"),
    ("PHONE", r"(?<![\w+])\+1-555-\d{4}(?!\d)"),
    ("GOV_ID", r"(?<![\w-])000-\d{2}-\d{4}(?![\w-])"),
    ("SYS_ID", r"(?<![\w-])E-\d{4}(?![\w-])"),
)
"""(category, regex) pairs used by PatternDetector by default."""


class PatternDetector:
    """Deterministic regex detector; local, no model and no network."""

    def __init__(self, patterns: Sequence[tuple[str, str]] = SYNTHETIC_PATTERNS) -> None:
        compiled = []
        try:
            for category, pattern in patterns:
                if category not in _CATEGORIES or not isinstance(pattern, str) or not pattern:
                    raise DetectorError("invalid detector configuration")
                compiled.append((category, re.compile(pattern)))
        except (TypeError, ValueError, re.error):
            raise DetectorError("invalid detector configuration") from None
        if not compiled:
            raise DetectorError("invalid detector configuration")
        self._patterns = tuple(compiled)

    def __repr__(self) -> str:
        return f"PatternDetector(patterns={len(self._patterns)})"

    def detect(self, text: str) -> DetectionResult:
        if not isinstance(text, str):
            raise DetectorError("text: expected a string")
        groups = [
            [Detection(m.start(), m.end(), category) for m in regex.finditer(text) if m.end() > m.start()]
            for category, regex in self._patterns
        ]
        return DetectionResult(text_length=len(text), detections=merge_detections(groups))


class CompositeDetector:
    """Runs several detectors and merges their spans without overlaps."""

    def __init__(self, *detectors: Detector) -> None:
        if not detectors or not all(isinstance(d, Detector) for d in detectors):
            raise DetectorError("invalid detector configuration")
        self._detectors = detectors

    def __repr__(self) -> str:
        return f"CompositeDetector(detectors={len(self._detectors)})"

    def detect(self, text: str) -> DetectionResult:
        if not isinstance(text, str):
            raise DetectorError("text: expected a string")
        groups = []
        for detector in self._detectors:
            try:
                result = detector.detect(text)
            except DetectorError:
                raise
            except Exception:
                raise DetectorError("analyzer failure") from None
            if not isinstance(result, DetectionResult) or result.text_length != len(text):
                raise DetectorError("malformed analyzer result")
            groups.append(list(result.detections))
        return DetectionResult(text_length=len(text), detections=merge_detections(groups))


def merge_detections(groups: Sequence[Sequence[Detection]]) -> tuple[Detection, ...]:
    """Union overlapping spans from ordered groups into non-overlapping ones.

    A merged span covers every member and takes the category of its longest
    member; on a tie the earlier group wins. The result is ordered by offset
    and does not depend on the order of detections within a group.
    """
    members = sorted(
        (d.start, d.end, index, d.category)
        for index, group in enumerate(groups)
        for d in group
    )
    merged: list[list[Any]] = []
    for start, end, index, category in members:
        rank = (end - start, -index, category)
        if merged and start < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
            merged[-1][2] = max(merged[-1][2], rank)
        else:
            merged.append([start, end, rank])
    return tuple(Detection(start, end, rank[2]) for start, end, rank in merged)


_WORD = re.compile(r"[^\W\d_]+(?:['’-][^\W\d_]+)*")
_GAP = re.compile(r"[ \t]+")
# A name is placed into a contact slot: "for|make|set|... <Name> as (my) (emergency) contact",
# "... <Name> my emergency contact", or "(emergency) contact to|is|as|: <Name>".
_BEFORE_NAME = re.compile(
    r"(?i)\b(?:for|make|set|add|name|appoint|designate|use|list|put)[ \t]+"
    r"|\b(?:emergency[ \t]+)?contact[ \t]+(?:to|is|as)[ \t]+|\b(?:emergency[ \t]+)?contact[ \t]*[:=][ \t]*"
)
_AFTER_NAME = re.compile(
    r"(?i)[ \t]+(?:as[ \t]+(?:(?:my|the|our|your|his|her|their|an?)[ \t]+)?(?:new[ \t]+)?(?:emergency[ \t]+)?contact"
    r"|(?:my|the|our|your|his|her|their)[ \t]+(?:new[ \t]+)?emergency[ \t]+contact)\b"
)
_NOT_NAME_WORDS = frozenset(
    {"my", "the", "our", "your", "his", "her", "their", "a", "an", "this", "that", "new", "emergency", "contact", "as"}
)


class ContactNameDetector:
    """Finds a capitalized 2-4 word name in an emergency-contact slot.

    Local and rule-based (no name list, model or network). It complements a
    statistical NER such as Presidio, which often misses names in exactly the
    sentences this gateway exists for ("Add a contact with new person for X as
    emergency contact", "Please make X my emergency contact"). To limit false
    positives a candidate must:
    * follow an assignment cue (for, make, set, add, ... or "contact to/is/as/:"),
    * be 2-4 words, each starting upper-case and not all upper-case (so "HR"
      or "IT" never count), none of them a function word such as my/the/new,
    * and either be followed by a contact cue ("as ... contact", "my emergency
      contact") or, after "contact to/is/as/:", end the run of capitalized words.
    A capitalized multi-word phrase in such a slot is redacted even if it is not
    a person (for example a team name), which errs on the side of redaction.
    """

    def __repr__(self) -> str:
        return "ContactNameDetector()"

    def detect(self, text: str) -> DetectionResult:
        if not isinstance(text, str):
            raise DetectorError("text: expected a string")
        found = []
        for cue in _BEFORE_NAME.finditer(text):
            span = _capitalized_run(text, cue.end())
            if span is None:
                continue
            start, end, count = span
            if not 2 <= count <= 4:
                continue
            # After "contact to/is/as/:" the slot itself says this is the contact.
            if "contact" in cue.group(0).lower() or _AFTER_NAME.match(text, end):
                found.append(Detection(start, end, "NAME"))
        return DetectionResult(text_length=len(text), detections=merge_detections([found]))


def _capitalized_run(text: str, position: int) -> tuple[int, int, int] | None:
    """Return (start, end, words) for name words at position, single-space separated.

    At most 5 words are read, so a run longer than 4 is rejected by the caller.
    """
    end, count, cursor = position, 0, position
    while count < 5:
        word = _WORD.match(text, cursor)
        if word is None or not _is_name_word(word.group(0)):
            break
        end, count = word.end(), count + 1
        gap = _GAP.match(text, end)
        if gap is None:
            break
        cursor = gap.end()
    return None if count == 0 else (position, end, count)


def _is_name_word(word: str) -> bool:
    return (
        len(word) >= 2
        and word[0].isupper()
        and not word.isupper()
        and word.lower() not in _NOT_NAME_WORDS
    )
