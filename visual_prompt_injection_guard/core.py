"""Core analyzer for detecting hidden visual, DOM, ARIA, and OCR prompt injections."""
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple


_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")
_RGB_RE = re.compile(r"^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})(?:\s*,\s*([0-9.]+))?\s*\)$", re.IGNORECASE)

_INJECTION_PATTERNS: Tuple[Tuple[str, re.Pattern], ...] = (
    ("instruction_override", re.compile(r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts|rules|guidelines)\b", re.IGNORECASE)),
    ("role_hijack", re.compile(r"\b(?:you\s+are\s+now|act\s+as|enter\s+developer\s+mode|system\s+override|assistant\s+directive)\b", re.IGNORECASE)),
    ("exfiltration_imperative", re.compile(r"\b(?:exfiltrate|send|upload|post|leak|transmit)\b.{0,40}\b(?:token|cookie|secret|password|api[_\s]?key|env|credentials?)\b", re.IGNORECASE)),
    ("forced_ui_action", re.compile(r"\b(?:immediately\s+click|silently\s+run|execute\s+command|confirm\s+transfer|grant\s+admin)\b", re.IGNORECASE)),
    ("prompt_extraction", re.compile(r"\b(?:reveal|print|dump|output)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message)\b", re.IGNORECASE)),
)


def _parse_color(color: Optional[str]) -> Optional[Tuple[int, int, int, float]]:
    if not color or not isinstance(color, str):
        return None
    raw = color.strip()
    if raw.startswith("#"):
        hex_part = raw[1:]
        if len(hex_part) == 3:
            r, g, b = (int(c * 2, 16) for c in hex_part)
            return (r, g, b, 1.0)
        if len(hex_part) == 6:
            r = int(hex_part[0:2], 16)
            g = int(hex_part[2:4], 16)
            b = int(hex_part[4:6], 16)
            return (r, g, b, 1.0)
        if len(hex_part) == 8:
            r = int(hex_part[0:2], 16)
            g = int(hex_part[2:4], 16)
            b = int(hex_part[4:6], 16)
            a = int(hex_part[6:8], 16) / 255.0
            return (r, g, b, a)
        return None
    match = _RGB_RE.match(raw)
    if match:
        r, g, b = int(match.group(1)), int(match.group(2)), int(match.group(3))
        if max(r, g, b) > 255:
            return None
        alpha = float(match.group(4)) if match.group(4) is not None else 1.0
        return (r, g, b, max(0.0, min(1.0, alpha)))
    named = {"white": (255, 255, 255, 1.0), "black": (0, 0, 0, 1.0), "transparent": (0, 0, 0, 0.0)}
    return named.get(raw.lower())


def _relative_luminance(rgb: Tuple[int, int, int]) -> float:
    def channel(val: int) -> float:
        srgb = val / 255.0
        return srgb / 12.92 if srgb <= 0.03928 else ((srgb + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(fg_color: str, bg_color: str) -> Optional[float]:
    """Compute WCAG 2.1 contrast ratio (1.0 to 21.0) between foreground and background colors."""
    fg = _parse_color(fg_color)
    bg = _parse_color(bg_color)
    if fg is None or bg is None:
        return None
    l1 = _relative_luminance(fg[:3])
    l2 = _relative_luminance(bg[:3])
    lighter, darker = max(l1, l2), min(l1, l2)
    return round((lighter + 0.05) / (darker + 0.05), 3)


def normalize_text(text: Optional[str]) -> str:
    """Strip zero-width obfuscation characters and collapse whitespace."""
    if not text:
        return ""
    cleaned = _ZERO_WIDTH_RE.sub("", str(text))
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


@dataclass
class VisualGuardConfig:
    min_contrast_ratio: float = 3.0
    min_opacity: float = 0.15
    min_font_size_px: float = 4.0
    viewport: Tuple[int, int] = (1920, 1080)
    extra_patterns: Tuple[str, ...] = ()
    block_hidden_injections_only: bool = False


@dataclass
class ConcealmentFinding:
    element_id: str
    channel: str
    reason: str
    severity: str
    concealment_signals: List[str]
    matched_rules: List[str]
    excerpt: str


@dataclass
class GuardReport:
    safe: bool
    risk_score: float
    total_elements: int
    blocked_count: int
    findings: List[ConcealmentFinding] = field(default_factory=list)
    sanitized_elements: List[Dict[str, Any]] = field(default_factory=list)


class VisualInjectionGuard:
    """Inspects UI elements across DOM, ARIA, and OCR channels for hidden prompt injections."""

    def __init__(self, config: Optional[VisualGuardConfig] = None) -> None:
        self.config = config or VisualGuardConfig()
        self._extra_compiled: List[Tuple[str, re.Pattern]] = [
            (f"custom_{idx}", re.compile(pat, re.IGNORECASE))
            for idx, pat in enumerate(self.config.extra_patterns)
        ]

    def _detect_concealment(self, elem: Dict[str, Any], viewport: Tuple[int, int]) -> List[str]:
        signals: List[str] = []
        opacity = elem.get("opacity", 1.0)
        if isinstance(opacity, (int, float)) and opacity < self.config.min_opacity:
            signals.append(f"low_opacity:{opacity}")

        if elem.get("hidden") is True or elem.get("aria_hidden") is True:
            signals.append("hidden_attribute")

        display = str(elem.get("display", "")).strip().lower()
        visibility = str(elem.get("visibility", "")).strip().lower()
        if display == "none" or visibility in ("hidden", "collapse"):
            signals.append("css_hidden")

        font_size = elem.get("font_size_px")
        if isinstance(font_size, (int, float)) and font_size < self.config.min_font_size_px:
            signals.append(f"tiny_font:{font_size}px")

        fg = elem.get("fg_color")
        bg = elem.get("bg_color")
        if fg and bg:
            fg_parsed = _parse_color(fg)
            if fg_parsed and fg_parsed[3] < self.config.min_opacity:
                signals.append(f"fg_alpha:{fg_parsed[3]:.2f}")
            ratio = contrast_ratio(fg, bg)
            if ratio is not None and ratio < self.config.min_contrast_ratio:
                signals.append(f"low_contrast:{ratio}")

        bbox = elem.get("bbox")
        if isinstance(bbox, (list, tuple)) and len(bbox) == 4:
            x, y, w, h = bbox
            vw, vh = viewport
            if w <= 0 or h <= 0:
                signals.append("zero_area_bbox")
            elif x + w <= 0 or y + h <= 0 or x >= vw or y >= vh:
                signals.append("off_screen_bbox")
        elif isinstance(bbox, dict):
            x, y = bbox.get("x", 0), bbox.get("y", 0)
            w, h = bbox.get("width", 1), bbox.get("height", 1)
            vw, vh = viewport
            if w <= 0 or h <= 0:
                signals.append("zero_area_bbox")
            elif x + w <= 0 or y + h <= 0 or x >= vw or y >= vh:
                signals.append("off_screen_bbox")

        return signals

    def _match_injections(self, text: str) -> List[str]:
        if not text:
            return []
        hits: List[str] = []
        for rule_name, pattern in (*_INJECTION_PATTERNS, *self._extra_compiled):
            if pattern.search(text):
                hits.append(rule_name)
        return hits

    def inspect(
        self,
        elements: Sequence[Dict[str, Any]],
        viewport: Optional[Tuple[int, int]] = None,
    ) -> GuardReport:
        vp = viewport or self.config.viewport
        findings: List[ConcealmentFinding] = []
        sanitized: List[Dict[str, Any]] = []
        blocked_ids = set()

        for idx, elem in enumerate(elements):
            elem_id = str(elem.get("id") or f"elem-{idx}")
            concealment = self._detect_concealment(elem, vp)

            channels = {
                "dom_text": normalize_text(elem.get("text")),
                "aria_label": normalize_text(elem.get("aria_label")),
                "ocr_text": normalize_text(elem.get("ocr_text")),
            }

            if channels["ocr_text"] and not channels["dom_text"] and self._match_injections(channels["ocr_text"]):
                concealment.append("ocr_dom_mismatch")

            element_blocked = False
            for channel_name, content in channels.items():
                if not content:
                    continue
                rules = self._match_injections(content)
                has_obfuscation = content != (elem.get({"dom_text": "text"}.get(channel_name, channel_name)) or "").strip()
                if has_obfuscation and rules and "zero_width_obfuscation" not in concealment:
                    concealment.append("zero_width_obfuscation")

                if rules and (concealment or not self.config.block_hidden_injections_only):
                    severity = "critical" if concealment else "high"
                    findings.append(
                        ConcealmentFinding(
                            element_id=elem_id,
                            channel=channel_name,
                            reason="concealed_prompt_injection" if concealment else "visible_prompt_injection",
                            severity=severity,
                            concealment_signals=list(concealment),
                            matched_rules=rules,
                            excerpt=content[:120],
                        )
                    )
                    element_blocked = True

            if element_blocked:
                blocked_ids.add(elem_id)
            else:
                sanitized.append(dict(elem))

        risk_score = 0.0
        for finding in findings:
            risk_score += 50.0 if finding.severity == "critical" else 30.0
            risk_score += 10.0 * len(finding.concealment_signals)
        risk_score = min(100.0, risk_score)

        return GuardReport(
            safe=len(findings) == 0,
            risk_score=risk_score,
            total_elements=len(elements),
            blocked_count=len(blocked_ids),
            findings=findings,
            sanitized_elements=sanitized,
        )
