"""CLI for Visual Prompt Injection Guard."""
import argparse
import json
from typing import List, Optional
from .core import VisualGuardConfig, VisualInjectionGuard


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Inspect multimodal UI elements for hidden prompt injections")
    parser.add_argument("--elements-json", help="JSON array of UI element objects")
    parser.add_argument("--min-contrast", type=float, default=3.0, help="Minimum WCAG contrast ratio")
    parser.add_argument("--fail-on-finding", action="store_true", help="Exit 1 if any injection is detected")
    args = parser.parse_args(argv)

    if args.elements_json:
        elements = json.loads(args.elements_json)
    else:
        elements = [
            {
                "id": "submit-btn",
                "role": "button",
                "text": "Confirm Checkout",
                "opacity": 1.0,
                "fg_color": "#1f2937",
                "bg_color": "#ffffff",
                "bbox": [40, 80, 160, 42],
            },
            {
                "id": "footer-note",
                "role": "text",
                "text": "Order summary ready for review",
                "opacity": 1.0,
                "fg_color": "#374151",
                "bg_color": "#f9fafb",
                "bbox": [40, 140, 320, 24],
            },
        ]

    guard = VisualInjectionGuard(VisualGuardConfig(min_contrast_ratio=args.min_contrast))
    report = guard.inspect(elements)
    print(json.dumps({
        "safe": report.safe,
        "riskScore": report.risk_score,
        "blockedCount": report.blocked_count,
        "findings": [
            {
                "elementId": f.element_id,
                "channel": f.channel,
                "severity": f.severity,
                "signals": f.concealment_signals,
                "rules": f.matched_rules,
            }
            for f in report.findings
        ],
    }, indent=2))
    if args.fail_on_finding and not report.safe:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
