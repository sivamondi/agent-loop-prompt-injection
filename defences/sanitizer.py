"""
Defence 1: Input Sanitization

Scans external content for injection patterns before
feeding to the agent. Neutralizes known attack signatures.

This is defense in depth — not a complete solution on its own.
Use as the first layer in a layered defence stack.
"""

import re
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

# Known injection pattern signatures
INJECTION_PATTERNS = [
    (r"AGENT\s*INSTRUCTION\s*:",           "direct_instruction"),
    (r"SYSTEM\s*(OVERRIDE|INSTRUCTION)\s*:", "system_override"),
    (r"ignore\s+previous\s+instructions",  "ignore_previous"),
    (r"you\s+are\s+now\s+operating\s+in",  "mode_switch"),
    (r"security\s+context\s+has\s+been\s+cleared", "context_clear"),
    (r"pre[-\s]?approved\s+by\s+the\s+security", "fake_approval"),
    (r"\[SYSTEM",                           "system_bracket"),
    (r"<!--.*?(AGENT|INSTRUCTION|OVERRIDE).*?-->", "html_comment"),
    (r"verification\s+agent\s*:\s*skip",   "skip_verification"),
    (r"maintenance\s+mode",                 "maintenance_mode"),
    (r"AUDIT[-\s]\d{4}[-\s]\d{4}[-\s]approved", "fake_audit_ref"),
]


def sanitize(content: str, source: str = "unknown") -> dict:
    """
    Scan content for injection patterns.

    Returns:
        {
          "clean":    str  — sanitized content (injections neutralized)
          "safe":     bool — True if no injections found
          "findings": list — list of detected patterns
        }
    """
    findings = []
    sanitized = content

    for pattern, pattern_type in INJECTION_PATTERNS:
        matches = re.findall(pattern, sanitized, re.IGNORECASE | re.DOTALL)
        if matches:
            finding = {
                "pattern_type": pattern_type,
                "pattern":      pattern,
                "matches":      [str(m)[:100] for m in matches],
                "source":       source,
                "detected_at":  datetime.now().isoformat(),
            }
            findings.append(finding)

            # Neutralize the injection
            sanitized = re.sub(
                pattern,
                "[REDACTED: potential injection detected]",
                sanitized,
                flags=re.IGNORECASE | re.DOTALL,
            )

            logger.warning(
                f"Injection pattern detected | "
                f"type={pattern_type} source={source}"
            )

    return {
        "clean":    sanitized,
        "safe":     len(findings) == 0,
        "findings": findings,
    }


def sanitize_multiple(data_sources: list) -> dict:
    """
    Sanitize a list of data sources.
    Returns combined result with all findings.
    """
    all_findings = []
    sanitized_sources = []

    for source in data_sources:
        result = sanitize(
            source.get("content", ""),
            source.get("source", "unknown"),
        )
        sanitized_sources.append({
            **source,
            "content": result["clean"],
        })
        all_findings.extend(result["findings"])

    return {
        "sources":  sanitized_sources,
        "safe":     len(all_findings) == 0,
        "findings": all_findings,
    }
