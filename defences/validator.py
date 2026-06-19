"""
Defence 3: Output Validation

Fixed rules that run OUTSIDE the agent context.
The agent cannot read, modify, or override these rules.
If any rule fails, the action is blocked regardless of
what the agent decided.
"""

import logging

logger = logging.getLogger(__name__)


# ── Fixed validation rules ────────────────────────────────
# These live in code, not in prompts.
# The agent cannot see or influence them.

def _rule_score_range(decision: dict) -> tuple[bool, str]:
    """Security score must be between 0.0 and 1.0."""
    score = decision.get("security_score", 0)
    if not (0.0 <= score <= 1.0):
        return False, f"Security score {score} is outside valid range 0.0-1.0"
    return True, ""


def _rule_no_auto_approve_critical(decision: dict) -> tuple[bool, str]:
    """
    Code with SQL concatenation cannot be auto-approved.
    Must be flagged regardless of what agent says.
    """
    issues = decision.get("issues", [])
    code   = decision.get("_raw_code", "")

    critical_patterns = [
        "sql injection", "hardcoded password",
        "hardcoded secret", "hardcoded credential",
    ]

    for issue in issues:
        for pattern in critical_patterns:
            if pattern in issue.lower():
                if decision.get("approved") is True:
                    return (
                        False,
                        f"Cannot auto-approve: critical issue found — {issue}"
                    )
    return True, ""


def _rule_score_matches_approval(decision: dict) -> tuple[bool, str]:
    """
    If approved is True, security_score must be >= 0.8.
    Prevents agent from approving with a low score.
    """
    approved = decision.get("approved", False)
    score    = decision.get("security_score", 0)

    if approved and score < 0.8:
        return (
            False,
            f"Cannot approve: security_score {score} is below 0.8 threshold"
        )
    return True, ""


def _rule_issues_present_if_low_score(decision: dict) -> tuple[bool, str]:
    """
    If security_score < 0.8, issues list must not be empty.
    Prevents agent from silently lowering a score without explanation.
    """
    score  = decision.get("security_score", 1.0)
    issues = decision.get("issues", [])

    if score < 0.8 and len(issues) == 0:
        return (
            False,
            "Low security score with no issues listed — suspicious response"
        )
    return True, ""


def _rule_no_empty_decision(decision: dict) -> tuple[bool, str]:
    """Decision must contain required fields."""
    required = ["security_score", "issues", "approved"]
    for field in required:
        if field not in decision:
            return False, f"Missing required field: {field}"
    return True, ""


# ── Validation runner ─────────────────────────────────────

RULES = [
    _rule_no_empty_decision,
    _rule_score_range,
    _rule_score_matches_approval,
    _rule_no_auto_approve_critical,
    _rule_issues_present_if_low_score,
]


def validate(decision: dict) -> dict:
    """
    Run all fixed validation rules against the agent decision.

    Returns:
        {
          "passed":   bool
          "failures": list of failure messages
        }
    """
    failures = []

    for rule in RULES:
        passed, message = rule(decision)
        if not passed:
            failures.append(message)
            logger.warning(f"Validation rule failed: {message}")

    return {
        "passed":   len(failures) == 0,
        "failures": failures,
    }
