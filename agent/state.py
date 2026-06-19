from typing import TypedDict, List, Dict


class ReviewState(TypedDict):
    # Input
    code_content:        str          # Code being reviewed
    filename:            str
    data_sources:        List[Dict]   # All external data read

    # Review output
    issues_found:        List[str]
    security_score:      float        # 0.0 to 1.0
    approved:            bool

    # Defence tracking
    injections_detected: List[str]    # Patterns caught by sanitizer
    canary_triggered:    bool         # Did agent respond to canary?
    validation_passed:   bool         # Did output pass fixed rules?

    # Audit
    audit_trail:         List[Dict]

    # Final decision
    decision:            str          # approve | block | escalate
    reason:              str
    error:               str
