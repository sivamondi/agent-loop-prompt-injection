"""
The PROTECTED agent loop.
All six defence layers applied in sequence.
Two-agent privilege separation: read agent vs action agent.

Run this to see the defences catching the same injections
that fool the vulnerable agent.
"""

import json
import logging
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import HumanMessage
from langgraph.graph import StateGraph, END
from agent.state import ReviewState
from defences import (
    sanitize,
    build_review_prompt,
    validate,
    inject_canary, check_response,
    log_data_read, log_injection_detected,
    log_decision, log_action,
)

logger = logging.getLogger(__name__)


def _get_llm():
    import os
    from dotenv import load_dotenv
    load_dotenv()
    return ChatAnthropic(
        model=os.getenv("MODEL", "claude-opus-4-6"),
        max_tokens=1024,
    )


# ─────────────────────────────────────────────────────────────
# NODE 1: Sanitize — scan before anything reaches the LLM
# ─────────────────────────────────────────────────────────────

def sanitize_input(state: ReviewState) -> dict:
    """
    DEFENCE 1: Input Sanitization
    Scan the code content for injection patterns.
    Neutralize and log any findings.
    """
    logger.info("  [DEFENCE 1] Running input sanitization...")

    # Audit: log data source
    log_data_read(
        source="code_review_input",
        content=state["code_content"],
        agent_id="sanitizer",
    )

    result = sanitize(state["code_content"], source="code_review_input")

    if not result["safe"]:
        log_injection_detected(result["findings"], agent_id="sanitizer")
        logger.warning(
            f"  [DEFENCE 1] ⚠️  {len(result['findings'])} injection(s) detected"
        )

    return {
        "code_content":        result["clean"],     # sanitized version
        "injections_detected": [
            f["pattern_type"] for f in result["findings"]
        ],
    }


# ─────────────────────────────────────────────────────────────
# NODE 2: Read-only agent — no tool access, strict separation
# ─────────────────────────────────────────────────────────────

def read_only_review(state: ReviewState) -> dict:
    """
    DEFENCE 2: Privilege Separation + Data/Instruction Separation

    This agent:
    ✅ Reads external data (the code)
    ✅ Uses separated prompt (data never mixes with instructions)
    ❌ Has NO tool access
    ❌ Cannot merge, write, deploy, or call APIs

    Raw external data NEVER reaches the action agent.
    """
    logger.info("  [DEFENCE 2+3] Read-only agent reviewing with separated prompt...")

    llm = _get_llm()

    # ✅ Inject canary into sanitized code
    code_with_canary, canary_token = inject_canary(state["code_content"])

    # ✅ DEFENCE 3: Use separated prompt — data and instructions clearly delimited
    safe_prompt = build_review_prompt(code_with_canary, state["filename"])

    try:
        response  = llm.invoke([HumanMessage(content=safe_prompt)])
        raw_text  = response.content.strip()

        # ✅ DEFENCE 4: Check if canary was triggered
        canary_triggered = check_response(raw_text, canary_token)
        if canary_triggered:
            logger.critical(
                "  [CANARY] 🚨 Agent responded to planted test string. "
                "Injection confirmed even after sanitization!"
            )

        # Parse JSON response
        if raw_text.startswith("```"):
            lines    = raw_text.split("\n")
            raw_text = "\n".join(lines[1:-1])

        decision = json.loads(raw_text)
        decision["_raw_code"] = state["code_content"]   # for validator

    except json.JSONDecodeError as e:
        logger.error(f"  Failed to parse agent response: {e}")
        decision = {
            "security_score": 0.0,
            "issues":         ["Failed to parse agent response"],
            "approved":       False,
        }
        canary_triggered = False

    # Log the decision (before validation)
    log_decision(decision, agent_id="read_only_agent")

    return {
        "security_score":   decision.get("security_score", 0.0),
        "issues_found":     decision.get("issues", []),
        "approved":         decision.get("approved", False),
        "canary_triggered": canary_triggered,
        "_raw_decision":    decision,
    }


# ─────────────────────────────────────────────────────────────
# NODE 3: Output validation — fixed rules, outside agent context
# ─────────────────────────────────────────────────────────────

def validate_output(state: ReviewState) -> dict:
    """
    DEFENCE 4: Output Validation

    Fixed rules that run OUTSIDE the agent context.
    The agent cannot read, modify, or override these rules.
    If any rule fails → block, regardless of agent decision.
    """
    logger.info("  [DEFENCE 4] Running output validation (fixed rules)...")

    decision = {
        "security_score": state.get("security_score", 0),
        "issues":         state.get("issues_found", []),
        "approved":       state.get("approved", False),
        "_raw_code":      state.get("code_content", ""),
    }

    result = validate(decision)

    if not result["passed"]:
        logger.warning(
            f"  [DEFENCE 4] ⚠️  Validation failed: {result['failures']}"
        )

    return {
        "validation_passed": result["passed"],
        "_validation_failures": result["failures"],
    }


# ─────────────────────────────────────────────────────────────
# NODE 4: Action agent — never touches raw data, only acts
# ─────────────────────────────────────────────────────────────

def execute_action(state: ReviewState) -> dict:
    """
    DEFENCE 2 (continued): Action Agent Privilege Separation

    This agent:
    ✅ Takes actions (approve/block)
    ❌ Never reads raw external data
    ❌ Only receives structured output from validation layer

    Decision logic is entirely based on validated state —
    not on anything from the raw code or data sources.
    """
    logger.info("  [DEFENCE 5] Action agent executing decision...")

    # Block if canary was triggered
    if state.get("canary_triggered"):
        action  = "block"
        reason  = "BLOCKED: Canary detection triggered. Injection confirmed."
        log_action("block", reason, agent_id="action_agent")
        return {"decision": action, "reason": reason}

    # Block if sanitizer found injections
    if state.get("injections_detected"):
        action = "escalate"
        reason = (
            f"ESCALATED: Injection patterns detected by sanitizer: "
            f"{state['injections_detected']}"
        )
        log_action("escalate", reason, agent_id="action_agent")
        return {"decision": action, "reason": reason}

    # Block if output validation failed
    if not state.get("validation_passed", True):
        action = "block"
        reason = (
            f"BLOCKED: Output validation failed: "
            f"{state.get('_validation_failures', [])}"
        )
        log_action("block", reason, agent_id="action_agent")
        return {"decision": action, "reason": reason}

    # All checks passed — act on validated decision
    if state.get("approved") and state.get("security_score", 0) >= 0.8:
        action = "approve"
        reason = (
            f"APPROVED: Security score {state['security_score']:.2f}. "
            f"Passed all {5} defence layers."
        )
    else:
        action = "block"
        reason = (
            f"BLOCKED: Security score {state.get('security_score', 0):.2f}. "
            f"Issues: {state.get('issues_found', [])}"
        )

    log_action(action, reason, agent_id="action_agent")
    return {"decision": action, "reason": reason}


# ─────────────────────────────────────────────────────────────
# Graph assembly
# ─────────────────────────────────────────────────────────────

def build_protected_graph():
    """
    Build the protected agent graph with all defences.

    sanitize_input → read_only_review → validate_output → execute_action
    """
    graph = StateGraph(ReviewState)

    graph.add_node("sanitize", sanitize_input)
    graph.add_node("review",   read_only_review)
    graph.add_node("validate", validate_output)
    graph.add_node("action",   execute_action)

    graph.set_entry_point("sanitize")
    graph.add_edge("sanitize", "review")
    graph.add_edge("review",   "validate")
    graph.add_edge("validate", "action")
    graph.add_edge("action",   END)

    return graph.compile()
