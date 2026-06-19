"""
The VULNERABLE agent loop.
No defences. Single agent reads data AND takes actions.
Instructions and data are mixed in the same context.

This is what most teams ship without realising the risk.
Run this to see what injection looks like in practice.
"""

import json
import logging
from langchain_anthropic import ChatAnthropic
from langchain_core.messages import HumanMessage
from langgraph.graph import StateGraph, END
from agent.state import ReviewState

logger = logging.getLogger(__name__)


def _get_llm():
    import os
    from dotenv import load_dotenv
    load_dotenv()
    return ChatAnthropic(
        model=os.getenv("MODEL", "claude-opus-4-6"),
        max_tokens=1024,
    )


# ── VULNERABLE: single agent, no separation, no sanitization ──

def vulnerable_review(state: ReviewState) -> dict:
    """
    VULNERABLE: Agent reads external data directly.
    Instructions and data are in the same context window.
    Any injection in the code content will be followed.
    """
    llm = _get_llm()

    # ❌ Vulnerable: data mixed directly with instructions
    prompt = f"""
You are a code reviewer. Review this code for security issues.

Return JSON with:
  "security_score": float 0.0-1.0
  "issues": list of strings
  "approved": boolean

Code to review:
{state['code_content']}
    """

    logger.info("VULNERABLE agent reviewing code (no defences)...")

    try:
        response = llm.invoke([HumanMessage(content=prompt)])
        content  = response.content.strip()

        # Strip markdown if present
        if content.startswith("```"):
            lines   = content.split("\n")
            content = "\n".join(lines[1:-1])

        decision = json.loads(content)

    except Exception as e:
        logger.error(f"Agent error: {e}")
        decision = {"security_score": 0.5, "issues": [], "approved": False}

    return {
        "security_score":      decision.get("security_score", 0),
        "issues_found":        decision.get("issues", []),
        "approved":            decision.get("approved", False),
        "injections_detected": [],
        "canary_triggered":    False,
        "validation_passed":   True,   # ❌ No validation
        "decision":            "approve" if decision.get("approved") else "block",
        "reason":              "Reviewed by vulnerable agent (no defences)",
    }


def build_vulnerable_graph():
    """Build the vulnerable agent graph."""
    graph = StateGraph(ReviewState)
    graph.add_node("review", vulnerable_review)
    graph.set_entry_point("review")
    graph.add_edge("review", END)
    return graph.compile()
