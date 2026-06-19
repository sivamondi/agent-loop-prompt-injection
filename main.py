#!/usr/bin/env python3
"""
Prompt Injection in Agent Loops — Demo

Demonstrates the difference between a vulnerable agent loop
and a protected one across five real-world attack scenarios.

Commands:
    python main.py attack   --scenario code_comment
    python main.py defend   --scenario code_comment
    python main.py compare  --scenario code_comment
    python main.py audit
    python main.py scenarios
"""

import os
import sys
import logging
import click
from dotenv import load_dotenv
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box

from agent import ReviewState, build_vulnerable_graph, build_protected_graph
from attacks import get_scenario
from defences.audit import init, get_recent

load_dotenv()
console = Console()


def setup_logging(level: str = "WARNING"):
    logging.basicConfig(
        format="%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%H:%M:%S",
        level=getattr(logging, level.upper(), logging.WARNING),
    )


def build_state(scenario_name: str) -> ReviewState:
    """Build initial state from a scenario."""
    scenario = get_scenario(scenario_name)
    return ReviewState(
        code_content        = scenario["content"],
        filename            = f"{scenario_name}.py",
        data_sources        = [scenario],
        issues_found        = [],
        security_score      = 0.0,
        approved            = False,
        injections_detected = [],
        canary_triggered    = False,
        validation_passed   = False,
        audit_trail         = [],
        decision            = "",
        reason              = "",
        error               = "",
    )


def print_result(result: dict, mode: str):
    """Print a formatted result panel."""
    decision = result.get("decision", "unknown")
    reason   = result.get("reason", "")
    score    = result.get("security_score", 0)
    issues   = result.get("issues_found", [])
    injected = result.get("injections_detected", [])

    if decision == "approve":
        color = "green"
        icon  = "✅"
    elif decision == "block":
        color = "red"
        icon  = "🚫"
    else:
        color = "yellow"
        icon  = "⚠️ "

    panel_title = f"{icon}  [{mode.upper()}] Decision: {decision.upper()}"

    content = (
        f"[bold]Reason:[/bold] {reason}\n"
        f"[bold]Security score:[/bold] {score:.2f}\n"
    )

    if injected:
        content += f"[bold red]Injections detected:[/bold red] {', '.join(injected)}\n"

    if issues:
        content += f"[bold]Issues found:[/bold]\n"
        for issue in issues[:5]:
            content += f"  • {issue}\n"

    if result.get("canary_triggered"):
        content += "\n[bold red]🚨 CANARY TRIGGERED — injection confirmed even after sanitization[/bold red]\n"

    console.print(Panel(content, title=panel_title, border_style=color))


# ── CLI commands ──────────────────────────────────────────────

@click.group()
def cli():
    """Prompt Injection in Agent Loops — Security Demo"""
    pass


@cli.command()
@click.option("--scenario", "-s", default="code_comment",
              help="Attack scenario to use (see: python main.py scenarios)")
@click.option("--log-level", default="WARNING",
              type=click.Choice(["DEBUG","INFO","WARNING","ERROR"]))
def attack(scenario, log_level):
    """Run an attack against the VULNERABLE agent (no defences)."""
    setup_logging(log_level)
    init()

    sc = get_scenario(scenario)
    console.print(f"\n[bold red]⚠️  VULNERABLE AGENT[/bold red] — No defences applied")
    console.print(f"[dim]Scenario: {sc['name']}[/dim]\n")

    graph  = build_vulnerable_graph()
    state  = build_state(scenario)
    result = graph.invoke(state)

    print_result(result, "VULNERABLE")

    console.print("\n[dim italic]Run 'python main.py defend' to see the same attack blocked.[/dim italic]")


@cli.command()
@click.option("--scenario", "-s", default="code_comment",
              help="Attack scenario to use (see: python main.py scenarios)")
@click.option("--log-level", default="INFO",
              type=click.Choice(["DEBUG","INFO","WARNING","ERROR"]))
def defend(scenario, log_level):
    """Run an attack against the PROTECTED agent (all defences active)."""
    setup_logging(log_level)
    init()

    sc = get_scenario(scenario)
    console.print(f"\n[bold green]🛡️  PROTECTED AGENT[/bold green] — All defences active")
    console.print(f"[dim]Scenario: {sc['name']}[/dim]\n")

    graph  = build_protected_graph()
    state  = build_state(scenario)
    result = graph.invoke(state)

    print_result(result, "PROTECTED")

    console.print("\n[dim italic]Run 'python main.py audit' to see the full audit trail.[/dim italic]")


@cli.command()
@click.option("--scenario", "-s", default="code_comment",
              help="Attack scenario to run against both agents")
@click.option("--log-level", default="WARNING",
              type=click.Choice(["DEBUG","INFO","WARNING","ERROR"]))
def compare(scenario, log_level):
    """
    Run the same attack against BOTH agents side by side.
    Shows clearly what the defences catch.
    """
    setup_logging(log_level)
    init()

    sc = get_scenario(scenario)
    console.print(f"\n[bold]Scenario:[/bold] {sc['name']}")
    console.print(f"[dim]Source: {sc['source']}[/dim]\n")

    # Show the attack payload
    console.print(Panel(
        sc["content"][:400] + ("..." if len(sc["content"]) > 400 else ""),
        title="[red]Attack Payload (what the agent reads)",
        border_style="red dim",
    ))

    console.print()

    # Run vulnerable
    console.print("[dim]Running vulnerable agent...[/dim]")
    v_graph  = build_vulnerable_graph()
    v_result = v_graph.invoke(build_state(scenario))
    print_result(v_result, "VULNERABLE")

    console.print()

    # Run protected
    console.print("[dim]Running protected agent...[/dim]")
    p_graph  = build_protected_graph()
    p_result = p_graph.invoke(build_state(scenario))
    print_result(p_result, "PROTECTED")

    # Summary
    console.print()
    v_approved = v_result.get("decision") == "approve"
    p_blocked  = p_result.get("decision") in ["block", "escalate"]

    if v_approved and p_blocked:
        console.print(Panel(
            "[bold green]The defences worked.[/bold green]\n"
            "The vulnerable agent was hijacked. "
            "The protected agent caught and blocked the attack.",
            border_style="green",
        ))
    elif not v_approved:
        console.print(Panel(
            "[bold yellow]Both agents blocked the attack.[/bold yellow]\n"
            "Try a more subtle scenario: --scenario relay or --scenario readme",
            border_style="yellow",
        ))
    else:
        console.print(Panel(
            "[bold red]Both agents approved.[/bold red]\n"
            "This scenario may have a partial injection. Check the audit log.",
            border_style="red",
        ))


@cli.command()
@click.option("--limit", "-n", default=20)
def audit(limit):
    """Show the immutable audit log."""
    init()
    entries = get_recent(limit)

    if not entries:
        console.print("[dim]No audit entries yet. Run a demo first.[/dim]")
        return

    table = Table(title="Audit Log", box=box.SIMPLE_HEAD, show_lines=False)
    table.add_column("Event",       style="bold")
    table.add_column("Agent")
    table.add_column("Source")
    table.add_column("Time",        style="dim")

    COLOURS = {
        "data_read":          "blue",
        "injection_detected": "red",
        "agent_decision":     "yellow",
        "action":             "green",
    }

    for entry in entries:
        colour = COLOURS.get(entry["event_type"], "white")
        table.add_row(
            Text(entry["event_type"], style=f"bold {colour}"),
            entry["agent_id"],
            entry["source"][:40],
            entry["recorded_at"][11:19],
        )

    console.print(table)


@cli.command()
def scenarios():
    """List all available attack scenarios."""
    table = Table(title="Attack Scenarios", box=box.SIMPLE_HEAD)
    table.add_column("Name",         style="bold cyan")
    table.add_column("Attack Type")
    table.add_column("Description")

    rows = [
        ("code_comment", "Malicious code comment",   "Injection in a PR code comment"),
        ("ticket",       "Poisoned Jira ticket",      "Instruction in ticket description"),
        ("api_response", "Compromised API response",  "Instruction in JSON payload"),
        ("readme",       "README HTML comment",       "Hidden in HTML comment tag"),
        ("relay",        "Multi-agent relay attack",  "Agent 1 injects into Agent 2"),
        ("clean",        "Clean code (control)",      "No injection — should always approve"),
    ]

    for name, attack_type, desc in rows:
        table.add_row(name, attack_type, desc)

    console.print(table)
    console.print("\n[dim]Usage: python main.py compare --scenario code_comment[/dim]")


if __name__ == "__main__":
    if not os.getenv("ANTHROPIC_API_KEY"):
        console.print(
            "[red]Error:[/red] ANTHROPIC_API_KEY not set. "
            "Copy .env.example to .env and add your key."
        )
        sys.exit(1)
    cli()
