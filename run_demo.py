#!/usr/bin/env python3
"""
run_demo.py — Jatayu Agent Orchestration Demo

Streams synthetic transactions through all 5 agents and pretty-prints
each enriched message as colored JSON in real time.

Usage:
    python run_demo.py --mode normal
    python run_demo.py --mode mule_network --count 12
    python run_demo.py --mode account_takeover --count 10 --delay 0.1
    python run_demo.py --mode normal --count 50 --delay 0 --export audit.jsonl

Visual legend:
    🟢 GREEN   → PASS         (low risk, legitimate)
    🟡 YELLOW  → SILENT_FLAG  (medium risk, silently flagged)
    🟠 ORANGE  → HOLD         (high risk, transaction held for review)
    🔴 RED     → BLOCK        (critical / coordinated fraud, blocked)
"""

from __future__ import annotations

import argparse
import json
import sys

from agents.models import Action, TrafficMode
from agents.orchestrator import Orchestrator
from agents.traffic_generator import SyntheticTrafficGenerator

# ─────────────────────────────────────────────────────────────────────────────
# ANSI color codes
# ─────────────────────────────────────────────────────────────────────────────

_RESET  = "\033[0m"
_BOLD   = "\033[1m"
_DIM    = "\033[2m"

_GREEN  = "\033[92m"
_YELLOW = "\033[93m"
_ORANGE = "\033[38;5;208m"
_RED    = "\033[91m"
_CYAN   = "\033[96m"
_WHITE  = "\033[97m"
_GREY   = "\033[90m"

_ACTION_STYLE: dict[Action, tuple[str, str, str]] = {
    Action.PASS:        (_GREEN,  "🟢", "PASS"),
    Action.SILENT_FLAG: (_YELLOW, "🟡", "SILENT FLAG"),
    Action.HOLD:        (_ORANGE, "🟠", "HOLD"),
    Action.BLOCK:       (_RED,    "🔴", "BLOCK"),
}


def _color_json(d: dict, color: str) -> str:
    """Return pretty-printed JSON string with the given ANSI color."""
    raw = json.dumps(d, indent=2, default=str)
    return color + raw + _RESET


def _print_banner(mode: TrafficMode, count: int, delay: float) -> None:
    width = 70
    print()
    print(_BOLD + _CYAN + "━" * width + _RESET)
    print(_BOLD + _WHITE + "  🦅  JATAYU  —  Autonomous Fraud Detection  " + _RESET)
    print(_BOLD + _CYAN + "━" * width + _RESET)
    print(f"  {_BOLD}Traffic Mode:{_RESET}  {_YELLOW}{mode.value}{_RESET}")
    print(f"  {_BOLD}Transactions:{_RESET}  {count}")
    print(f"  {_BOLD}Stream delay:{_RESET}  {delay}s per transaction")
    print(_GREY + "  Agents: TransactionMonitoring → PatternDetection → "
          "RiskAssessment → AlertBlock → ComplianceLogging" + _RESET)
    print(_BOLD + _CYAN + "━" * width + _RESET)
    print()


def _print_transaction(msg, index: int, total: int) -> None:
    """Print a formatted summary + full JSON for one enriched message."""
    action = msg.action_taken or Action.PASS
    color, icon, label = _ACTION_STYLE.get(action, (_WHITE, "⚪", action.value))

    score_str  = f"{msg.fraud_score:.4f}" if msg.fraud_score is not None else "N/A"
    pattern    = (msg.pattern_type.value  if hasattr(msg.pattern_type, "value")
                  else str(msg.pattern_type))
    risk       = (msg.risk_level.value    if hasattr(msg.risk_level, "value")
                  else str(msg.risk_level))
    txn_type   = (msg.type.value          if hasattr(msg.type, "value") else str(msg.type))

    # ── One-line summary ──────────────────────────────────────────────────────
    print(
        f"{_BOLD}[{index:>3}/{total}]{_RESET} "
        f"{color}{icon} {label:<13}{_RESET} │ "
        f"score={_BOLD}{score_str}{_RESET} │ "
        f"pattern={_YELLOW}{pattern:<18}{_RESET} │ "
        f"risk={color}{risk:<10}{_RESET} │ "
        f"{txn_type:<10} ${msg.amount:>12,.2f}"
    )
    print(f"          sender={_CYAN}{msg.nameOrig}{_RESET}  "
          f"→  dest={_CYAN}{msg.nameDest}{_RESET}  "
          f"ip={_GREY}{msg.ip_address}{_RESET}  "
          f"device={_GREY}{msg.device_id}{_RESET}")

    if msg.explanation:
        print(f"          {_DIM}💬 {msg.explanation}{_RESET}")

    # ── Full JSON (dimmed) ────────────────────────────────────────────────────
    full = msg.to_dict()
    # Remove verbose audit_log from the inline print (it duplicates everything)
    display = {k: v for k, v in full.items() if k != "audit_log"}
    lines = json.dumps(display, indent=4, default=str).splitlines()
    for line in lines:
        print(f"    {_DIM}{line}{_RESET}")
    print()


def _print_summary(processed: int, blocked: int, held: int, flagged: int) -> None:
    print(_BOLD + _CYAN + "━" * 70 + _RESET)
    print(f"  {_BOLD}Session Summary{_RESET}")
    print(f"  Total processed : {processed}")
    print(f"  🔴 Blocked       : {_RED}{blocked}{_RESET}")
    print(f"  🟠 Held          : {_ORANGE}{held}{_RESET}")
    print(f"  🟡 Flagged       : {_YELLOW}{flagged}{_RESET}")
    print(f"  🟢 Passed        : {_GREEN}{processed - blocked - held - flagged}{_RESET}")
    print(_BOLD + _CYAN + "━" * 70 + _RESET)
    print()


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Jatayu Fraud Detection — Agent Orchestration Demo",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument(
        "--mode",
        choices=["normal", "mule_network", "account_takeover"],
        default="normal",
        help="Traffic mode to simulate (default: normal)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=20,
        help="Number of transactions to stream (default: 20)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.3,
        help="Seconds between transactions for real-time feel (default: 0.3)",
    )
    parser.add_argument(
        "--export",
        type=str,
        default=None,
        metavar="FILE",
        help="Export full audit trail to a JSONL file after the run",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=None,
        help="Random seed for reproducible demo output",
    )

    args = parser.parse_args()

    mode_map = {
        "normal":           TrafficMode.NORMAL,
        "mule_network":     TrafficMode.MULE_NETWORK,
        "account_takeover": TrafficMode.ACCOUNT_TAKEOVER,
    }
    mode = mode_map[args.mode]

    _print_banner(mode, args.count, args.delay)

    generator    = SyntheticTrafficGenerator(
        mode=mode,
        delay_seconds=args.delay,
        max_count=args.count,
        seed=args.seed,
    )
    orchestrator = Orchestrator()

    blocked = held = flagged = processed = 0

    for i, msg in enumerate(orchestrator.run(generator), start=1):
        processed += 1
        action = msg.action_taken or Action.PASS
        if action == Action.BLOCK:
            blocked += 1
        elif action == Action.HOLD:
            held += 1
        elif action == Action.SILENT_FLAG:
            flagged += 1

        _print_transaction(msg, i, args.count)

    _print_summary(processed, blocked, held, flagged)

    if args.export:
        orchestrator.agent5.export_jsonl(args.export)
        print(f"  📁 Audit trail exported → {args.export}\n")


if __name__ == "__main__":
    main()
