"""
compliance_logging_agent.py — Agent 5: Compliance Logging

Generates a structured audit log entry from the full decision chain accumulated
across all previous agents. By the time this agent runs, TransactionMessage
contains the complete pipeline record.

Current implementation: in-memory log list + console logging.
TODO: Persist to append-only JSONL file / Flask audit endpoint.
"""

from __future__ import annotations

import logging
import time
from typing import Any

from agents.base_agent import BaseAgent
from agents.models import TransactionMessage

logger = logging.getLogger(__name__)


class ComplianceLoggingAgent(BaseAgent):
    """
    Agent 5 — Compliance Logging.

    Reads: the entire TransactionMessage (all fields from Agents 1–4).

    Writes to TransactionMessage:
        msg.audit_log → structured dict with the full decision chain

    Also appends to self.audit_trail (in-memory list) for batch export.
    """

    name = "ComplianceLoggingAgent"

    def __init__(self) -> None:
        # In-memory audit trail — all transactions processed this session.
        # TODO: Replace with persistent append-only JSONL writer:
        #
        #   self._log_file = open("audit_trail.jsonl", "a", buffering=1)
        #   # Use line-buffering (buffering=1) so each entry is flushed immediately.
        #   # On shutdown, call self._log_file.close().
        #
        # Or, for a Flask API integration:
        #   import requests
        #   self._audit_endpoint = "http://localhost:5000/api/audit"
        #   # In _process(), POST the audit_log dict to this endpoint.
        self.audit_trail: list[dict[str, Any]] = []

        logger.info("[%s] Initialized (in-memory audit trail)", self.name)

    def _process(self, msg: TransactionMessage) -> TransactionMessage:
        entry = self._build_audit_entry(msg)
        msg.audit_log = entry

        # Append to in-memory trail
        self.audit_trail.append(entry)

        # TODO: Replace logger.info with write to persistent store (see __init__).
        logger.info(
            "[AUDIT] txn=%s | action=%s | risk=%s | score=%.4f",
            entry["transaction_id"],
            entry["action_taken"],
            entry["risk_level"],
            entry["fraud_score"] or 0.0,
        )
        return msg

    def _build_audit_entry(self, msg: TransactionMessage) -> dict[str, Any]:
        """
        Build the structured audit log entry from the full decision chain.

        Telemetry fields:
          - pipeline_end_ms     — set by the Orchestrator before Agent 5 is
                                  called; marks end of the decision pipeline.
                                  Agent 5 reads this value directly instead of
                                  stamping its own time so that decision_latency_ms
                                  excludes compliance logging overhead.
          - logged_at_ms        — when this audit entry was written (Agent 5 time).
          - decision_latency_ms — pipeline_end_ms - pipeline_start_ms (Agents 1–4).
          - audit_overhead_ms   — logged_at_ms - pipeline_end_ms (Agent 5 only).

        ── TODO: Add regulatory fields before production use ─────────────────────
        Required fields for most financial compliance frameworks:
          - agent_versions        (dict of each agent's software version)
          - model_version         (already present as msg.model_version)
          - human_review_flag     (True if action == HOLD)
          - data_residency_region (for GDPR / data localisation)
        """
        logged_at_ms = time.time() * 1000
        # Use the Orchestrator-stamped pipeline_end_ms as the authoritative
        # boundary between decision-making and audit logging.  Fall back to
        # logged_at_ms only if the field was not set (e.g. in unit tests).
        pipeline_end_ms = msg.pipeline_end_ms if msg.pipeline_end_ms is not None else logged_at_ms

        return {
            # ── Identity ──────────────────────────────────────────────────────
            "transaction_id":   msg.transaction_id,
            "generated_at":     msg.generated_at,
            "logged_at_ms":     logged_at_ms,

            # ── Raw transaction ───────────────────────────────────────────────
            "step":             msg.step,
            "type":             msg.type.value if hasattr(msg.type, "value") else msg.type,
            "amount":           msg.amount,
            "nameOrig":         msg.nameOrig,
            "nameDest":         msg.nameDest,
            "oldbalanceOrg":    msg.oldbalanceOrg,
            "newbalanceOrig":   msg.newbalanceOrig,
            "oldbalanceDest":   msg.oldbalanceDest,
            "newbalanceDest":   msg.newbalanceDest,
            "ip_address":       msg.ip_address,
            "device_id":        msg.device_id,

            # ── Agent 1: Fraud Scoring ────────────────────────────────────────
            "fraud_score":      msg.fraud_score,
            "fraud_label":      msg.fraud_label,
            "top_features":     msg.top_features,
            "model_version":    msg.model_version,

            # ── Agent 2: Pattern Detection ────────────────────────────────────
            "pattern_type":         msg.pattern_type.value
                                    if hasattr(msg.pattern_type, "value") else msg.pattern_type,
            "pattern_confidence":   msg.pattern_confidence,
            "window_snapshot":      msg.window_snapshot,

            # ── Agent 3: Risk Assessment ──────────────────────────────────────
            "risk_level":           msg.risk_level.value
                                    if hasattr(msg.risk_level, "value") else msg.risk_level,
            "recommended_action":   msg.recommended_action.value
                                    if hasattr(msg.recommended_action, "value") else msg.recommended_action,
            "account_context":      msg.account_context,

            # ── Agent 4: Alert & Block ────────────────────────────────────────
            "action_taken":     msg.action_taken.value
                                if hasattr(msg.action_taken, "value") else msg.action_taken,
            "explanation":      msg.explanation,

            # ── Pipeline telemetry ────────────────────────────────────────────
            "pipeline_start_ms":    msg.pipeline_start_ms,
            "pipeline_end_ms":      pipeline_end_ms,
            "decision_latency_ms":  (
                round(pipeline_end_ms - msg.pipeline_start_ms, 2)
                if msg.pipeline_start_ms is not None else None
            ),
            "audit_overhead_ms":    round(logged_at_ms - pipeline_end_ms, 2),

            # ── Per-agent provenance ──────────────────────────────────────────
            # Each entry is an AgentMeta dict: {agent_name, status, latency_ms,
            # error, confidence}.  Enables per-agent fault attribution and
            # latency profiling without a separate side-channel.
            "pipeline_metadata": [
                {
                    "agent_name": m.agent_name,
                    "status":     m.status,
                    "latency_ms": m.latency_ms,
                    "error":      m.error,
                    "confidence": m.confidence,
                }
                for m in msg.pipeline_metadata
            ],

            # TODO: Add the regulatory fields listed in the docstring above.
        }

    def export_jsonl(self, path: str) -> None:
        """
        Dump the full in-memory audit trail to a JSONL file.

        Usage:
            compliance_agent.export_jsonl("audit_trail.jsonl")

        TODO: Remove this method once the persistent writer is wired in __init__.
        """
        import json
        with open(path, "w") as fh:
            for entry in self.audit_trail:
                fh.write(json.dumps(entry, default=str) + "\n")
        logger.info("[%s] Exported %d entries → %s", self.name, len(self.audit_trail), path)
