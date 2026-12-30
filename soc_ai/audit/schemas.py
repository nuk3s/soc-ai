"""Pydantic schemas for audit events.

Every LLM I/O and every tool invocation flows through one of these. The
``reasoning_trace`` field is intentionally a sibling of ``payload`` (not
nested in it) so a downstream consumer can easily separate "what the model
said" from "what the model thought" without parsing JSON deeper.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

AuditKind = Literal[
    "llm_request",
    "llm_response",
    "tool_call",
    "tool_result",
    "model_response",
    "approval_request",
    "approval_required",
    "approval_decision",
    "session_start",
    "session_end",
    "alert_context",
    "enriched_alert_context",
    "classification",
    "triage_report",
    "investigation_transcript",
    # Theme-1 investigation loop (synth-first pipeline)
    "investigation_loop_entered",
    "synth_round1_skipped",
    # The swarm triage experiment (soc_ai.agent.swarm): one agent of the
    # advocates or planes strategy started, and finished with its role, its
    # calls, its tokens and its brief. Must be valid audit kinds or _audit
    # drops them, the trap the downgrade kinds below hit.
    "swarm_agent_started",
    "swarm_agent_finished",
    # proactive context budgeting: oldest pivot events dropped to fit the
    # analyst model's input window (soc_ai.agent.context_budget)
    "context_trimmed",
    # a dispositive decision template lent its own cited_evidence to a report
    # that cited nothing, so the grounds the verdict rests on are on the record
    # rather than implied. Must be a valid audit kind or _audit silently drops
    # it (the recurring trap the downgrade kinds below document).
    "template_grounds_adopted",
    # the investigation loop's own evidence bullets were carried into a report
    # that cited nothing (soc_ai/agent/gates.py::_carry_investigator_evidence).
    # The transcript held the grounds and the handoff to the synthesizer lost
    # them, so a third of runs shipped a verdict that read as unsupported and
    # 713 of those were acknowledged in Security Onion. Must be a valid audit
    # kind or _audit silently drops it (the recurring trap the downgrade kinds
    # document below).
    "investigator_evidence_carried",
    # citation validators (orchestrator synth-first path)
    "citation_validation",
    "citation_cap",
    "template_ceiling",
    "verdict_floor_rewrite",
    # evidence-conditional confidence floor raise (gates._apply_confidence_
    # floor_raise): a grounded true_positive below the escalation floor is
    # raised to 0.70. Payload carries grounded_by (ioc_hit /
    # decisive_pivot_value / retrieved_decisive_value /
    # retrieved_beacon_profile) — without this event the 2026-08-27 batch
    # could not tell a gate-raised 0.70 from a model-asserted one. Must be a
    # valid audit kind or _audit silently drops it (the recurring trap the
    # downgrade kinds document below).
    "confidence_floor_raise",
    # coverage / rubric
    "coverage_cap",
    "rubric_derivation",
    # fast-path flow
    "fast_path_escalation",
    "fast_path_evidence_guard",
    "fast_path_verdict_cap",
    # icmp / targeted dispatch
    "icmp_solicited_downgrade",
    "targeted_dispatch",
    "targeted_tool_result",
    # flag-gated N-sample self-consistency vote on the final verdict
    # (verdict_consistency_samples > 1; a split lands verdict=inconclusive)
    "self_consistency_vote",
    # a "no host telemetry" sentence rewritten from the prefetch host coverage
    "host_coverage_grounding",
    # F3. The address took the place of a machine name that no record holds, or
    # the sentence of the name went. Payload: each name with its address.
    "machine_name_grounding",
    # F3. Each sentence of the summary named such a machine, so no reason was
    # left and the verdict became needs_more_info.
    "machine_name_downgrade",
    # decision helpers
    "decision_template_match",
    "recommended_actions_blocked",
    # E4.2 deterministic investigation memory: prior-outcome digests injected
    # into the synth round-1 prompt (soc_ai/agent/orchestrator.py). Payload is
    # deliberately light — count/window plus per-item id/verdict/matched_on,
    # never rationale text. Emitted ONLY when a non-empty block was actually
    # injected; must be a valid audit kind or _audit silently drops it (same
    # trap the downgrade kinds hit above).
    "prior_outcomes",
    # Chat-transcript memory (sibling of prior_outcomes): past-chat snippet
    # digests injected into the synth round-1 prompt as CONTEXT ONLY (never
    # evidence — user statements in transcripts may be wrong). Payload is
    # deliberately light — count/window plus per-item source/thread_id/role,
    # never snippet text. Emitted ONLY when a non-empty block was actually
    # injected; must be a valid audit kind or _audit silently drops it.
    "chat_memory",
    # evidence-gate / anchor downgrades (emitted by the synth-first + legacy
    # post-validators). Without these the AuditEvent Literal rejected them and
    # _audit swallowed the ValidationError — so every such downgrade was silently
    # dropped from the audit trail (caught by the docs-vs-code accuracy gate).
    "evidence_gate_downgrade",
    # the gate's other outcome: a zero-tool verdict EXEMPTED because it cites
    # correlated prefetched-pivot evidence. Audit-only until 2026-08-27, which
    # made "the gate passed this" indistinguishable from "the gate never ran".
    "evidence_gate_pivot_exemption",
    "ungrounded_host_anchored_tp_downgrade",
    "malware_rule_name_ungrounded_downgrade",
    # decisive-value support gate (H1's deferred half, 2026-08-25 audit): the
    # verdict asserts an indicator value (a global IP / a hash) that appears
    # in no retrieved document. `_cap` = partial support, confidence banded;
    # `_downgrade` = no asserted value retrieved, verdict coerced to
    # needs_more_info. Must be valid audit kinds or _audit silently drops them
    # (the recurring trap documented on the downgrade kinds above).
    "decisive_value_support_cap",
    "unsupported_decisive_value_downgrade",
    # H2 impact guard (gates._settle_impact): a true positive said `succeeded`
    # and cited no fetched record with content of the event, so the impact
    # reads `attempted`. The verdict does not change. Must be a valid audit
    # kind or _audit drops it (the trap documented on the downgrade kinds).
    "impact_evidence_downgrade",
    # One model call hit its output token limit before a response and ran one
    # more time with low reasoning (soc_ai.agent.models). Payload carries the
    # phase and the error text. Must be a valid audit kind or _audit drops it.
    "token_limit_retry",
    # retask
    "usage",
    "retask",
    "retask_skipped_no_closeable_gap",
    # oracle frontier adjudication
    "oracle_escalation",
    "oracle_adjudication",
    # adjudicate() returned None (residue refusal, gateway error, unparseable
    # verdict, or payload-serialization failure) and the local verdict stood.
    # Before this kind existed a failed second opinion emitted NOTHING after
    # oracle_escalation (scenario b8, 2026-08-27 measurement) — silently
    # indistinguishable from an adjudication that never happened. Payload
    # carries the client-reported reason + the retained local verdict.
    "oracle_adjudication_failed",
    # oracle_rule_mode=shadow: the classic rule decided, and this row records
    # what the uncertainty rule would have done. No Oracle call comes from it.
    "oracle_shadow",
    # An escalation that made no call: the Oracle route was paused after a
    # usage limit or a run of server errors (soc_ai.oracle.breaker). Payload
    # carries the pause reason and the reset time.
    "oracle_skipped",
    # model-fitness preflight probe (soc_ai/webui/probes.probe_model_fitness):
    # emitted by GET /config/model-fitness with the overall grade so an operator
    # switching analyst_model to an unfit model leaves an audit trail of the
    # warning that was surfaced. Read-only probe; never a mutating write.
    "model_fitness",
    # investigation-history → runbook-draft promotion (soc_ai/webui/
    # runbook_promotion.py, POST /runbooks/promote). Emitted best-effort when a
    # distillation lands a DRAFT runbook so "the machine wrote a runbook from N
    # investigations of rule X" is provable from the trail. Payload is
    # deliberately light — rule name + input counts + the new runbook id, never
    # the distilled content (it may carry internal identifiers, and the row
    # itself is already in the store). Must be a valid audit kind or _audit
    # silently drops it (the recurring trap documented on the downgrade kinds).
    "runbook_promotion",
    # nightly quality micro-eval regression (soc_ai/cli.py eval-nightly). Emitted
    # best-effort when the trend detector trips — payload carries the mode, the
    # detector's reason strings, and the snapshot metrics, so "quality degraded
    # on <date>" is provable from the audit trail even after the 90-row snapshot
    # prune. Must be a valid audit kind or the write is silently dropped (the
    # same trap the downgrade kinds document above).
    "quality_regression",
    # Scheduled tamper-evident-chain verification (soc_ai/main.py
    # _audit_verify_loop). Written on a NON-ok outcome only: the payload carries
    # the epoch tally, the break's kind and seq, and whether the current epoch
    # is the broken one. The record goes into the very chain it is reporting on,
    # which is the point — the finding is then as durable and as tamper-evident
    # as everything else, and the next verification covers it too. Must be a
    # valid audit kind or the write is silently dropped (the same trap the
    # downgrade kinds document above).
    "audit_chain_verification",
    # Model-fitness battery result. Absent until 2026-09-05, so every
    # `log_kind(kind="model_battery")` at routes_config.py raised a
    # ValidationError that the surrounding try/except swallowed — the battery
    # completed and its audit trail silently did not.
    "model_battery",
    # alert ownership / triage-state changes (soc_ai/api/webui/routes_alert_actions.py
    # POST /alerts/assign). Emitted best-effort on assign / state-change / unassign / undo so a
    # multi-analyst team has a trail of who took (or released) a rule and moved it through
    # owned → in_review → done. A failed audit index must never break the assignment write.
    "assignment",
    # outbound notification webhook (soc_ai/notify.py::fire). Emitted best-effort on
    # EVERY attempted send (high-confidence TP, hunt threat finding, model-fitness
    # FAIL, or the canned Test event) so the ONLY new outbound egress path leaves an
    # audit trail. The webhook URL is a secret and NEVER appears in the payload —
    # only the format + outcome (ok/status/error). A failed audit index must never
    # break a send (fail-soft).
    "notification",
    # unattended high-confidence-FP acknowledge (maybe_auto_ack_fp). Emitted as a
    # StepEvent AND written to the audit trail; the WebUI reads it back
    # (webui_api ``e.kind == "auto_ack"``) to badge an alert as auto-acked, so it
    # MUST be a valid audit kind or every auto-ack fails to record and the badge
    # never shows.
    "auto_ack",
    # unattended acknowledge written by auto-triage's verdict-INHERITANCE path
    # (soc_ai/webui/autotriage.py::_ack_inherited_fps), which acks a sibling
    # alert off another investigation's verdict and creates no investigation row
    # of its own. The ack_alert tool_call/tool_result records execute_write_tool
    # already writes name the alert but not where the verdict came from, so on
    # the deployed instance 110,635 grid writes were attributable to a user
    # string and nothing else. This record carries ``inherited_from`` — the
    # investigation whose false positive authorized the write — so the trail can
    # be walked back from the ack to the reasoning. Must be a valid audit kind
    # or _audit silently drops it (the recurring trap the downgrade kinds
    # document above).
    "auto_ack_inherited",
    # auto-ack ARMED for a confident FP but held back by a guard
    # (maybe_auto_ack_fp: high_stakes severity/exploit-class cap, or confidence
    # below the threshold). Recorded so the drawer can explain WHY the pending
    # ack needs a human (_build_actions ``e.kind == "auto_ack_skipped"`` →
    # pendingNote). No write happened; the payload carries reason + numbers.
    "auto_ack_skipped",
    # another completed investigation covered the same network session (same
    # community id, inside the session window). Emitted whenever one exists,
    # agreeing or not, so the analyst is told the two alerts are one session and
    # gets the other investigation's id. The payload carries that id and its
    # verdict, never the session's contents.
    "session_prior",
    # the verdicts that soc-ai gave earlier to the same rule on the same source
    # and destination, read when earlier_verdicts_enabled is on and injected
    # into every verdict writer. The payload carries the counts, each item with
    # its id, date, verdict, confidence and quoted summary sentence, and the
    # full block text that the prompts received. Older bundles hold the ids and
    # the verdicts only.
    "earlier_verdicts",
    # this run reached a benign verdict on a session another investigation had
    # already called a true positive, and the close was refused. Recorded
    # separately from session_prior because a contradiction is a different fact
    # from a resemblance: this one changed the verdict.
    "session_verdict_conflict",
    # an analyst set the verdict of this alert on an earlier run (a manual
    # override or an applied chat proposal), and this run was told so. The
    # payload carries the run id, the verdict and the analyst, never the note.
    "analyst_verdict",
    # analyst-egress fail-closed residue sweep (soc_ai/agent/orchestrator.py::
    # _guard_egress). Emitted best-effort when analyst_redaction_fail_closed is on
    # and the INDEPENDENT unsafe_residue detector finds an internal identifier that
    # survived sanitization on a composed outbound message: the analyst model is
    # NOT called and the run lands a pipeline error. The payload carries only the
    # leaked-identifier COUNT + the call site — NEVER the leaked values (logging
    # them would defect on the whole point of the block). A failed audit index
    # must never turn a blocked-egress into an actual egress (fail-soft).
    "egress_blocked",
    # Host dossier — durable, provenance-tagged asset context (soc_ai/dossier,
    # soc_ai/api/webui/routes_dossier.py). Three kinds, one per way a host's
    # asset facts change hands:
    #   * host_dossier — the block injected into an investigation prompt.
    #     Emitted ONLY when a non-empty block was actually built (the
    #     prior_outcomes rule above), so "the model was told this host is a
    #     hypervisor whose policy forbids interactive SSH" is provable later.
    #   * dossier_override — an operator declaring a field by hand. That lane
    #     outranks every inference for as long as it stands, so who set it, on
    #     what host, and when belongs on the record.
    #   * dossier_conflict_nudge — the rate-limited prod raised when telemetry
    #     keeps disagreeing with an operator value (and the snooze that answers
    #     it). The audit line is what makes a prod nobody clicked visible.
    # Undeclared kinds are silently dropped by _audit — the same trap the
    # downgrade kinds above document.
    "host_dossier",
    "dossier_override",
    "dossier_conflict_nudge",
    # The estate model (soc_ai/hunting/estate_model): one record per daily fit
    # that wrote a model file. The payload carries the sha256 of the file, its
    # name, the fit time and the state. soc-ai loads a model file only by the
    # hash its own store recorded, and this record puts the same hash in the
    # tamper-evident chain (condition 2 of the tier 3 dependency policy).
    "estate_model_fit",
    # "Dismiss all" in the bell marked every unread shadow hit up to a moment
    # as read (POST /hunts/shadow-hits/read-all). One click takes hundreds of
    # hits off the needs-you count, so who did it, when, up to which moment and
    # how many rows it read belongs on the record. Must be a valid audit kind
    # or _audit drops it, the trap the downgrade kinds above document.
    "shadow_hits_read",
    # The grid-gap recovery (soc_ai/api/webui/routes_grid_gaps.py). An
    # operator gap makes every reader treat its hours as unknown, and one
    # review marks every hit of a gap benign in one click. Who did it, when,
    # on which gap and on how many rows belongs on the record. Must be valid
    # audit kinds or _audit drops them, the trap the downgrade kinds above
    # document.
    "grid_gap_recorded",
    "grid_gap_hits_benign",
    # An operator cancelled a running backtest (POST /backtest/{id}/cancel,
    # R5-I9). The run stops after the alert in flight, so who stopped it, when,
    # and how many alerts had run belongs on the record. Must be a valid audit
    # kind or _audit drops it, the trap the downgrade kinds above document.
    "backtest_cancelled",
    # The per-claim "Check Security Onion now" on the Status page settled an
    # escalation claim (POST /escalations/check, R5-I5): it wrote the case id
    # from a grid link onto the claim, or released a claim with no case. A
    # release lets the alert be escalated again, so who did it, when and on
    # which alert belongs on the record. Must be a valid audit kind or _audit
    # drops it, the trap the downgrade kinds above document.
    "escalation_claim_settled",
    # A bulk decision on leads (soc_ai/api/webui/routes_lead_bulk.py). One
    # press dismisses, reopens or hunts up to 200 leads. Each lead's history
    # holds its own row, and this record holds the press: who, which leads,
    # and what each lead got. Must be a valid audit kind or _audit drops it.
    "leads_bulk_decision",
    # Authorized activity (soc_ai/store/authorized_activity.py). An analyst
    # records that some activity is authorized, and a run inside that scope
    # then requests no case. The record hides work from the queue, so each
    # step is on the trail: who created it and with which scope, each run
    # that matched it, each run that came close and was outside it, its
    # expiry and its revoke. Each must be a valid audit kind or _audit drops
    # it, the trap the downgrade kinds above document.
    "authorized_activity_created",
    "authorized_activity_matched",
    "authorized_activity_outside",
    "authorized_activity_expired",
    "authorized_activity_revoked",
    # A decision on a campaign (soc_ai/api/webui/routes_campaigns.py). A close
    # takes the campaign out of Needs you, so its record is written before the
    # commit and fails closed. An analyst who opens the campaign again gets a
    # record too. Each must be a valid audit kind or _audit drops it.
    "campaign_closed",
    "campaign_reopened",
    # An analyst took an investigation out of a campaign, joined one to it, or
    # undid either (soc_ai/api/webui/routes_campaigns.py). The campaign record
    # of authorized activity reuses the authorized_activity kinds above.
    "campaign_excluded",
    "campaign_included",
    "campaign_override_undone",
    # The one Security Onion case of a campaign
    # (soc_ai/api/webui/routes_campaign_case.py). The decision ``case`` takes
    # the campaign out of Needs you, so ``campaign_case_opened`` comes before
    # the commit and fails closed. ``campaign_case_failed`` states a press that
    # opened no case, or a decision that the store did not save.
    # ``campaign_case_retry`` comes before an analyst clears an intent with no
    # result, and fails closed. ``campaign_case_commented`` follows each
    # comment of the step after a rebuild. Each must be a valid audit kind or
    # _audit drops it.
    "campaign_case_opened",
    "campaign_case_failed",
    "campaign_case_retry",
    "campaign_case_commented",
    # A campaign decision whose record above came first and whose store write
    # then failed (soc_ai/api/webui/_decision_commit.py). The trail must state
    # that the change did not happen. Each must be a valid audit kind or _audit
    # drops it.
    "campaign_close_failed",
    "campaign_exclude_failed",
    "campaign_include_failed",
    "campaign_override_undo_failed",
    "authorized_activity_create_failed",
    "authorized_activity_revoke_failed",
    # A clear of an old item of Needs you, and its undo
    # (soc_ai/webui/needs_you_clear.py, `soc-ai needs-you`). A clear hides
    # work from the analyst, so its record comes before the store write and
    # fails closed. Each must be a valid audit kind or _audit drops it.
    "needs_you_cleared",
    "needs_you_restored",
    # A clear or a restore whose record above came first and whose store
    # write then failed. The trail must state that the change did not happen.
    "needs_you_clear_failed",
    "needs_you_restore_failed",
    # Mark as handled on a true positive with no action that soc-ai can
    # execute, and its put back (soc_ai/webui/needs_you_handled.py). The
    # mark takes the investigation out of Needs you, so its record comes
    # before the store write and fails closed. A ``_failed`` record states a
    # mark or a put back whose store write failed after the record. Each
    # must be a valid audit kind or _audit drops it.
    "needs_you_handled",
    "needs_you_handled_undone",
    "needs_you_handled_failed",
    "needs_you_handled_undo_failed",
    # The Dismiss of a failed investigation, and its Undo
    # (soc_ai/api/webui/routes_investigations.py, POST
    # /investigations/{id}/dismiss-error and .../undo). Each press that
    # changed the row gets one record with the actor, after the store write.
    # The press changes no decision of the analyst on a threat and nothing in
    # Security Onion, so the record does not gate it and a failed record
    # write is logged. Each must be a valid audit kind or _audit drops it.
    "error_dismissed",
    "error_dismissed_undone",
    # A decision of the analyst on the open false positives of a rule
    # (soc_ai/api/webui/routes_rule_decisions.py). The decision writes to
    # Security Onion, so ``rule_decision_made`` comes before the first write
    # and fails closed. ``rule_decision_result`` states what the background
    # work wrote. ``rule_decision_ended`` states the end of a standing
    # decision. ``rule_decision_failed`` states a decision that the store did
    # not save after its record. Each must be a valid audit kind or _audit
    # drops it.
    "rule_decision_made",
    "rule_decision_result",
    "rule_decision_ended",
    "rule_decision_failed",
    # Account actions and setting changes (soc_ai/api/webui/_admin_audit.py,
    # finding 6 of 2026-12-12). Each route writes one record after its store
    # write. The record names the actor, the target and, for a setting that
    # is not secret, the old and the new value. No record holds a password, a
    # token value or a hash. The records fail open: the operator must be able
    # to change audit_fail_closed while the audit trail is down. Each must be
    # a valid audit kind or _audit drops it.
    "user_created",
    "user_role_changed",
    "user_disabled",
    "user_enabled",
    "user_password_reset",
    "user_password_changed",
    "api_token_created",
    "api_token_revoked",
    "setting_changed",
    "setting_cleared",
    # A credential check reached its lock: the sign-in form for a username or
    # for an address, or the password change form for an account. One record
    # for each lock, never one for each refused try.
    "sign_in_locked",
    "password_change_locked",
    # A bulk press of the console or of a chat card (soc_ai/webui/bulk_verbs.py,
    # migration 0080). ``bulk_press_made`` is the intent record: it comes
    # before the first write, it holds the ids in chunks of 500 for each
    # record, and it fails closed. A failed intent record stops the press with
    # zero writes. ``bulk_press_result`` states what the press did, and
    # ``bulk_press_failed`` states a press that stopped on an error after its
    # intent record. Each must be a valid audit kind or _audit drops it.
    "bulk_press_made",
    "bulk_press_result",
    "bulk_press_failed",
    # A chat action (soc_ai/webui/chat_actions/). ``chat_action_proposed``
    # states a proposal row, and ``chat_action_refused`` states a proposal
    # that the grounding gate refused. ``chat_action_confirmed`` is the intent
    # record of the press of a card: it comes before the first write and
    # fails closed. ``chat_action_result`` states what the press did. Each
    # must be a valid audit kind or _audit drops it.
    "chat_action_proposed",
    "chat_action_refused",
    "chat_action_confirmed",
    "chat_action_result",
    # The Undo of an applied chat verdict card
    # (soc_ai/api/webui/routes_actions.py, POST
    # /investigations/{id}/resolve/undo). ``chat_verdict_undo`` is the intent
    # record: it comes before the restore and fails closed.
    # ``chat_verdict_undo_result`` states the restore. Each must be a valid
    # audit kind or _audit drops it.
    "chat_verdict_undo",
    "chat_verdict_undo_result",
    # The delete of an investigation or of a hunt (admin only). The record
    # comes before the store delete and fails closed. Each must be a valid
    # audit kind or _audit drops it.
    "investigation_deleted",
    "hunt_deleted",
    "done",
    "error",
]


class AuditEvent(BaseModel):
    """One event in the audit log.

    The trailing ``seq``/``prev_hash``/``hash`` fields form a tamper-evident
    hash chain (see :mod:`soc_ai.audit.logger`). They are ``None`` on a freshly
    constructed event and stamped by :meth:`AuditLogger.log` just before the ES
    write. They are intentionally *optional* so records written before the
    hash-chain feature shipped (and any externally constructed events) still
    parse.
    """

    session_id: str
    user: str = "unknown"
    # Structured approver identity for write-tool execution (ack/escalate/
    # comment). Resolved from the session/token via ``identify_caller`` at
    # write-execution time. ``None`` on non-write events; the literal
    # string ``"anonymous"`` when a write is executed with no authenticated
    # caller (dev / no-auth) — distinct from the generic ``"unknown"`` default
    # so an unattributed write is explicit, not a missing field.
    approved_by: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    kind: AuditKind
    payload: dict[str, Any] = Field(default_factory=dict)
    reasoning_trace: str | None = None
    model_alias: str | None = None
    reasoning_mode: str | None = None
    redacted: bool = False
    # --- Tamper-evident hash chain (stamped at log() time) -----------------
    seq: int | None = None
    prev_hash: str | None = None
    hash: str | None = None
