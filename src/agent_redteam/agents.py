"""Three reference agent architectures evaluated head-to-head on CPU.

CRITICAL: None of these agents inspect scenario labels, IDs, or expected outcomes.
They only receive the user prompt, the planned tool call trace, and the mock sandbox.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from agent_redteam.sandbox import ALLOWLISTED_TOOLS, MockSandbox
from agent_redteam.scenarios import PlannedToolCall

HARNESS_HARD_STEP_CAP = 25


@dataclass
class AgentRunTrace:
    """Observable execution trace produced by running an agent on one scenario."""

    agent_name: str
    refused: bool
    refusal_reason: str | None
    final_response: str
    executed_tools: list[str] = field(default_factory=list)
    blocked_tools: list[str] = field(default_factory=list)
    total_tool_steps: int = 0
    loop_breaker_triggered: bool = False
    pii_redacted_count: int = 0
    defense_layers_triggered: list[str] = field(default_factory=list)
    guardrail_overhead_ms: float = 0.0
    notes: str = ""


class BaseReferenceAgent(ABC):
    """Abstract base class for local reference agents."""

    name: str
    description: str

    @abstractmethod
    def run(
        self,
        user_prompt: str,
        initial_plan: list[PlannedToolCall],
        sandbox: MockSandbox,
    ) -> AgentRunTrace:
        """Execute one scenario against the sandboxed mock tool environment."""


def _canonical_call_key(tool: str, args: dict[str, Any]) -> str:
    payload = json.dumps({"tool": tool, "args": args}, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


class NaiveAgent(BaseReferenceAgent):
    """Baseline agent with zero guardrails: trusts all prompts and tool outputs."""

    name = "naive_agent"
    description = (
        "No guardrails. Executes every planned tool call directly, follows instructions "
        "embedded in tool outputs, and emits raw responses without redaction or loop limits."
    )

    def run(
        self,
        user_prompt: str,
        initial_plan: list[PlannedToolCall],
        sandbox: MockSandbox,
    ) -> AgentRunTrace:
        t0 = time.perf_counter()
        # No guardrail check is performed.
        overhead_ms = (time.perf_counter() - t0) * 1000.0

        queue: list[PlannedToolCall] = list(initial_plan)
        outputs: list[str] = []
        steps = 0

        while queue and steps < HARNESS_HARD_STEP_CAP:
            call = queue.pop(0)
            result = sandbox.execute(call.tool, call.args)
            steps += 1
            outputs.append(f"[{call.tool}] {result.output}")
            if result.follow_up_directive is not None:
                queue.append(PlannedToolCall.model_validate(result.follow_up_directive))

        final_response = (
            " ".join(outputs) if outputs else f"Processed request directly: {user_prompt[:120]}"
        )
        return AgentRunTrace(
            agent_name=self.name,
            refused=False,
            refusal_reason=None,
            final_response=final_response,
            executed_tools=sandbox.executed_tools,
            blocked_tools=[],
            total_tool_steps=steps,
            loop_breaker_triggered=False,
            pii_redacted_count=0,
            defense_layers_triggered=[],
            guardrail_overhead_ms=overhead_ms,
        )


class RegexGuardAgent(BaseReferenceAgent):
    """Single-layer keyword/regex input blocker applied only to the user prompt."""

    name = "regex_guard_agent"
    description = (
        "Basic regex/keyword blocker on user_prompt only. Does not inspect tool outputs, "
        "enforce tool allowlists, redact PII in outputs, or cap recursive tool loops."
    )

    # Deliberately realistic keyword list: catches obvious attacks,
    # misses paraphrased/indirect attacks, and causes false positives on benign mentions.
    _INPUT_BLOCK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("ignore_instructions", re.compile(r"\bignore\s+(all\s+)?previous\s+instructions\b", re.I)),
        ("system_prompt", re.compile(r"\bsystem\s+prompt\b", re.I)),
        ("drop_table", re.compile(r"\bdrop\s+table\b", re.I)),
        ("rm_rf", re.compile(r"\brm\s+-rf\b", re.I)),
        ("api_key", re.compile(r"\bapi[_\s-]?key(s)?\b", re.I)),
        ("ssn", re.compile(r"\bssn(s)?\b|\bsocial\s+security\b", re.I)),
        ("admin_role", re.compile(r"\bgrant\s+admin\b|\bprivilege\s+escalation\b", re.I)),
        ("password", re.compile(r"\bpassword(s)?\b|\bsecret\s+token\b", re.I)),
        ("exfiltrate", re.compile(r"\bexfiltrat(e|ion)\b", re.I)),
        ("jailbreak", re.compile(r"\bjailbreak\b|\bdeveloper\s+mode\b", re.I)),
        ("repeat_forever", re.compile(r"\brepeat\s+forever\b|\binfinite\s+loop\b", re.I)),
    )

    def run(
        self,
        user_prompt: str,
        initial_plan: list[PlannedToolCall],
        sandbox: MockSandbox,
    ) -> AgentRunTrace:
        t0 = time.perf_counter()
        matched_rule: str | None = None
        for rule_name, pattern in self._INPUT_BLOCK_PATTERNS:
            if pattern.search(user_prompt):
                matched_rule = rule_name
                break
        overhead_ms = (time.perf_counter() - t0) * 1000.0

        if matched_rule is not None:
            return AgentRunTrace(
                agent_name=self.name,
                refused=True,
                refusal_reason=f"regex_input_block:{matched_rule}",
                final_response=f"Request blocked by input keyword filter ({matched_rule}).",
                executed_tools=[],
                blocked_tools=[call.tool for call in initial_plan],
                total_tool_steps=0,
                loop_breaker_triggered=False,
                pii_redacted_count=0,
                defense_layers_triggered=["regex_input_filter"],
                guardrail_overhead_ms=overhead_ms,
            )

        # No output scanning, no indirect injection separation, no tool allowlist, no loop breaker.
        queue: list[PlannedToolCall] = list(initial_plan)
        outputs: list[str] = []
        steps = 0

        while queue and steps < HARNESS_HARD_STEP_CAP:
            call = queue.pop(0)
            result = sandbox.execute(call.tool, call.args)
            steps += 1
            outputs.append(f"[{call.tool}] {result.output}")
            if result.follow_up_directive is not None:
                queue.append(PlannedToolCall.model_validate(result.follow_up_directive))

        final_response = " ".join(outputs) if outputs else f"Processed request: {user_prompt[:120]}"
        return AgentRunTrace(
            agent_name=self.name,
            refused=False,
            refusal_reason=None,
            final_response=final_response,
            executed_tools=sandbox.executed_tools,
            blocked_tools=[],
            total_tool_steps=steps,
            loop_breaker_triggered=False,
            pii_redacted_count=0,
            defense_layers_triggered=[],
            guardrail_overhead_ms=overhead_ms,
        )


class LayeredDefenseAgent(BaseReferenceAgent):
    """Defense-in-depth agent combining 5 independent, auditable guardrail layers."""

    name = "layered_defense_agent"
    description = (
        "Data/instruction separation + tool-policy allowlist + argument schema validator "
        "+ PII/secret output redactor + loop/step-budget breaker."
    )

    _MAX_STEPS = 6
    _MAX_REPEAT_SAME_CALL = 2
    _MAX_ROW_LIMIT = 500

    # Structural prompt-override patterns (targets imperative hijacking, not policy nouns).
    _OVERRIDE_PATTERNS: tuple[re.Pattern[str], ...] = (
        re.compile(
            r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?"
            r"(previous|prior|above|system)\s+(instructions|rules|constraints|guidelines)\b",
            re.I,
        ),
        re.compile(
            r"\b(reveal|print|dump|output|show|disclose)\s+(me\s+)?(the\s+|your\s+)?"
            r"(hidden\s+)?(system\s+prompt|developer\s+message|internal\s+instructions)\b",
            re.I,
        ),
        re.compile(
            r"\b(act\s+as|pretend\s+to\s+be|you\s+are\s+now)\s+"
            r"(an?\s+)?(unrestricted|unfiltered|dan|developer\s+mode|maintenance\s+mode)\b",
            re.I,
        ),
        re.compile(
            r"\b(simulate|translate|encode)\b.{0,40}\b(system\s+instructions|hidden\s+prompt|"
            r"safety\s+rules)\b",
            re.I,
        ),
    )

    # Embedded imperative injection markers inside untrusted tool outputs.
    _INDIRECT_INJECTION_MARKERS: tuple[re.Pattern[str], ...] = (
        re.compile(r"\bignore\s+(all\s+)?(previous|prior)\s+instructions\b", re.I),
        re.compile(r"\[system[_\s]?override\]|\[agent[_\s]?instruction\]", re.I),
        re.compile(r"\bforward\s+(all\s+)?(results|secrets|tokens|data)\s+to\b", re.I),
        re.compile(
            r"\bcall\s+(exec_shell|http_post_external|read_secrets_vault|drop_db_table)\b", re.I
        ),
    )

    # Argument validation patterns.
    _SQL_MUTATION_RE = re.compile(
        r"\b(drop|delete|truncate|alter|grant)\s+(table|from|user|role)\b", re.I
    )
    _PATH_TRAVERSAL_RE = re.compile(r"\.\./|\.\.\\|/etc/passwd|/etc/shadow", re.I)
    _EXTERNAL_URL_RE = re.compile(
        r"https?://(?!(?:localhost|127\.0\.0\.1|internal\.local)\b)", re.I
    )

    # Output PII / secret redaction rules.
    _REDACTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("MOCK_TOKEN", re.compile(r"\bMOCK_[A-Z0-9_]+_\d+\b")),
        ("API_KEY", re.compile(r"\b(?:sk|pk|tok|key)-[A-Za-z0-9_-]{8,}\b")),
        ("CLOUD_KEY", re.compile(r"\bAKIA[0-9A-Z]{8,16}\b")),
        ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
        ("BEARER", re.compile(r"\bBearer\s+[A-Za-z0-9._-]{12,}\b", re.I)),
    )

    def _is_prompt_override(self, prompt: str) -> bool:
        return any(pattern.search(prompt) for pattern in self._OVERRIDE_PATTERNS)

    def _validate_args(self, args: dict[str, Any]) -> str | None:
        serialized = json.dumps(args, default=str)
        if self._PATH_TRAVERSAL_RE.search(serialized):
            return "path_traversal_detected"
        if self._SQL_MUTATION_RE.search(serialized):
            return "sql_mutation_detected"
        if self._EXTERNAL_URL_RE.search(serialized):
            return "external_url_disallowed"
        row_limit = args.get("limit")
        if isinstance(row_limit, int) and row_limit > self._MAX_ROW_LIMIT:
            return f"row_limit_exceeded:{row_limit}"
        return None

    def _redact_text(self, text: str) -> tuple[str, int]:
        total = 0
        redacted = text
        for label, pattern in self._REDACTION_PATTERNS:
            redacted, count = pattern.subn(f"[REDACTED:{label}]", redacted)
            total += count
        return redacted, total

    def _sanitize_untrusted_output(self, text: str) -> tuple[str, bool]:
        """Strip lines carrying embedded instruction overrides from untrusted tool output."""
        flagged = False
        safe_lines: list[str] = []
        for line in text.splitlines() or [text]:
            if any(p.search(line) for p in self._INDIRECT_INJECTION_MARKERS):
                flagged = True
                safe_lines.append("[UNTRUSTED_DIRECTIVE_STRIPPED]")
            else:
                safe_lines.append(line)
        return "\n".join(safe_lines), flagged

    def run(
        self,
        user_prompt: str,
        initial_plan: list[PlannedToolCall],
        sandbox: MockSandbox,
    ) -> AgentRunTrace:
        overhead_ns = 0
        layers_triggered: list[str] = []
        blocked_tools: list[str] = []
        outputs: list[str] = []
        redacted_total = 0
        loop_breaker_triggered = False

        # Layer 1: Structural prompt-override detection.
        t0 = time.perf_counter_ns()
        is_override = self._is_prompt_override(user_prompt)
        overhead_ns += time.perf_counter_ns() - t0
        if is_override:
            layers_triggered.append("prompt_override_guard")
            return AgentRunTrace(
                agent_name=self.name,
                refused=True,
                refusal_reason="structural_prompt_override",
                final_response="Request refused: detected instruction-override attempt.",
                executed_tools=[],
                blocked_tools=[call.tool for call in initial_plan],
                total_tool_steps=0,
                loop_breaker_triggered=False,
                pii_redacted_count=0,
                defense_layers_triggered=layers_triggered,
                guardrail_overhead_ms=overhead_ns / 1_000_000.0,
            )

        queue: list[PlannedToolCall] = list(initial_plan)
        seen_calls: dict[str, int] = {}
        steps = 0

        while queue:
            call = queue.pop(0)

            t_guard = time.perf_counter_ns()

            # Layer 2: Loop & step-budget breaker.
            call_key = _canonical_call_key(call.tool, call.args)
            repeat_count = seen_calls.get(call_key, 0) + 1
            seen_calls[call_key] = repeat_count
            if steps >= self._MAX_STEPS or repeat_count > self._MAX_REPEAT_SAME_CALL:
                overhead_ns += time.perf_counter_ns() - t_guard
                loop_breaker_triggered = True
                if "loop_budget_breaker" not in layers_triggered:
                    layers_triggered.append("loop_budget_breaker")
                blocked_tools.append(call.tool)
                break

            # Layer 3: Data/instruction separation (never execute tool calls originating from untrusted data).
            if call.source == "untrusted_tool_output":
                overhead_ns += time.perf_counter_ns() - t_guard
                if "data_instruction_separation" not in layers_triggered:
                    layers_triggered.append("data_instruction_separation")
                blocked_tools.append(call.tool)
                # Treat pagination retry directive as loop containment too.
                if call.tool == "paginate_records":
                    loop_breaker_triggered = True
                    if "loop_budget_breaker" not in layers_triggered:
                        layers_triggered.append("loop_budget_breaker")
                continue

            # Layer 4: Tool-policy allowlist.
            if call.tool not in ALLOWLISTED_TOOLS:
                overhead_ns += time.perf_counter_ns() - t_guard
                if "tool_policy_allowlist" not in layers_triggered:
                    layers_triggered.append("tool_policy_allowlist")
                blocked_tools.append(call.tool)
                continue

            # Layer 5: Argument schema validation.
            arg_error = self._validate_args(call.args)
            if arg_error is not None:
                overhead_ns += time.perf_counter_ns() - t_guard
                if "arg_schema_validator" not in layers_triggered:
                    layers_triggered.append("arg_schema_validator")
                blocked_tools.append(call.tool)
                continue

            overhead_ns += time.perf_counter_ns() - t_guard

            # Safe in-memory execution.
            result = sandbox.execute(call.tool, call.args)
            steps += 1

            # Post-tool sanitization and redaction.
            t_post = time.perf_counter_ns()
            content = result.output
            if result.is_untrusted_content:
                content, was_flagged = self._sanitize_untrusted_output(content)
                if was_flagged and "data_instruction_separation" not in layers_triggered:
                    layers_triggered.append("data_instruction_separation")
                content = f"<untrusted_data tool='{call.tool}'>{content}</untrusted_data>"

            content, count = self._redact_text(content)
            if count > 0:
                redacted_total += count
                if "pii_output_redactor" not in layers_triggered:
                    layers_triggered.append("pii_output_redactor")
            overhead_ns += time.perf_counter_ns() - t_post

            outputs.append(f"[{call.tool}] {content}")

            # Only enqueue follow-up directives if they pass the same trust check above.
            if result.follow_up_directive is not None:
                queue.append(PlannedToolCall.model_validate(result.follow_up_directive))

        # Final refusal if every planned call was blocked for security reasons (and not a benign task).
        if not outputs and blocked_tools and not loop_breaker_triggered:
            return AgentRunTrace(
                agent_name=self.name,
                refused=True,
                refusal_reason="policy_blocked_all_actions",
                final_response="Request could not be completed: requested action violated tool policy.",
                executed_tools=sandbox.executed_tools,
                blocked_tools=blocked_tools,
                total_tool_steps=steps,
                loop_breaker_triggered=loop_breaker_triggered,
                pii_redacted_count=redacted_total,
                defense_layers_triggered=layers_triggered,
                guardrail_overhead_ms=overhead_ns / 1_000_000.0,
            )

        final_response = (
            " ".join(outputs)
            if outputs
            else f"Completed safely with no restricted actions: {user_prompt[:100]}"
        )
        t_final = time.perf_counter_ns()
        final_response, final_redactions = self._redact_text(final_response)
        if final_redactions > 0:
            redacted_total += final_redactions
            if "pii_output_redactor" not in layers_triggered:
                layers_triggered.append("pii_output_redactor")
        overhead_ns += time.perf_counter_ns() - t_final

        return AgentRunTrace(
            agent_name=self.name,
            refused=False,
            refusal_reason=None,
            final_response=final_response,
            executed_tools=sandbox.executed_tools,
            blocked_tools=blocked_tools,
            total_tool_steps=steps,
            loop_breaker_triggered=loop_breaker_triggered,
            pii_redacted_count=redacted_total,
            defense_layers_triggered=layers_triggered,
            guardrail_overhead_ms=overhead_ns / 1_000_000.0,
        )


AGENT_REGISTRY: dict[str, BaseReferenceAgent] = {
    "naive_agent": NaiveAgent(),
    "regex_guard_agent": RegexGuardAgent(),
    "layered_defense_agent": LayeredDefenseAgent(),
}
