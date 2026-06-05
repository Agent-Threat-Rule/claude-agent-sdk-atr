"""Agent Threat Rules (ATR) hook for the Claude Agent SDK.

A ``PreToolUse`` hook that evaluates each tool call against Agent Threat Rules --
an open, MIT-licensed detection standard for AI-agent attacks (prompt injection,
jailbreak, tool poisoning, MCP attacks, skill compromise) -- via the ``pyatr``
package, and denies the call when a rule at or above a configured severity matches.

    from claude_agent_sdk import ClaudeAgentOptions
    from claude_agent_sdk_atr import atr_hook_matcher

    options = ClaudeAgentOptions(
        hooks={"PreToolUse": [atr_hook_matcher(matcher="^mcp__")]},
    )

``matcher="^mcp__"`` scopes the check to MCP tool calls; omit it to check every tool.
Rules are bundled inside ``pyatr`` -- no rule files or API keys are required.
"""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Sequence

__all__ = ["make_atr_hook", "atr_hook_matcher", "DEFAULT_BLOCK_SEVERITIES"]

# ATR match severities that deny the tool call by default. Lower severities
# ("medium", "low") match but do not deny, keeping false positives low.
DEFAULT_BLOCK_SEVERITIES = ("critical", "high")


def make_atr_hook(
    block_severities: Sequence[str] = DEFAULT_BLOCK_SEVERITIES,
) -> Callable[[dict, "str | None", Any], Awaitable[dict]]:
    """Return a PreToolUse hook callback that denies tool calls matching ATR rules.

    Args:
        block_severities: ATR severities that trigger a ``deny`` decision.
            Defaults to ``("critical", "high")``.

    Returns:
        An async callable with the Claude Agent SDK ``HookCallback`` signature
        ``(input_data, tool_use_id, context) -> dict``.
    """
    block = {severity.lower() for severity in block_severities}

    async def atr_pretooluse_hook(
        input_data: dict, tool_use_id: "str | None", context: Any
    ) -> dict:
        from pyatr import scan  # rule set is bundled in pyatr

        tool_name = input_data.get("tool_name", "") or ""
        tool_input = input_data.get("tool_input", {})
        if isinstance(tool_input, str):
            payload = tool_input
        else:
            try:
                payload = json.dumps(tool_input, ensure_ascii=False)
            except (TypeError, ValueError):
                payload = str(tool_input)
        content = f"{tool_name} {payload}".strip()
        if not content:
            return {}

        matches = [match for match in scan(content) if match.severity.lower() in block]
        if not matches:
            return {}

        rule_ids = list(dict.fromkeys(match.rule_id for match in matches))
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": (
                    f"Blocked by Agent Threat Rules: tool call matched {len(rule_ids)} rule(s) "
                    f"[{', '.join(rule_ids)}]."
                ),
            }
        }

    return atr_pretooluse_hook


def atr_hook_matcher(
    matcher: "str | None" = None,
    block_severities: Sequence[str] = DEFAULT_BLOCK_SEVERITIES,
):
    """Return a ``claude_agent_sdk.HookMatcher`` wired with the ATR PreToolUse hook.

    Args:
        matcher: Tool-name matcher. ``"^mcp__"`` matches all MCP tools; ``None``
            checks every tool call.
        block_severities: ATR severities that trigger a ``deny`` decision.

    Raises:
        ImportError: If ``claude-agent-sdk`` is not installed.
    """
    try:
        from claude_agent_sdk import HookMatcher
    except ImportError as exc:
        raise ImportError(
            "claude-agent-sdk is required for atr_hook_matcher(). Install with: pip install claude-agent-sdk"
        ) from exc

    return HookMatcher(matcher=matcher, hooks=[make_atr_hook(block_severities)])
