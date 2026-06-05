# claude-agent-sdk-atr

A `PreToolUse` hook for the [Claude Agent SDK](https://github.com/anthropics/claude-agent-sdk-python) that screens every tool call against [Agent Threat Rules (ATR)](https://github.com/Agent-Threat-Rule/agent-threat-rules) and denies calls that match a rule at or above a configured severity.

ATR is an open, MIT-licensed detection standard for AI-agent attacks (prompt injection, jailbreak, tool poisoning, MCP attacks, skill compromise). The rules ship inside the [`pyatr`](https://pypi.org/project/pyatr/) package and run locally -- no API key or network call. ATR is also used in Cisco AI Defense and Microsoft's agent-governance-toolkit.

## Install

```bash
pip install claude-agent-sdk-atr claude-agent-sdk
```

## Use

```python
from claude_agent_sdk import ClaudeAgentOptions, query
from claude_agent_sdk_atr import atr_hook_matcher

options = ClaudeAgentOptions(
    # Screen all MCP tool calls; omit `matcher` to screen every tool.
    hooks={"PreToolUse": [atr_hook_matcher(matcher="^mcp__")]},
)

async for message in query(prompt="...", options=options):
    ...
```

When a tool call matches a `critical`/`high` ATR rule, the hook returns a `deny`
decision with the matched rule IDs, so the call never runs.

## Configuration

`atr_hook_matcher(matcher=None, block_severities=("critical", "high"))`

- `matcher` -- tool-name regex. `"^mcp__"` matches all MCP tools; `None` checks every tool.
- `block_severities` -- ATR severities that trigger a `deny`. Lower-severity matches are ignored.

`make_atr_hook(block_severities=...)` returns the raw `HookCallback` if you want to
register it yourself.

## License

MIT
