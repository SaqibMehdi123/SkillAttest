"""SkillAttest: CI and trust layer for AI agent skills.

SkillAttest answers two questions about any agent skill:

1. Does it work?  -- sandboxed functional testing with deterministic
   expectations and an optional pluggable LLM-as-judge.
2. Is it safe?    -- security scanning for exposed secrets, prompt
   injection, dangerous commands, obfuscation and suspicious endpoints.

The result is a signed, verifiable certificate plus an embeddable SVG badge,
designed to run in CI (GitHub Action included) and across every major skill
ecosystem: the Agent Skills open standard (SKILL.md), skills.sh / Vercel
skills, OpenClaw / ClawHub, Claude Code plugins, MCP server configs, or any
generic package.
"""

__version__ = "0.11.2"

__all__ = ["__version__"]
