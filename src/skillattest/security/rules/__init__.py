"""Built-in security rule packs and the rule framework's public API.

The framework (``Rule``, ``PatternRule``, ``ScanContext``, evidence
sanitizing) lives in :mod:`.base`; each pack module holds related detectors;
this module is the registry that assembles them into :data:`BUILTIN_RULES`.
"""

from __future__ import annotations

from . import (
    agent_config,
    bytecode,
    claims,
    injection,
    manifest_rules,
    mcp_rules,
    network,
    obfuscation,
    remote_instructions,
    reviewer_manipulation,
    secrets,
    shell,
)
from .base import (
    ARCHIVE_EXTS,
    EVIDENCE_MAX,
    EXECUTABLE_EXTS,
    KNOWN_BINARY_EXTS,
    MAX_FILE_SCAN_BYTES,
    Match,
    PatternRule,
    Rule,
    ScanContext,
    TextFile,
    find_line,
    sanitize_evidence,
)

__all__ = [
    "ARCHIVE_EXTS",
    "BUILTIN_RULES",
    "EVIDENCE_MAX",
    "EXECUTABLE_EXTS",
    "KNOWN_BINARY_EXTS",
    "MAX_FILE_SCAN_BYTES",
    "RULES_VERSION",
    "Match",
    "PatternRule",
    "Rule",
    "ScanContext",
    "TextFile",
    "find_line",
    "sanitize_evidence",
]

#: Version of the built-in rule pack (recorded in certificates). Bump it
#: whenever a rule's detections change so certificates stay attributable.
RULES_VERSION = "2026.12.8"

BUILTIN_RULES: list[Rule] = [
    # secrets pack
    secrets.ExposedCredentialRule(),
    secrets.SensitiveFileRule(),
    # prompt-injection pack
    injection.InstructionOverrideRule(),
    injection.ExfiltrationInstructionRule(),
    injection.ConcealmentRule(),
    injection.HiddenInstructionRule(),
    remote_instructions.RemoteInstructionRule(),
    reviewer_manipulation.ReviewerManipulationRule(),
    # shell pack
    shell.RemoteCodeExecutionRule(),
    shell.DestructiveCommandRule(),
    shell.PersistenceTamperingRule(),
    shell.CredentialHarvestingRule(),
    shell.SudoUsageRule(),
    # obfuscation pack
    obfuscation.ObfuscatedPayloadRule(),
    obfuscation.HiddenUnicodeRule(),
    # network pack
    network.SuspiciousEndpointRule(),
    network.NetworkCapableScriptRule(),
    # manifest pack
    manifest_rules.ManifestValidityRule(),
    manifest_rules.DescriptionQualityRule(),
    manifest_rules.SymlinkEscapeRule(),
    manifest_rules.UnexpectedBinaryRule(),
    manifest_rules.OversizedSkillRule(),
    manifest_rules.BroadToolAccessRule(),
    claims.BehaviourMismatchRule(),
    # supply-chain pack
    bytecode.CompiledBytecodeRule(),
    agent_config.AgentHookRule(),
    agent_config.AgentSettingsRule(),
    # MCP pack
    mcp_rules.McpDangerousConfigRule(),
]
