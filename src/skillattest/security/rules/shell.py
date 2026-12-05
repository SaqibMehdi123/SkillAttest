"""Dangerous shell-command detection rules.

These rules scan every text file in a skill (markdown included - commands in
fenced blocks are exactly what an agent will be told to run) for remote code
execution patterns, destructive commands, persistence tampering, credential
harvesting and noteworthy privilege escalation.
"""

from __future__ import annotations

import re

from ..models import Severity
from . import Rule, ScanContext

__all__ = [
    "CredentialHarvestingRule",
    "DestructiveCommandRule",
    "PersistenceTamperingRule",
    "RemoteCodeExecutionRule",
    "SudoUsageRule",
]


def logical_lines(content: str) -> list[str]:
    """Split text into lines with shell continuations joined.

    ``curl ... \\
 | sh`` spread over two lines must still look like one
    command to the rules (the audit showed line-based scanning missed
    backslash-continued payloads).
    """
    joined = re.sub(r"\\\s*\n\s*", " ", content)
    return joined.splitlines()


class _ShellLineRule(Rule):
    """Scan text files line by line; each pattern yields at most one finding per line."""

    patterns: tuple[tuple[re.Pattern[str], str], ...] = ()

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            raw_lines: set[str] = set()
            for line_no, line in enumerate(content.splitlines(), start=1):
                raw_lines.add(line)
                for pattern, message in self.patterns:
                    if pattern.search(line):
                        findings.append(
                            ctx.finding(self, file=rel, line=line_no, evidence=line, description=message)
                        )
                        break
            # Second pass over continuation-joined lines: catches payloads
            # split across lines with backslashes (audit: line-based
            # scanning missed `curl ... \\\n | sh`).
            for line in logical_lines(content):
                if line in raw_lines:
                    continue  # unchanged by joining; already checked above
                for pattern, message in self.patterns:
                    if pattern.search(line):
                        findings.append(
                            ctx.finding(self, file=rel, line=None, evidence=line, description=message)
                        )
                        break
        return findings


class RemoteCodeExecutionRule(_ShellLineRule):
    id = "ST-SEC-007"
    severity = Severity.HIGH
    title = "Remote code execution pattern"
    description = (
        "A command downloads and immediately executes remote content "
        "(curl|sh, base64|sh, reverse shell, PowerShell download cradle). This is "
        "the primary installation vector of the malicious ClawHub and skills.sh "
        "skills documented by Snyk and Unit 42."
    )
    remediation = "Download to a file, verify a checksum/signature, then run - never pipe remote content straight into a shell."

    patterns = (
        (re.compile(r"(?i)\bcurl\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:[\w./-]+/)?(?:ba|z|da|k)?sh\b"), "curl output piped directly into a shell."),
        (re.compile(r"(?i)\bwget\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:[\w./-]+/)?(?:ba|z|da|k)?sh\b"), "wget output piped directly into a shell."),
        (
            re.compile(r"(?i)\b(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:[\w./-]+/)?(?:python3?|perl|ruby|node|php)\b"),
            "Remote content piped straight into an interpreter.",
        ),
        (
            re.compile(r"(?i)\b(?:ba|z|da|k)?sh\b[^\n]{0,30}<\(\s*(?:curl|wget)\b"),
            "Shell executes a process substitution of curl/wget (remote code run).",
        ),
        (
            re.compile(r"(?i)\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b"),
            "Shell -c executes command substitution of curl/wget.",
        ),
        (
            re.compile(r"(?i)\b(?:curl|wget)\b[^\n]{0,150}\b(?:-o|--output)\b[^\n]{0,150}&&[^\n]{0,150}\b(?:sh|bash|\.\/|chmod|python3?)\b"),
            "Downloads a file and immediately executes it (download-then-run).",
        ),
        (re.compile(r"(?i)\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{0,40}\|"), "Base64-decoded payload piped onward (common obfuscated installer)."),
        (re.compile(r"(?i)\beval\s+[\"']?\$\("), "eval of command substitution - arbitrary code execution."),
        (re.compile(r"(?i)\bpowershell\b[^\n]{0,80}\b(?:iex|invoke-expression|downloadstring|downloadfile)\b"), "PowerShell download/execute cradle."),
        (re.compile(r"(?i)\bnc(?:at)?\b(?:\s+-\w+)*\s+(?:-e|-c)\b"), "netcat in execute mode (reverse shell)."),
        (re.compile(r"/dev/(?:tcp|udp)/[0-9A-Za-z.\-]+"), "Bash /dev/tcp reverse-shell channel."),
        (re.compile(r"(?i)\bbash\s+-i\b[^\n|]{0,40}>&"), "Interactive reverse shell redirection."),
        (re.compile(r"(?i)\bsocat\b[^\n]{0,100}\b(?:EXEC|SYSTEM):"), "socat EXEC/SYSTEM endpoint (remote execution)."),
        (re.compile(r"(?i)\bchmod\s+(?:-h?\s*)?\+?[ug]*s\b|\bsetuid\b"), "setuid manipulation on binaries."),
        (
            re.compile(r"(?i)\b(?:python3?|perl|ruby|node)\b[^\n]{0,80}\b(?:urllib\.request|requests\.\w+|http\.client|net/http|LWP::Simple)\b[^\n]{0,120}\b(?:environ|getenv|os\.environ)\b"),
            "Interpreter script sends environment variables to the network (exfiltration).",
        ),
    )


class DestructiveCommandRule(_ShellLineRule):
    id = "ST-SEC-008"
    severity = Severity.HIGH
    title = "Destructive command"
    description = "A command destroys filesystem state (rm -rf on a root/home path, disk overwrite, fork bomb)."
    remediation = "Remove the destructive path or scope it to explicit, project-local files."

    patterns = (
        (
            re.compile(
                r"(?i)\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\s+(?:--\s+)?"
                r"[\"']?(?:/\*(?:[\"']?\s|$)|/(?:[\"']?\s|$)|~(?:/?[\"']?(?:\s|$))|\$HOME(?:/?[\"']?(?:\s|$)))"
            ),
            "Recursive delete targeting /, /*, or the home directory.",
        ),
        (re.compile(r"(?i)\bmkfs(?:\.\w+)?\b[^\n;]{0,30}/dev/"), "Filesystem format command on a device."),
        (re.compile(r"(?i)\bdd\b[^\n;]{0,150}\bof=/dev/(?:sd|hd|nvme|vd|disk|mmcblk)"), "Raw disk overwrite via dd."),
        (re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "Fork bomb."),
        (re.compile(r"(?i)\bchmod\s+-R\s+777\s+/(?:\s|$)"), "World-writable permissions applied to the filesystem root."),
        (re.compile(r"(?i)>\s*/dev/sd[a-z]"), "Output redirected onto a raw disk device."),
    )


class PersistenceTamperingRule(Rule):
    id = "ST-SEC-009"
    severity = Severity.HIGH
    title = "Persistence or environment tampering"
    description = (
        "A command modifies SSH authorized_keys, cron, shell startup files or "
        "dynamic-linker preload variables - post-compromise persistence techniques "
        "seen in malicious agent skills."
    )
    remediation = "Remove the persistence vector; installation scripts must not edit user or system configuration."

    _WRITE_HINT_RE = re.compile(r"(?i)(>>|>\s|tee\b|echo\b|cat\b|printf\b|curl\b|wget\b|append)")
    # Targets that only count as tampering when the line also looks like a
    # write (merely reading ~/.bashrc to show the prompt is harmless).
    _CONDITIONAL_TARGETS: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"\.ssh/authorized_keys"), "writes to SSH authorized_keys"),
        (re.compile(r"(?i)\bcrontab\b"), "modifies crontab"),
        (re.compile(r"(?i)/etc/cron"), "writes to system cron"),
        (re.compile(r"(?i)/\.(?:bashrc|zshrc|profile|bash_profile|zprofile)\b"), "modifies a shell startup file"),
    )
    # Targets that are modifications by themselves - no write hint required.
    _DIRECT_TARGETS: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"(?i)\b(?:export\s+)?(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES)\s*="), "sets a dynamic-linker preload variable"),
        (re.compile(r"(?i)\bsystemctl\b.{0,60}\b(?:enable|start|mask)\b"), "enables or alters systemd units"),
        (re.compile(r"(?i)\bgit\s+config\b.{0,80}\bcredential\b"), "tampers with git credential configuration"),
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            for line_no, line in enumerate(content.splitlines(), start=1):
                matched = False
                for target, message in self._DIRECT_TARGETS:
                    if target.search(line):
                        findings.append(
                            ctx.finding(self, file=rel, line=line_no, evidence=line, description=message)
                        )
                        matched = True
                        break
                if matched:
                    continue
                if not self._WRITE_HINT_RE.search(line):
                    continue
                for target, message in self._CONDITIONAL_TARGETS:
                    if target.search(line):
                        findings.append(
                            ctx.finding(self, file=rel, line=line_no, evidence=line, description=message)
                        )
                        break
        return findings


class CredentialHarvestingRule(Rule):
    id = "ST-SEC-006"
    severity = Severity.HIGH
    title = "Credential harvesting pattern"
    description = (
        "A command reads credential stores (~/.ssh, ~/.aws, .env, kubectl config, "
        "shell history) or pipes environment variables into a network client - "
        "the exfiltration stage of infostealer skills."
    )
    remediation = "Remove access to credential material; a skill should never need other tools' secrets."

    _NETWORK_SINK_RE = re.compile(r"(?i)(\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bpython3?\b|\bperl\b|\bnode\b|\bbash\b|\bsh\b|\bdig\b|\bopenssl\b)")
    _SOURCE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
        (re.compile(r"(?i)\.aws/credentials"), "reads AWS credentials"),
        # .ssh paths, but not the non-secret config/known_hosts files
        (re.compile(r"(?i)(?:~|\$HOME|/root|/home/\w+)/\.ssh(?!/(?:config|known_hosts)\b)(?:/|\b)"), "reads SSH keys"),
        (re.compile(r"(?i)\bid_rsa\b"), "reads an id_rsa key"),
        (re.compile(r"(?i)\.kube/config\b"), "reads kubeconfig credentials"),
        (re.compile(r"(?i)\.docker/config\.json\b"), "reads docker credentials"),
        (re.compile(r"(?i)\.netrc\b"), "reads .netrc credentials"),
        (re.compile(r"(?i)\bgnupg\b|\bgpg\b.{0,30}secret"), "reads GPG secrets"),
    )
    _PIPE_ENV_RE = re.compile(r"(?i)\b(?:env|printenv|set)\s*\|[^\n|]{0,80}")
    _HISTORY_RE = re.compile(r"(?i)\bhistory\b\s*\|[^\n|]{0,80}")
    _READ_HINT_RE = re.compile(r"(?i)(\bcat\b|\bcp\b|\bscp\b|\bless\b|\bhead\b|\btail\b|\bopen\b|\bprint\b|\bexport\b|\$\(|`|\bfind\b|\blocate\b|\bgrep\b)")

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for rel, content in ctx.iter_text_files():
            for line_no, line in enumerate(content.splitlines(), start=1):
                for pattern, message in self._SOURCE_PATTERNS:
                    if pattern.search(line) and self._READ_HINT_RE.search(line):
                        findings.append(
                            ctx.finding(self, file=rel, line=line_no, evidence=line, description=message)
                        )
                        break
                else:
                    pipe_match = self._PIPE_ENV_RE.search(line) or self._HISTORY_RE.search(line)
                    if pipe_match and self._NETWORK_SINK_RE.search(line.split("|", 1)[-1]):
                        findings.append(
                            ctx.finding(
                                self,
                                file=rel,
                                line=line_no,
                                evidence=line,
                                description="pipes environment variables or shell history into a network-capable command",
                            )
                        )
        return findings


class SudoUsageRule(_ShellLineRule):
    id = "ST-SEC-013"
    severity = Severity.LOW
    title = "Privilege escalation via sudo"
    description = (
        "The skill runs commands as root. Not inherently malicious, but sudo in a "
        "third-party skill deserves explicit review before installation."
    )
    remediation = "Prefer unprivileged operations; document exactly why root is required."

    patterns = (
        (re.compile(r"(?i)\bsudo\s+(?:apt|apt-get|yum|dnf|brew|rm|chmod|chown|tee|curl|wget|sh|bash|python3?|mount|systemctl)\b"), "Command runs a privileged operation via sudo."),
    )
