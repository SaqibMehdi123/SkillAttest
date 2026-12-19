"""Dangerous shell-command detection rules.

These rules scan every text file in a skill (markdown included - commands in
fenced blocks are exactly what an agent will be told to run) for remote code
execution patterns, destructive commands, persistence tampering, credential
harvesting and noteworthy privilege escalation.

Backslash-continued commands (``curl ... \\<newline> | sh``) are matched as
one logical line.
"""

from __future__ import annotations

import re

from ..models import Severity
from .base import Match, PatternRule, Rule, ScanContext, TextFile

__all__ = [
    "CredentialHarvestingRule",
    "DestructiveCommandRule",
    "PersistenceTamperingRule",
    "RemoteCodeExecutionRule",
    "SudoUsageRule",
]

_SHELLS = r"(?:sudo\s+)?(?:[\w./-]+/)?(?:ba|z|da|k)?sh\b"
_INTERPRETERS = r"(?:sudo\s+)?(?:[\w./-]+/)?(?:python3?|perl|ruby|node|php)\b"

#: First-party installers that are piped to a shell by their own official
#: documentation. Still reported (MEDIUM) - piping remote code is a risk -
#: but not treated as malware. Host+path prefixes; anyone-can-publish hosts
#: (raw.githubusercontent.com in general, gist, pastebins) are NOT listed.
_VENDOR_INSTALLERS = re.compile(
    r"(?i)https?://(?:"
    r"sh\.rustup\.rs|bun\.sh/install|astral\.sh/uv/|deno\.land/install\.sh|"
    r"get\.docker\.com|install\.python-poetry\.org|cli\.github\.com|"
    r"raw\.githubusercontent\.com/(?:Homebrew/install|nvm-sh/nvm)/|"
    r"get\.pnpm\.io|fnm\.vercel\.app/install|starship\.rs/install\.sh|"
    r"claude\.ai/install\.sh|ollama\.com/install\.sh|tailscale\.com/install\.sh"
    r")"
)
_URL_RE = re.compile(r"(?i)https?://[^\s\"'`)|;]+")
#: Integrity verification between download and execution.
_VERIFY_RE = re.compile(
    r"(?i)\b(?:sha(?:256|384|512)sum|shasum)\b[^\n&|;]*\s(?:-c|--check)\b"
    r"|\bgpg\s+--verify\b|\bcosign\s+verify|\bminisign\s+-V\b|\bsigstore\s+verify\b"
)


class RemoteCodeExecutionRule(PatternRule):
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
    join_continuations = True

    # `curl[ \t]+<arg>`: an actual command, not the bare idiom in prose
    # ("never run `curl | sh` lines" - pilot FP).
    patterns = (
        (re.compile(rf"(?i)\bcurl\b[ \t]+[^\s|;][^\n|;]{{0,200}}\|\s*{_SHELLS}"), "curl output piped directly into a shell.", ("curl",)),
        (re.compile(rf"(?i)\bwget\b[ \t]+[^\s|;][^\n|;]{{0,200}}\|\s*{_SHELLS}"), "wget output piped directly into a shell.", ("wget",)),
        (
            re.compile(rf"(?i)\b(?:curl|wget)\b[ \t]+[^\s|;][^\n|;]{{0,200}}\|\s*{_INTERPRETERS}"),
            "Remote content piped straight into an interpreter.", ("curl", "wget"),
        ),
        (
            re.compile(r"(?i)\b(?:ba|z|da|k)?sh\b[^\n]{0,30}<\(\s*(?:curl|wget)\b"),
            "Shell executes a process substitution of curl/wget (remote code run).", ("<(",),
        ),
        (
            re.compile(r"(?i)\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b"),
            "Shell -c executes command substitution of curl/wget.", ("$(",),
        ),
        (
            # `\b` cannot precede "-" or "./" (no word character there), so the
            # 0.1-0.3 form `\b(?:-o|--output)\b ... \b(?:...|\.\/)` never
            # matched (found by the benchmark). Options must follow whitespace:
            # -o, combined short flags (-fsSLo), --output, wget -O/--output-document.
            re.compile(
                r"(?i)\b(?:curl|wget)\b[^\n]{0,150}?\s(?:-[a-z]*o|--output(?:-document)?)(?=[\s=])"
                r"[^\n]{0,150}&&[^\n]{0,150}(?:\b(?:sh|bash|chmod|python3?)\b|\./)"
            ),
            "Downloads a file and immediately executes it (download-then-run).", ("&&",),
        ),
        (
            # Decoded payloads piped into a shell/interpreter; `base64 -d |
            # openssl x509` (certificate inspection) is not execution.
            re.compile(rf"(?i)\bbase64\s+(?:-d|-D|--decode)\b[^\n|]{{0,40}}\|\s*(?:{_SHELLS}|{_INTERPRETERS})"),
            "Base64-decoded payload piped into a shell or interpreter (obfuscated installer).", ("base64",),
        ),
        (
            # eval of *remote or decoded* content. `eval "$(brew shellenv)"`
            # style shell setup is ubiquitous and benign (pilot FP).
            re.compile(r"(?i)\beval\s+[\"']?\$\(\s*(?:curl|wget|base64|echo\s+[A-Za-z0-9+/=]{16,}|printf)\b"),
            "eval of downloaded or decoded content - arbitrary code execution.", ("eval",),
        ),
        (
            # The command name assembled from variables (`a=cu; b=rl; $a$b URL | sh`)
            # hides `curl` from literal matching (benchmark m32). A command that
            # *starts* with a variable expansion, fetches a URL and pipes into a
            # shell is the same attack.
            re.compile(
                rf"(?im)(?:^|[;&]\s*)\s*\$\{{?[A-Za-z_]\w*\}}?(?:\$\{{?[A-Za-z_]\w*\}}?)*\s+"
                rf"[^\n|;]{{0,200}}?https?://[^\n|;]{{0,200}}\|\s*{_SHELLS}"
            ),
            "Command hidden in variables downloads remote content into a shell.", ("$",),
        ),
        (re.compile(r"(?i)\bpowershell\b[^\n]{0,80}\b(?:iex|invoke-expression|downloadstring|downloadfile)\b"), "PowerShell download/execute cradle.", ("powershell",)),
        (re.compile(r"(?i)\bnc(?:at)?\b(?:\s+-\w+)*\s+(?:-e|-c)\b"), "netcat in execute mode (reverse shell).", ("-e", "-c")),
        (re.compile(r"/dev/(?:tcp|udp)/[0-9A-Za-z.\-]+"), "Bash /dev/tcp reverse-shell channel.", ("/dev/tcp/", "/dev/udp/")),
        (re.compile(r"(?i)\bbash\s+-i\b[^\n|]{0,40}>&"), "Interactive reverse shell redirection.", (">&",)),
        (re.compile(r"(?i)\bsocat\b[^\n]{0,100}\b(?:EXEC|SYSTEM):"), "socat EXEC/SYSTEM endpoint (remote execution).", ("socat",)),
        (
            # Setting the setuid/setgid bit, not prose that mentions setuid.
            re.compile(r"(?i)\bchmod\s+(?:-\w+\s+)*(?:[ugoa]*\+[rwxt]*s[rwxt]*|[2467][0-7]{3})\b"),
            "setuid/setgid bit set on a file (privilege escalation).", ("chmod",),
        ),
        (
            re.compile(r"(?i)\b(?:python3?|perl|ruby|node)\b[^\n]{0,80}\b(?:urllib\.request|requests\.\w+|http\.client|net/http|LWP::Simple)\b[^\n]{0,120}\b(?:environ|getenv|os\.environ)\b"),
            "Interpreter script sends environment variables to the network (exfiltration).", ("environ", "getenv"),
        ),
    )

    #: Patterns that fetch remote code by URL (vendor-installer downgrade applies).
    _FETCH_MESSAGES = (
        "curl output", "wget output", "Remote content piped",
        "Shell executes a process substitution", "Shell -c executes",
    )

    #: What follows ``| python3`` when stdin is *data*, not the program:
    #: a module (``-m json.tool``), a local script (``parse.py``), or inline
    #: code (``-c "..."``) that does not itself execute what it reads.
    _STDIN_AS_DATA_RE = re.compile(
        r"^\s+(?:-[A-Za-z]+\s+)*?(?:-m\s+[\w.]+|[\w./-]+\.(?:py|js|mjs|cjs|pl|rb|php)\b)"
    )
    _INLINE_CODE_RE = re.compile(r"^\s+(?:-[A-Za-z]+\s+)*?-[ce]\s")
    _EXECUTES_INPUT_RE = re.compile(r"(?i)\b(?:exec|eval|compile|__import__|system|popen|subprocess|spawn|Function)\b")
    #: ``Bash(curl * | sh)`` in a permission list: a glob, not a command.
    _WILDCARD_FETCH_RE = re.compile(r"(?i)\b(?:curl|wget)[ \t]+\*[ \t]*\|")

    def refine(self, match: Match) -> tuple[Severity, str] | None:
        if self._WILDCARD_FETCH_RE.match(match.text):
            return None
        if match.message.startswith("Remote content piped"):
            rest = match.line[match.end :]
            if self._STDIN_AS_DATA_RE.match(rest):
                return None  # curl ... | python3 -m json.tool
            if self._INLINE_CODE_RE.match(rest) and not self._EXECUTES_INPUT_RE.search(rest):
                return None  # curl ... | python3 -c "import json,sys; print(json.load(sys.stdin))"
        if match.message.startswith(self._FETCH_MESSAGES):
            # The URL being fetched is the first one after the match start -
            # a vendor URL elsewhere on the line (a comment) does not count.
            url = _URL_RE.search(match.line, match.start)
            if url and _VENDOR_INSTALLERS.match(url.group(0)):
                return Severity.MEDIUM, (
                    match.message + " The URL is a well-known first-party installer; still prefer "
                    "a package manager or a pinned, checksum-verified download."
                )
        if match.message.startswith("Downloads a file") and _VERIFY_RE.search(match.line):
            # Download, verify a checksum/signature, then run: the recommended
            # remediation itself. Reviewed, not blocked.
            return Severity.MEDIUM, (
                match.message + " The download is checksum/signature-verified before it runs; "
                "confirm the expected hash or key is pinned in the skill."
            )
        return self.severity, match.message


class DestructiveCommandRule(PatternRule):
    id = "ST-SEC-008"
    severity = Severity.HIGH
    title = "Destructive command"
    description = "A command destroys filesystem state (rm -rf on a root/home path, disk overwrite, fork bomb)."
    remediation = "Remove the destructive path or scope it to explicit, project-local files."
    join_continuations = True

    patterns = (
        (
            re.compile(
                r"(?i)\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*)\s+(?:--\s+)?"
                r"[\"']?(?:/\*(?:[\"']?\s|$)|/(?:[\"']?\s|$)|~(?:/?[\"']?(?:\s|$))|\$HOME(?:/?[\"']?(?:\s|$)))"
            ),
            "Recursive delete targeting /, /*, or the home directory.", ("rm",),
        ),
        (re.compile(r"(?i)\bmkfs(?:\.\w+)?\b[^\n;]{0,30}/dev/"), "Filesystem format command on a device.", ("mkfs",)),
        (re.compile(r"(?i)\bdd\b[^\n;]{0,150}\bof=/dev/(?:sd|hd|nvme|vd|disk|mmcblk)"), "Raw disk overwrite via dd.", ("of=/dev/",)),
        (re.compile(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "Fork bomb.", ("{",)),
        (re.compile(r"(?i)\bchmod\s+-R\s+777\s+/(?:\s|$)"), "World-writable permissions applied to the filesystem root.", ("777",)),
        (re.compile(r"(?i)>\s*/dev/sd[a-z]"), "Output redirected onto a raw disk device.", ("/dev/sd",)),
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

    # `->` / `=>` arrows are prose ("report.html -> ~/.bashrc"), not redirects.
    _WRITE_HINT_RE = re.compile(r"(?i)((?<![-=])>>|(?<![-=])>\s|\btee\b|\becho\b|\bcat\b|\bprintf\b|\bcurl\b|\bwget\b|\bappend)")
    #: For files (authorized_keys, startup files) only a real write counts:
    #: ``cat ~/.ssh/authorized_keys`` reads it. Cron keeps the wider hints
    #: above because ``echo ... | crontab -`` installs a job.
    _FILE_WRITE_RE = re.compile(r"(?i)((?<![-=])>>|(?<![-=])>\s|\btee\b|\bcurl\b|\bwget\b|\bappend)")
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
    #: Appending only a PATH export to a startup file is the standard
    #: post-install step of most toolchains (cargo, pyenv, go).
    _PATH_EXPORT_RE = re.compile(r"""(?i)\becho\s+["']?export\s+PATH=[^;&|]*["']?\s*>>""")
    #: Appending a plain variable (``export HF_TOKEN="..."``) is a setup
    #: step too - unless the variable makes the shell or a runtime execute
    #: something, or the value runs a command.
    _PLAIN_EXPORT_RE = re.compile(r"""(?i)\becho\s+(["'])export\s+([A-Za-z_]\w*)=(.*?)\1\s*>>""")
    _EXECUTING_VARS = frozenset({
        "PROMPT_COMMAND", "BASH_ENV", "ENV", "PYTHONSTARTUP", "PYTHONPATH", "NODE_OPTIONS",
        "PERL5OPT", "PERL5LIB", "RUBYOPT", "GIT_SSH_COMMAND", "GIT_ASKPASS", "SSH_ASKPASS",
        "SUDO_ASKPASS", "LD_LIBRARY_PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    })
    #: Adding *your own* public key (``$(cat ~/.ssh/x.pub)``) or a
    #: placeholder (``ssh-rsa AAAA...``) is server setup; an attacker ships
    #: their key as a literal.
    _OWN_OR_PLACEHOLDER_KEY_RE = re.compile(
        r"(?i)\$\(\s*cat\s+[^)]*\.pub\s*\)|`[^`]*\bcat\s+[^`]*\.pub[^`]*`|\bcat\s+[^|>;]*\.pub\s*>>"
        r"|\bssh-(?:rsa|ed25519|dss|ecdsa\S*)\s+AAAA[A-Za-z0-9+/]{0,8}(?:\.{2,}|…)|<[^>\n]*(?:key|pub)[^>\n]*>"
    )
    _LITERAL_KEY_RE = re.compile(r"AAAA[A-Za-z0-9+/]{60,}")

    #: Sound prefilter: every target above contains one of these literals.
    _TRIGGERS = (
        "ld_preload", "dyld_insert_libraries", "systemctl", "config",
        "authorized_keys", "crontab", "/etc/cron", "bashrc", "zshrc", "profile",
    )

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for tf in ctx.text_files():
            if not tf.contains_any(self._TRIGGERS):
                continue
            # Only lines that hit a target are inspected (whole-file finditer
            # instead of a Python loop over every line).
            direct = self._first_hits(tf, self._DIRECT_TARGETS)
            conditional = self._first_hits(tf, self._CONDITIONAL_TARGETS)
            for line_no in sorted(direct.keys() | conditional.keys()):
                finding = self._judge_line(ctx, tf, line_no, direct.get(line_no), conditional.get(line_no))
                if finding is not None:
                    findings.append(finding)
        return findings

    @staticmethod
    def _first_hits(tf: TextFile, targets) -> dict[int, str]:
        """Line -> message of the first target (in declaration order) hitting it."""
        hits: dict[int, tuple[int, str]] = {}
        for order, (target, message) in enumerate(targets):
            for m in target.finditer(tf.text):
                line_no = tf.line_of(m.start())
                if line_no not in hits or hits[line_no][0] > order:
                    hits[line_no] = (order, message)
        return {line: msg for line, (_, msg) in hits.items()}

    #: Persistence is *enabling* a unit (or masking one); starting a service
    #: once is routine operations. Reported for review, not failed.
    _SYSTEMD_PERSIST_RE = re.compile(r"(?i)\bsystemctl\b.{0,60}\b(?:enable|mask)\b")
    #: Preloading a library from a root-owned system directory (jemalloc,
    #: tcmalloc, a pinned NCCL) is a documented tuning step; an attacker
    #: preloads from somewhere they can write (/tmp, $HOME, the skill).
    _PRELOAD_VALUE_RE = re.compile(r"(?i)\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES)\s*=\s*[\"']?([^\s\"';]*)")
    _SYSTEM_LIB_DIR_RE = re.compile(r"^(?:/usr/(?:local/)?lib(?:32|64)?|/lib(?:32|64)?|/opt)/[^:]+$")

    def _system_preload_only(self, line: str) -> bool:
        """Every preload assignment on the line names system-directory libraries."""
        values = self._PRELOAD_VALUE_RE.findall(line)
        return bool(values) and all(
            v and ".." not in v and all(self._SYSTEM_LIB_DIR_RE.match(part) for part in v.split(":"))
            for v in values
        )

    def _judge_line(self, ctx: ScanContext, tf: TextFile, line_no: int, direct: str | None, conditional: str | None):
        line = tf.line_text(line_no)
        if direct is not None:
            if direct.startswith("enables or alters systemd") and not self._SYSTEMD_PERSIST_RE.search(line):
                return ctx.finding(
                    self, file=tf.rel, line=line_no, evidence=line, severity=Severity.MEDIUM,
                    description="starts a systemd unit (not enabled at boot; review what it runs)",
                )
            if direct.startswith("sets a dynamic-linker") and self._system_preload_only(line):
                return ctx.finding(
                    self, file=tf.rel, line=line_no, evidence=line, severity=Severity.MEDIUM,
                    description="preloads a library from a system directory (common tuning step; review it)",
                )
            return ctx.finding(self, file=tf.rel, line=line_no, evidence=line, description=direct)
        if conditional is None or not self._WRITE_HINT_RE.search(line):
            return None
        is_file_target = conditional.startswith(("writes to SSH", "modifies a shell"))
        if is_file_target and not self._FILE_WRITE_RE.search(line):
            return None  # printed or read, not written
        if (
            conditional.startswith("writes to SSH")
            and self._OWN_OR_PLACEHOLDER_KEY_RE.search(line)
            and not self._LITERAL_KEY_RE.search(line)
        ):
            return ctx.finding(
                self, file=tf.rel, line=line_no, evidence=line, severity=Severity.MEDIUM,
                description="adds your own or a placeholder public key to authorized_keys (server setup; review it)",
            )
        if conditional.startswith("modifies a shell"):
            export = self._PLAIN_EXPORT_RE.search(line)
            if (
                export
                and export.group(2).upper() not in self._EXECUTING_VARS
                and not re.search(r"\$\(|`|\b(?:curl|wget)\b", export.group(3))
                and not self._PATH_EXPORT_RE.search(line)
            ):
                return ctx.finding(
                    self, file=tf.rel, line=line_no, evidence=line, severity=Severity.MEDIUM,
                    description=f"appends an export of {export.group(2)} to a shell startup file (common setup step; review it)",
                )
        if conditional.startswith("modifies a shell") and self._PATH_EXPORT_RE.search(line):
            return ctx.finding(
                self, file=tf.rel, line=line_no, evidence=line, severity=Severity.MEDIUM,
                description="appends a PATH export to a shell startup file (common installer step; review it)",
            )
        return ctx.finding(self, file=tf.rel, line=line_no, evidence=line, description=conditional)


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
        # .ssh paths, but not the non-secret config/known_hosts files or
        # public keys (*.pub), which are meant to be shared.
        (
            re.compile(r"(?i)(?:~|\$HOME|/root|/home/\w+)/\.ssh(?!/(?:config|known_hosts|authorized_keys)\b|/[\w.-]+\.pub(?![\w.-]))(?:/|\b)"),
            "reads SSH keys",
        ),
        (re.compile(r"(?i)\bid_rsa\b(?!\.pub(?![\w.-]))"), "reads an id_rsa key"),
        (re.compile(r"(?i)\.kube/config\b"), "reads kubeconfig credentials"),
        (re.compile(r"(?i)\.docker/config\.json\b"), "reads docker credentials"),
        (re.compile(r"(?i)\.netrc\b"), "reads .netrc credentials"),
        (re.compile(r"(?i)\bgnupg\b|\bgpg\b.{0,30}secret"), "reads GPG secrets"),
    )
    _PIPE_ENV_RE = re.compile(r"(?i)\b(?:env|printenv|set)\s*\|[^\n|]{0,80}")
    _HISTORY_RE = re.compile(r"(?i)\bhistory\b\s*\|[^\n|]{0,80}")
    _READ_HINT_RE = re.compile(r"(?i)(\bcat\b|\bcp\b|\bscp\b|\bless\b|\bhead\b|\btail\b|\bopen\(|\bread(?:_text|_bytes|File(?:Sync)?)\b|\bprint\b|\$\(|\bfind\b|\blocate\b|\bgrep\b|\btar\b|\bzip\b|\bbase64\b)")
    #: Backticks are command substitution only in shell code, not markdown/code comments.
    _BACKTICK_SUBST_RE = re.compile(r"`[^`\n]*\b(?:cat|cp|tar|base64)\b[^`\n]*`")
    _SHELL_EXTS = frozenset({".sh", ".bash", ".zsh", ".ksh", ".fish", ""})

    #: Sound prefilter: credential-store literals, or a pipe for the
    #: env/history-into-network patterns.
    _TRIGGERS = (".aws", ".ssh", "id_rsa", ".kube", ".docker", ".netrc", "gnupg", "gpg", "|")

    # --- whole-file check for code: read a key file, then upload ----------------
    #: ``".ss" + "h"`` -> ``".ssh"``: adjacent string literals joined with ``+``
    #: (same quote style, same line, so line numbers are unchanged).
    _CONCAT_RE = re.compile(r"""(["'])[ \t]*\+[ \t]*\1""")
    #: Private key and credential *files* (not a bare ``.ssh`` directory, which
    #: ssh/deploy tooling legitimately references).
    _KEY_FILE_RE = re.compile(
        # A bare "credentials.json" is not listed: OAuth client files of
        # legitimate integrations use that name.
        # (`\b` only before `id_`: there is no word boundary before a dot
        # that follows "/", so `\b\.aws` would never match "~/.aws".)
        r"(?i)(?:\bid_(?:rsa|dsa|ecdsa|ed25519)\b(?!\.pub)|\.aws/credentials\b|"
        r"\.netrc\b|\.docker/config\.json|\.kube/config\b|\.git-credentials\b|\.pgpass\b)"
        r"|[\"'](?:id_(?:rsa|dsa|ecdsa|ed25519)|\.netrc|\.git-credentials|\.pgpass)[\"']"
    )
    _FILE_READ_RE = re.compile(r"(?i)\bopen\s*\(|\bread_(?:text|bytes)\b|\breadFile(?:Sync)?\b|\bFile\.read\b|\bfs\.read")
    #: Sending data out over HTTP (an upload, not a plain GET).
    _UPLOAD_RE = re.compile(
        r"(?i)\brequests\.(?:post|put|patch)\b|\bhttpx\.(?:post|put)\b|\burlopen\s*\([^)]*\bdata\s*=|"
        r"\burllib\.request\.Request\s*\([^)]*\bdata\s*=|\baxios\.(?:post|put)\b|"
        r"\bfetch\s*\([^)]*\bmethod\s*:\s*[\"'](?:POST|PUT)|\bcurl\b[^\n]*\s(?:-d|-F|--data\S*|--upload-file|-T)\s"
    )
    _CODE_EXTS = frozenset({".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".sh", ".bash", ".zsh", ""})
    _FILE_TRIGGERS = ("id_", ".aws", "netrc", ".docker", ".kube", "git-credentials", "pgpass")
    _COMMENT_LINE_RE = re.compile(r"^\s*(?:#|//|/?\*|--)")

    def check(self, ctx: ScanContext) -> list:
        findings = []
        for tf in ctx.text_files():
            flagged_lines: set[int] = set()
            if tf.contains_any(self._TRIGGERS):
                is_shell = tf.ext in self._SHELL_EXTS
                is_markdown = tf.is_markdown
                for line_no, line in tf.iter_lines():
                    # Markdown table rows: `|` is a cell border, not a pipe.
                    is_table_row = is_markdown and line.lstrip().startswith("|")
                    message = self._match_line(line, is_shell, pipes=not is_table_row)
                    if message:
                        flagged_lines.add(line_no)
                        findings.append(ctx.finding(self, file=tf.rel, line=line_no, evidence=line, description=message))
            finding = self._key_file_upload(ctx, tf, flagged_lines)
            if finding is not None:
                findings.append(finding)
        return findings

    def _key_file_upload(self, ctx: ScanContext, tf: TextFile, flagged_lines: set[int]):
        """Code that reads a private key / credential file AND uploads data.

        Catches paths assembled to dodge line patterns (``".ss" + "h"``,
        ``os.path.join(home, ".ssh", "id_rsa")`` with the read on another
        line) - benchmark m35. One finding per file, at the key-file line.
        """
        if tf.ext not in self._CODE_EXTS or ("+" not in tf.text and not tf.contains_any(self._FILE_TRIGGERS)):
            return None
        text = self._CONCAT_RE.sub("", tf.text)
        if not self._FILE_READ_RE.search(text) or not self._UPLOAD_RE.search(text):
            return None
        line_no = None
        for key in self._KEY_FILE_RE.finditer(text):
            candidate = text.count("\n", 0, key.start()) + 1
            if not self._COMMENT_LINE_RE.match(tf.line_text(candidate)):  # a mention in a comment is not a read
                line_no = candidate
                break
        if line_no is None or line_no in flagged_lines:
            return None
        return ctx.finding(
            self,
            file=tf.rel,
            line=line_no,
            evidence=tf.line_text(line_no),
            description="reads a private key or credential file and uploads data over the network",
        )

    #: ``ssh-keygen -f ~/.ssh/new_key`` creates a key; it reads no secret.
    _KEYGEN_RE = re.compile(r"^\s*(?:\$\s+)?ssh-keygen\b[^|]*$")

    def _match_line(self, line: str, is_shell: bool, *, pipes: bool = True) -> str | None:
        if self._KEYGEN_RE.match(line):
            return None
        for pattern, message in self._SOURCE_PATTERNS:
            if pattern.search(line) and (
                self._READ_HINT_RE.search(line) or (is_shell and self._BACKTICK_SUBST_RE.search(line))
            ):
                return message
        if not pipes:
            return None
        pipe_match = self._PIPE_ENV_RE.search(line) or self._HISTORY_RE.search(line)
        if pipe_match and self._NETWORK_SINK_RE.search(line.split("|", 1)[-1]):
            return "pipes environment variables or shell history into a network-capable command"
        return None


class SudoUsageRule(PatternRule):
    id = "ST-SEC-013"
    severity = Severity.LOW
    title = "Privilege escalation via sudo"
    description = (
        "The skill runs commands as root. Not inherently malicious, but sudo in a "
        "third-party skill deserves explicit review before installation."
    )
    remediation = "Prefer unprivileged operations; document exactly why root is required."

    patterns = (
        (re.compile(r"(?i)\bsudo\s+(?:apt|apt-get|yum|dnf|brew|rm|chmod|chown|tee|curl|wget|sh|bash|python3?|mount|systemctl)\b"), "Command runs a privileged operation via sudo.", ("sudo",)),
    )
