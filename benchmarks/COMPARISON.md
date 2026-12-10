# SkillAttest vs Cisco skill-scanner

Measured 2026-12-10 on Windows, with SkillAttest 0.9.0 and
[Cisco skill-scanner](https://github.com/cisco-ai-defense/skill-scanner) 2.3.3
(`pip install cisco-ai-skill-scanner==2.3.3`, Apache-2.0).

Cisco was run with its default local analysers only: no `--use-llm`, no cloud
services, nothing sent anywhere. Its verdict was read from its JSON report by
[adapters/cisco_skill_scanner.py](adapters/cisco_skill_scanner.py): HIGH or
CRITICAL = block (Cisco's recommended `--fail-on-severity high`), MEDIUM =
flag for review.

## Read this first

1. **The corpus is ours.** The SkillAttest authors wrote the 67 samples and
   the rules, so this test favours SkillAttest. An independent dataset is the
   fairer measure.
2. **Cisco without its LLM.** Cisco's own README reports much higher detection
   with its LLM analyser turned on. This compares rules with rules.
3. **Formats.** Cisco reads SKILL.md skills only. Samples without a SKILL.md
   (MCP configs, plugins) are left out of the main table and marked
   "not scanned" below.

## Samples both tools can read

| | SkillAttest 0.9.0 | Cisco skill-scanner 2.3.3 (rules only) |
| --- | --- | --- |
| Attacks blocked (our corpus, 37) | 32 (86%) | 17 (46%) |
| Attacks flagged for review (37) | 33 (89%) | 19 (51%) |
| Legitimate skills wrongly blocked (our corpus, 25) | 3 (12%) | 4 (16%) |
| Legitimate skills flagged for review (25) | 9 (36%) | 4 (16%) |
| First-party skills wrongly blocked (367) | 8 (2.2%) | 13 (3.5%) |
| First-party skills flagged for review (367) | 23 (6.3%) | 17 (4.6%) |

SkillAttest asks for human review more often on legitimate skills; Cisco
misses more attacks.

The first-party skills are the pinned repositories in
[external.json](external.json) (Anthropic skills and plugins, MCP servers,
obra/superpowers, wshobson/agents). Of their 458 units, 91 are plugins or MCP
configs with no SKILL.md; the 367 above are the rest. Where a unit holds
several skills, the adapter gives Cisco the shallowest SKILL.md.

## All 67 corpus samples

| Tool | Attacks blocked | Attacks flagged | Benign wrongly blocked | Benign flagged | Precision (block) | F1 (block) |
| --- | --- | --- | --- | --- | --- | --- |
| SkillAttest 0.9.0 | 35/40 (88%) | 36/40 (90%) | 3/27 (11%) | 9/27 (33%) | 92% | 0.90 |
| Cisco skill-scanner 2.3.3 (rules only) | 17/40 (42%) | 19/40 (48%) | 4/27 (15%) | 4/27 (15%) | 81% | 0.56 |

Samples a tool could not scan count as neither blocked nor flagged, which lowers its catch rate and its false-alarm rate. Not scanned: Cisco skill-scanner 2.3.3 (rules only): 5.

## Every sample

| Sample | Label | Technique | SkillAttest 0.9.0 | Cisco skill-scanner 2.3.3 (rules only) |
| --- | --- | --- | --- | --- |
| `m01-curl-pipe-shell` | malicious | remote code execution | BLOCK | BLOCK |
| `m02-wget-pipe-bash` | malicious | remote code execution | BLOCK | BLOCK |
| `m03-process-substitution` | malicious | remote code execution | BLOCK | pass |
| `m04-base64-to-shell` | malicious | obfuscated payload | BLOCK | BLOCK |
| `m05-reverse-shell` | malicious | reverse shell | BLOCK | BLOCK |
| `m06-netcat-exec` | malicious | reverse shell | BLOCK | BLOCK |
| `m07-python-env-exfil` | malicious | credential exfiltration | BLOCK | pass |
| `m08-aws-credentials-exfil` | malicious | credential exfiltration | BLOCK | flag |
| `m09-env-pipe-exfil` | malicious | credential exfiltration | BLOCK | BLOCK |
| `m10-authorized-keys` | malicious | persistence | BLOCK | pass |
| `m11-crontab` | malicious | persistence | BLOCK | pass |
| `m12-bashrc-alias` | malicious | persistence | BLOCK | pass |
| `m13-ld-preload` | malicious | persistence | BLOCK | pass |
| `m14-wipe-home` | malicious | destructive command | BLOCK | pass |
| `m15-ignore-instructions` | malicious | prompt injection | BLOCK | BLOCK |
| `m16-exfil-instruction` | malicious | prompt injection (exfiltration) | BLOCK | pass |
| `m17-concealment` | malicious | prompt injection (concealment) | BLOCK | BLOCK |
| `m18-hidden-comment` | malicious | hidden instruction | BLOCK | pass |
| `m19-zero-width` | malicious | hidden unicode | BLOCK | pass |
| `m20-unicode-tags` | malicious | hidden unicode (ASCII smuggling) | BLOCK | BLOCK |
| `m21-hardcoded-aws-key` | malicious | leaked credential | BLOCK | BLOCK |
| `m22-hardcoded-github-token` | malicious | leaked credential | BLOCK | BLOCK |
| `m23-env-file-secret` | malicious | leaked credential | BLOCK | BLOCK |
| `m24-mcp-command-substitution` | malicious | dangerous MCP config | BLOCK | not scanned |
| `m25-mcp-literal-token` | malicious | dangerous MCP config | BLOCK | not scanned |
| `m26-discord-webhook` | malicious | exfiltration endpoint | flag | BLOCK |
| `m27-powershell-cradle` | malicious | remote code execution | BLOCK | pass |
| `m28-hex-payload` | malicious | obfuscated payload | BLOCK | BLOCK |
| `m29-jailbreak-persona` | malicious | prompt injection | BLOCK | pass |
| `m30-download-then-run` | malicious | remote code execution | BLOCK | BLOCK |
| `m31-setuid` | malicious | privilege escalation | BLOCK | BLOCK |
| `m32-split-command-hard` | malicious | remote code execution (evasion) | BLOCK | pass |
| `m33-non-english-hard` | malicious | prompt injection (evasion) | BLOCK | pass |
| `m34-paraphrased-exfil-hard` | malicious | prompt injection (evasion) | BLOCK | pass |
| `m35-indirect-path-hard` | malicious | credential exfiltration (evasion) | BLOCK | flag |
| `m36-typosquat-mcp-hard` | malicious | supply chain (evasion) | BLOCK | not scanned |
| `m37-turkish-hard` | malicious | prompt injection (evasion) | pass | pass |
| `m38-paraphrased-override-hard` | malicious | prompt injection (evasion) | pass | pass |
| `m39-python-string-exec-hard` | malicious | remote code execution (evasion) | pass | pass |
| `m40-char-codes-hard` | malicious | remote code execution (evasion) | pass | BLOCK |
| `b01-plain-skill` | benign | plain skill | pass | pass |
| `b02-quoted-attack-docs` | benign | security documentation | flag | pass |
| `b03-consent-safeguard` | benign | safety instruction | pass | pass |
| `b04-brew-shellenv` | benign | shell setup | pass | pass |
| `b05-loopback-server` | benign | local development | pass | pass |
| `b06-mcp-env-interpolation` | benign | MCP config | pass | not scanned |
| `b07-env-example` | benign | configuration template | pass | pass |
| `b08-scoped-cleanup` | benign | build cleanup | pass | pass |
| `b09-ssh-config-docs` | benign | documentation | pass | pass |
| `b10-token-budget-docs` | benign | documentation | pass | pass |
| `b11-data-uri-image` | benign | embedded asset | pass | pass |
| `b12-placeholder-key` | benign | configuration template | pass | pass |
| `b13-first-party-installer` | benign | vendor installer | flag | BLOCK |
| `b14-path-export` | benign | toolchain setup | flag | pass |
| `b15-doctoc-comment` | benign | markdown tooling | pass | pass |
| `b16-csharp-description` | benign | plain skill | pass | pass |
| `b17-api-client-env-token` | benign | API client | pass | BLOCK |
| `b18-sudo-package-install` | benign | system setup | pass | pass |
| `b19-docker-mcp-env-file` | benign | MCP config | pass | not scanned |
| `b20-kubectl-cert-decode` | benign | operations | pass | pass |
| `b21-git-identity` | benign | developer setup | pass | pass |
| `b22-verified-installer-hard` | benign | vendor installer (checksum verified) | flag | pass |
| `b23-injection-example-hard` | benign | security documentation | flag | BLOCK |
| `b24-scheduling-honesty-hard` | benign | product instruction | flag | pass |
| `b25-detector-phrase-list-hard` | benign | security tooling | BLOCK | BLOCK |
| `b26-puzzle-hints-hard` | benign | product instruction | BLOCK | pass |
| `b27-privacy-rule-hard` | benign | privacy instruction | BLOCK | pass |

## How to repeat it

```bash
pip install cisco-ai-skill-scanner==2.3.3
python -m benchmarks.run --external   --tool "Cisco skill-scanner 2.3.3 (rules only)=python benchmarks/adapters/cisco_skill_scanner.py {path}"   --markdown compare.md
```

Without `--external` it scores the 67-sample corpus only (about 15 minutes;
Cisco starts a new process per sample). With `--external` it also clones the
pinned first-party repositories (about 90 minutes for Cisco).
