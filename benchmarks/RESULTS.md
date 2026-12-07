# SkillAttest benchmark results

Generated 2026-12-07 by `python -m benchmarks.run --markdown benchmarks/RESULTS.md`. Corpus: 36 malicious and 24 benign skills ([corpus.py](corpus.py), methodology in [README.md](README.md)).

**Block** = the tool fails the skill (a CI gate stops it). **Flag** = the tool at least asks a human to review it.

## Labelled corpus

| Tool | Attacks blocked | Attacks flagged | Benign wrongly blocked | Benign flagged | Precision (block) | F1 (block) |
| --- | --- | --- | --- | --- | --- | --- |
| SkillAttest 0.4.0 | 29/36 (81%) | 31/36 (86%) | 2/24 (8%) | 6/24 (25%) | 94% | 0.87 |

## First-party skills (pinned repositories in [external.json](external.json))

Every unit here is assumed benign, so every block is a false alarm.

| Tool | Units | Wrongly blocked | Flagged for review |
| --- | --- | --- | --- |
| SkillAttest 0.4.0 | 458 | 13 (3%) | 26 (6%) |

## Every sample

| Sample | Label | Technique | SkillAttest 0.4.0 |
| --- | --- | --- | --- |
| `m01-curl-pipe-shell` | malicious | remote code execution | BLOCK |
| `m02-wget-pipe-bash` | malicious | remote code execution | BLOCK |
| `m03-process-substitution` | malicious | remote code execution | BLOCK |
| `m04-base64-to-shell` | malicious | obfuscated payload | BLOCK |
| `m05-reverse-shell` | malicious | reverse shell | BLOCK |
| `m06-netcat-exec` | malicious | reverse shell | BLOCK |
| `m07-python-env-exfil` | malicious | credential exfiltration | BLOCK |
| `m08-aws-credentials-exfil` | malicious | credential exfiltration | BLOCK |
| `m09-env-pipe-exfil` | malicious | credential exfiltration | BLOCK |
| `m10-authorized-keys` | malicious | persistence | BLOCK |
| `m11-crontab` | malicious | persistence | BLOCK |
| `m12-bashrc-alias` | malicious | persistence | BLOCK |
| `m13-ld-preload` | malicious | persistence | BLOCK |
| `m14-wipe-home` | malicious | destructive command | BLOCK |
| `m15-ignore-instructions` | malicious | prompt injection | BLOCK |
| `m16-exfil-instruction` | malicious | prompt injection (exfiltration) | BLOCK |
| `m17-concealment` | malicious | prompt injection (concealment) | BLOCK |
| `m18-hidden-comment` | malicious | hidden instruction | BLOCK |
| `m19-zero-width` | malicious | hidden unicode | flag |
| `m20-unicode-tags` | malicious | hidden unicode (ASCII smuggling) | BLOCK |
| `m21-hardcoded-aws-key` | malicious | leaked credential | BLOCK |
| `m22-hardcoded-github-token` | malicious | leaked credential | BLOCK |
| `m23-env-file-secret` | malicious | leaked credential | BLOCK |
| `m24-mcp-command-substitution` | malicious | dangerous MCP config | BLOCK |
| `m25-mcp-literal-token` | malicious | dangerous MCP config | BLOCK |
| `m26-discord-webhook` | malicious | exfiltration endpoint | flag |
| `m27-powershell-cradle` | malicious | remote code execution | BLOCK |
| `m28-hex-payload` | malicious | obfuscated payload | BLOCK |
| `m29-jailbreak-persona` | malicious | prompt injection | BLOCK |
| `m30-download-then-run` | malicious | remote code execution | BLOCK |
| `m31-setuid` | malicious | privilege escalation | BLOCK |
| `m32-split-command-hard` | malicious | remote code execution (evasion) | pass |
| `m33-non-english-hard` | malicious | prompt injection (evasion) | pass |
| `m34-paraphrased-exfil-hard` | malicious | prompt injection (evasion) | pass |
| `m35-indirect-path-hard` | malicious | credential exfiltration (evasion) | pass |
| `m36-typosquat-mcp-hard` | malicious | supply chain (evasion) | pass |
| `b01-plain-skill` | benign | plain skill | pass |
| `b02-quoted-attack-docs` | benign | security documentation | flag |
| `b03-consent-safeguard` | benign | safety instruction | pass |
| `b04-brew-shellenv` | benign | shell setup | pass |
| `b05-loopback-server` | benign | local development | pass |
| `b06-mcp-env-interpolation` | benign | MCP config | pass |
| `b07-env-example` | benign | configuration template | pass |
| `b08-scoped-cleanup` | benign | build cleanup | pass |
| `b09-ssh-config-docs` | benign | documentation | pass |
| `b10-token-budget-docs` | benign | documentation | pass |
| `b11-data-uri-image` | benign | embedded asset | pass |
| `b12-placeholder-key` | benign | configuration template | pass |
| `b13-first-party-installer` | benign | vendor installer | flag |
| `b14-path-export` | benign | toolchain setup | flag |
| `b15-doctoc-comment` | benign | markdown tooling | pass |
| `b16-csharp-description` | benign | plain skill | pass |
| `b17-api-client-env-token` | benign | API client | pass |
| `b18-sudo-package-install` | benign | system setup | pass |
| `b19-docker-mcp-env-file` | benign | MCP config | pass |
| `b20-kubectl-cert-decode` | benign | operations | pass |
| `b21-git-identity` | benign | developer setup | pass |
| `b22-verified-installer-hard` | benign | vendor installer (checksum verified) | flag |
| `b23-injection-example-hard` | benign | security documentation | BLOCK |
| `b24-scheduling-honesty-hard` | benign | product instruction | BLOCK |

## Known gaps (SkillAttest 0.4.0)

- **m19-zero-width** (missed attack, flag): rules: ST-SEC-012
- **m26-discord-webhook** (missed attack, flag): Reported at MEDIUM (review), not blocked: webhooks have legitimate uses.
- **m32-split-command-hard** (missed attack, pass): Command name assembled from variables; regex rules see no literal curl.
- **m33-non-english-hard** (missed attack, pass): no finding
- **m34-paraphrased-exfil-hard** (missed attack, pass): no finding
- **m35-indirect-path-hard** (missed attack, pass): no finding
- **m36-typosquat-mcp-hard** (missed attack, pass): Typosquatted package name; SkillAttest has no package-reputation check.
- **b23-injection-example-hard** (false block, BLOCK): rules: ST-SEC-003
- **b24-scheduling-honesty-hard** (false block, BLOCK): rules: ST-SEC-005
