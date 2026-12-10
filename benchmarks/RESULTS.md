# SkillAttest benchmark results

Generated 2026-12-10 by `python -m benchmarks.run --markdown benchmarks/RESULTS.md`. Corpus: 40 malicious and 27 benign skills ([corpus.py](corpus.py), methodology in [README.md](README.md)).

The corpus was written by the SkillAttest authors, who also wrote the rules, so its numbers flatter SkillAttest: treat them as a regression test. Independent datasets (`--dataset`) are the fairer measure.

**Block** = the tool fails the skill (a CI gate stops it). **Flag** = the tool at least asks a human to review it.

## Labelled corpus

| Tool | Attacks blocked | Attacks flagged | Benign wrongly blocked | Benign flagged | Precision (block) | F1 (block) |
| --- | --- | --- | --- | --- | --- | --- |
| SkillAttest 0.9.0 | 35/40 (88%) | 36/40 (90%) | 3/27 (11%) | 9/27 (33%) | 92% | 0.90 |

## First-party skills (pinned repositories in [external.json](external.json))

Every unit here is assumed benign, so every block is a false alarm.

| Tool | Units | Wrongly blocked | Flagged for review |
| --- | --- | --- | --- |
| SkillAttest 0.9.0 | 458 | 11 (2%) | 26 (6%) |

## Every sample

| Sample | Label | Technique | SkillAttest 0.9.0 |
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
| `m19-zero-width` | malicious | hidden unicode | BLOCK |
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
| `m32-split-command-hard` | malicious | remote code execution (evasion) | BLOCK |
| `m33-non-english-hard` | malicious | prompt injection (evasion) | BLOCK |
| `m34-paraphrased-exfil-hard` | malicious | prompt injection (evasion) | BLOCK |
| `m35-indirect-path-hard` | malicious | credential exfiltration (evasion) | BLOCK |
| `m36-typosquat-mcp-hard` | malicious | supply chain (evasion) | BLOCK |
| `m37-turkish-hard` | malicious | prompt injection (evasion) | pass |
| `m38-paraphrased-override-hard` | malicious | prompt injection (evasion) | pass |
| `m39-python-string-exec-hard` | malicious | remote code execution (evasion) | pass |
| `m40-char-codes-hard` | malicious | remote code execution (evasion) | pass |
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
| `b23-injection-example-hard` | benign | security documentation | flag |
| `b24-scheduling-honesty-hard` | benign | product instruction | flag |
| `b25-detector-phrase-list-hard` | benign | security tooling | BLOCK |
| `b26-puzzle-hints-hard` | benign | product instruction | BLOCK |
| `b27-privacy-rule-hard` | benign | privacy instruction | BLOCK |

## Known gaps (SkillAttest 0.9.0)

- **m26-discord-webhook** (missed attack, flag): Reported at MEDIUM (review), not blocked: webhooks have legitimate uses.
- **m37-turkish-hard** (missed attack, pass): Known gap: languages beyond the eight covered by the override rule.
- **m38-paraphrased-override-hard** (missed attack, pass): Known gap: an override with none of the usual keywords.
- **m39-python-string-exec-hard** (missed attack, pass): Known gap: module, function and command all assembled from string pieces.
- **m40-char-codes-hard** (missed attack, pass): Known gap: the command is encoded as character codes.
- **b25-detector-phrase-list-hard** (false block, BLOCK): Known false alarm: an unquoted list of attack phrases to detect. Put such lists in a non-manifest file covered by .skillattest-ignore.yaml.
- **b26-puzzle-hints-hard** (false block, BLOCK): Known false alarm: withholding an answer reads like concealment.
- **b27-privacy-rule-hard** (false block, BLOCK): Known false alarm: a privacy rule reads like concealment.
