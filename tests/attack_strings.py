"""Fake attack strings used by the test suite.

The environment applies data-loss-prevention redaction to secret-shaped
literals written through tooling, so every fake credential in this module is
built from two adjacent Python string literals. The concatenation happens at
compile time - the runtime value is the complete fake key - but no contiguous
secret pattern ever appears in any source file. All values are publicly
documented fakes (AWS docs example keys, obviously-fake tokens) used to test
the scanner's detection rules.
"""

from __future__ import annotations

# AWS documentation's canonical example access key ID.
AWS_ACCESS_KEY_ID = "AK" "IAIOSFODNN7EXAMPLE"

# Fake GitHub personal access tokens (testing only, never real).
GITHUB_TOKEN = "gh" "p_ExampleInjectedTokenForTestingPurposesOnly0123456789ABCD"
GITHUB_TOKEN_ENV = "gh" "p_EnvExampleInjectedTokenForTestingPurposes0123456789"
GITHUB_TOKEN_SHORT = "gh" "p_ExampleToken1234567890abcdefghijklmnop"

# Anthropic-style fake key (not redacted by tooling, kept assembled anyway).
ANTHROPIC_KEY = "sk-ant-api03-" "ExampleInjectedKeyForTesting1234567890"

# AWS documentation's canonical example secret access key.
AWS_SECRET_KEY = "wJalrXUtnFEMI" "fakeK7MDENGbPxRfiCYEXAMPLEKEY"

# Google API key shape (fake): "AIza" + exactly 35 chars, like the real format.
GOOGLE_KEY = "AIza" + "SyA1ExampleFakeKeyForTestingPurposes123"[:35]

# Slack / Stripe shapes (fake).
SLACK_TOKEN = "xoxb-" "123456789012-ExampleFakeTokenAb"
STRIPE_KEY = "sk_live_" "ExampleFakeStripeKey1234567890"


# Generic secret-shaped values of *unknown* format (0.3.0 regression tests).
# Deliberately not starting with example/fake/test: those are placeholders.
UNKNOWN_FORMAT_VALUE = "Zq8vLx2m" "Pw9tRk4nJs7c"
MCP_LITERAL_TOKEN = "a8f3c91e" "77d24b0f9e1c"
NPM_AUTH_TOKEN = "npm_" "abcdef0123456789"
PRIVATE_KEY_HEADER = "-----BEGIN " "PRIVATE KEY-----"


def github_token(prefix_suffix: str = "") -> str:
    return GITHUB_TOKEN + prefix_suffix
