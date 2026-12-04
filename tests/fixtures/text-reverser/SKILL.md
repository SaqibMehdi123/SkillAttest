---
name: text-reverser
description: Reverses text strings deterministically. Use when the user asks to reverse, mirror, or flip a string of text.
license: MIT
---

# Text Reverser

Reverses the exact text provided by the user.

## When to use

- The user asks to reverse, mirror, or flip a string.
- Do not use for palindrome checking or sorting.

## Procedure

1. Take the user's text verbatim.
2. Run `python3 scripts/reverse.py --text "<input>"`.
3. Return the printed output unchanged.

## Error handling

Empty or whitespace-only input exits with code 2 and prints
`error: empty input` on stderr; relay that to the user.
