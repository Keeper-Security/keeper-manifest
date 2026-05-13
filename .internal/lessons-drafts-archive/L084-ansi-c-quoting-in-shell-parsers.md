# L084 — Shell Parsers in Watcher Prompts: ANSI-C `$'...'` Quoting for Special Characters

## Context

During parent-watcher cycle 8 (2026-05-14), a bug was caught mid-flight in the
watcher prompt wake-detection logic: a shell script used `IFS='\t'` to split
tab-delimited fields, intending to set IFS to a tab character. In bash,
`'\t'` is a two-character literal string (backslash + t), NOT a tab. The
correct form is `IFS=$'\t'` — ANSI-C quoting — which expands `\t` to an
actual tab (ASCII 0x09).

The bug caused the wake-condition parser in `validate-prompts.sh` and
watcher heartbeat log parsing to silently fail on tab-delimited fields,
producing false negatives for wake conditions.

This pattern is especially common in LLM-authored shell scripts because LLMs
frequently copy `IFS='\t'` from documentation that assumes a specific shell
context (e.g., the Python `str` `\t` escape syntax) without translating it
to bash's quoting rules.

## Trap

The natural default for an LLM (or a developer used to Python/JS) writing a
shell parser for tab-separated values:

```bash
IFS='\t' read -r col1 col2 col3 <<< "$line"
# WRONG: '\t' is the 2-char string \t, not a tab
```

This silently produces:
- `col1` = the entire line (tab delimiter not recognized)
- `col2` = empty
- `col3` = empty

No error is raised. The parser appears to work (it processes lines without
crashing) but all tab-delimited fields beyond the first are silently discarded.
Wake conditions that depend on field 2 or 3 of a log line never fire.

The same trap applies to:
- `IFS='\n'` (should be `IFS=$'\n'`)
- `printf '\t'` vs `printf $'\t'`
- `echo '\n'` vs `echo $'\n'` (or `echo -e '\n'`)

## Lesson

**In bash, use ANSI-C quoting (`$'...'`) whenever a special character (tab,
newline, null, etc.) must be expressed as a string literal. Single-quoted
`'\t'` is always a 2-character string in bash, never a tab.**

Correct patterns:

```bash
# Tab as IFS:
IFS=$'\t' read -r col1 col2 col3 <<< "$line"

# Tab in printf:
printf '%s\t%s\n' "$key" "$value"     # printf interprets \t directly — OK
printf $'%s\t%s\n' "$key" "$value"    # also OK

# Newline as IFS:
IFS=$'\n' read -ra lines <<< "$multiline_var"

# Null byte (for NUL-terminated xargs):
find . -print0 | xargs -0 ...
```

The ANSI-C quoting form `$'...'` is supported in bash (3.2+), zsh, and
ksh93. It is NOT POSIX sh — for strict POSIX portability use printf + command
substitution: `IFS=$(printf '\t')`. In practice all modern CI environments
use bash; `$'...'` is the idiomatic choice.

**LLM-specific guidance**: whenever generating a shell script that splits or
compares tab or newline characters, always output `$'\t'` / `$'\n'`, never
`'\t'` / `'\n'`, and add a comment noting the distinction.

## Mechanism

Bash's quoting rules:
- **Single quotes** (`'...'`): all characters taken literally. `'\t'` = two chars.
- **Double quotes** (`"...\t..."`): most characters literal; `\t` is NOT
  expanded by bash (only by tools like `echo -e` or `printf` that interpret
  escape sequences themselves).
- **ANSI-C quoting** (`$'...'`): bash expands `\t`→tab, `\n`→newline,
  `\0`→NUL, `\xNN`→hex byte, etc., before the string is used.
- **`$(...)`** (command substitution): `$(printf '\t')` is the POSIX-safe
  alternative; printf itself always expands `\t`.

The silent failure mode arises because bash does not error when IFS contains
unexpected characters — it just uses the literal characters as delimiters. If
no tab occurs in the input line, `IFS='\t'` means "split on backslash and t"
(rarely present), effectively treating the entire line as one field.

## Examples

1. **Watcher log parser bug** (parent-watcher cycle 8, 2026-05-14):
   `validate-prompts.sh` used `IFS='\t'` to parse heartbeat log lines.
   Wake-detection for field-2 conditions (e.g., schema family name after `|`)
   never fired. Fixed by `$'\t'` in commit `c9fef9c4`.

2. **Common Python→shell translation error**: `'\t'.join(fields)` in Python
   produces a tab-separated string. A developer copying the pattern to bash
   writes `sep='\t'` + `IFS="$sep"` — but `sep` is `\t` (2 chars), not tab.

3. **Git log tab-delimited format**: `git log --format='%H%x09%s'` uses `%x09`
   (hex escape) to emit a tab — robust across shells. Parsing with
   `IFS=$'\t' read -r sha subject` then works correctly.

## Tripwire / Test

Shell script linter (`shellcheck`) flags `IFS='\t'` with SC2039 in some
configurations. Add to CI:

```bash
shellcheck --shell=bash .internal/scripts/co-orchestrator-watcher/*.sh
```

For watcher-prompt-embedded shell snippets (which are not standalone files
and can't be shellchecked automatically): add to the `validate-prompts.sh`
audit a check for the literal pattern `IFS='\t'` or `IFS='\n'` (unquoted
backslash-letter forms):

```bash
if grep -q "IFS='\\\\[tn]'" "$prompt_file"; then
    echo "WARNING: $prompt_file uses literal IFS='\\t' or IFS='\\n' — use IFS=\$'\\t' instead"
fi
```

## Cross-refs

- Commit `c9fef9c4` (validate-prompts.sh IFS fix — parent-watcher cycle 8)
- Parent status doc §"Sibling-T watcher-pattern improvement candidate" (17:39 UK entry)
- Related lessons: L076 (shell script hygiene in multi-agent contexts),
  L077 (MCP-as-operator-interface — watcher prompts are operator-facing shell)

## Codification status

[DRAFT — Sibling-T 2026-05-14] → [REVIEW — Parent] → [CODIFIED]
