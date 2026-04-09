#!/usr/bin/env bash
# Claude Guardrails — db-safety
# Blocks destructive database commands (DROP, TRUNCATE, DELETE without WHERE).
set -euo pipefail

INPUT="$(cat)"
CMD="$(echo "$INPUT" | jq -r '.tool_input.command // ""')"
[ -z "$CMD" ] && exit 0

REASON=""

# DROP TABLE / DROP DATABASE
if echo "$CMD" | grep -qiE 'DROP\s+(TABLE|DATABASE|SCHEMA|INDEX)'; then
  REASON="DROP TABLE/DATABASE — permanent data loss"
fi

# TRUNCATE TABLE
if echo "$CMD" | grep -qiE 'TRUNCATE\s+(TABLE)?'; then
  REASON="TRUNCATE TABLE — deletes all rows permanently"
fi

# DELETE without WHERE
if echo "$CMD" | grep -qiE 'DELETE\s+FROM\s+' && ! echo "$CMD" | grep -qiE 'WHERE'; then
  REASON="DELETE FROM without WHERE clause — deletes all rows"
fi

# ALTER TABLE DROP COLUMN
if echo "$CMD" | grep -qiE 'ALTER\s+TABLE\s+.*\s+DROP\s+(COLUMN|CONSTRAINT)'; then
  REASON="ALTER TABLE DROP — structural change, may lose data"
fi

[ -z "$REASON" ] && exit 0

ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/db-safety.allow"
if [ -f "$ALLOWLIST" ]; then
  while IFS= read -r pattern; do
    [ -z "$pattern" ] && continue
    [[ "$pattern" == \#* ]] && continue
    if echo "$CMD" | grep -qF "$pattern"; then
      exit 0
    fi
  done < "$ALLOWLIST"
fi

jq -n --arg r "$REASON" --arg c "$CMD" '{
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: "ask",
    permissionDecisionReason: ("🛡️ Destructive operation detected: " + $r + "\nCommand: " + $c + "\n\nDo you want to allow this?")
  }
}'
