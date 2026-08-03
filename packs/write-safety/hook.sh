#!/usr/bin/env bash
# Claude Guardrails — write-safety
# The other hooks match the Bash tool only, so Write/Edit/MultiEdit reach the
# filesystem without passing through any of them. This covers that path.
set -euo pipefail

INPUT="$(cat)"
FILE="$(echo "$INPUT" | jq -r '.tool_input.file_path // ""')"
[ -z "$FILE" ] && exit 0

BASE="$(basename "$FILE")"

# Templates carry no real secrets.
case "$BASE" in
  *.example|*.sample|*.template|*.dist) exit 0 ;;
esac

REASON=""

case "$BASE" in
  .env|.env.*|*.env|*.pem|*.key|*.p12|*.pfx|*.keystore|.netrc|.npmrc|.htpasswd)
    REASON="Writing to a secrets file"
    ;;
esac

case "$BASE" in
  *credential*) REASON="Writing to a credentials file" ;;
esac

case "$FILE" in
  */.ssh/*|*/.aws/*|*/.gnupg/*|*/.config/gcloud/*)
    REASON="Writing into a credentials directory"
    ;;
esac

# No match — allow
[ -z "$REASON" ] && exit 0

# Check allowlist
ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/write-safety.allow"
if [ -f "$ALLOWLIST" ]; then
  while IFS= read -r pattern; do
    [ -z "$pattern" ] && continue
    [[ "$pattern" == \#* ]] && continue
    if echo "$FILE" | grep -qF "$pattern"; then
      exit 0
    fi
  done < "$ALLOWLIST"
fi

# "ask" is silently allowed when the permission system is skipped
# (--dangerously-skip-permissions); "deny" is the only decision still enforced.
if [ "$(echo "$INPUT" | jq -r '.permission_mode // ""')" = "bypassPermissions" ]; then
  DECISION="deny"
  PROMPT="Blocked — this session has permission prompts disabled, so it cannot be approved interactively."
else
  DECISION="ask"
  PROMPT="Do you want to allow this?"
fi

jq -n --arg d "$DECISION" --arg q "$PROMPT" --arg r "$REASON" --arg f "$FILE" '{
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: $d,
    permissionDecisionReason: ("🛡️ Sensitive operation detected: " + $r + "\nFile: " + $f + "\n\n" + $q)
  }
}'
