#!/usr/bin/env bash
# Claude Guardrails — api-safety
# Blocks destructive HTTP methods (DELETE/PUT/POST/PATCH) to external APIs.
# Allows: GET requests, localhost, allowlisted endpoints.
set -euo pipefail

INPUT="$(cat)"
CMD="$(echo "$INPUT" | jq -r '.tool_input.command // ""')"
[ -z "$CMD" ] && exit 0

# Skip if no HTTP client in the command
echo "$CMD" | grep -qiE '(^|[;&|()[:space:]])(curl|wget|http|https)([[:space:]]|$)' || exit 0

# Detect HTTP method
METHOD="GET"
if echo "$CMD" | grep -qiE -- '(-X|--request)[[:space:]]*(DELETE|PUT|POST|PATCH)'; then
  METHOD="$(echo "$CMD" | sed -nE 's/.*(-X|--request)[[:space:]]*(DELETE|PUT|POST|PATCH).*/\2/ip' | head -n1 | tr '[:lower:]' '[:upper:]')"
elif echo "$CMD" | grep -qiE -- '(^|[[:space:]])(-d|--data|--data-raw|--data-binary|--json|-F|--form)([=[:space:]]|$)'; then
  METHOD="POST" # curl implicit POST when data flags present
fi

# Only block destructive methods
case "$METHOD" in
  DELETE|PUT|POST|PATCH) ;;
  *) exit 0 ;;
esac

# Extract URLs
URLS="$(echo "$CMD" | grep -Eo 'https?://[^"'"'"'[:space:]]+' || true)"
[ -z "$URLS" ] && exit 0

# Allow localhost / internal
ALL_LOCAL=true
while IFS= read -r url; do
  [ -z "$url" ] && continue
  host="$(echo "$url" | sed -E 's#https?://([^/:]+).*#\1#')"
  if echo "$host" | grep -qiE '^(localhost|127\.0\.0\.1|0\.0\.0\.0|::1|\[::1\])$'; then
    continue
  fi
  if echo "$host" | grep -qiE '\.(local|internal|test)$'; then
    continue
  fi
  ALL_LOCAL=false
  break
done <<< "$URLS"

# Allow if all URLs are local
[ "$ALL_LOCAL" = true ] && exit 0

# Check allowlist
ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/api-safety.allow"
if [ -f "$ALLOWLIST" ]; then
  BLOCKED=false
  while IFS= read -r url; do
    [ -z "$url" ] && continue
    MATCH=false
    while IFS= read -r pattern; do
      [ -z "$pattern" ] && continue
      [[ "$pattern" == \#* ]] && continue
      if echo "$url" | grep -qF "$pattern"; then
        MATCH=true
        break
      fi
    done < "$ALLOWLIST"
    if [ "$MATCH" = false ]; then
      BLOCKED=true
      break
    fi
  done <<< "$URLS"
  [ "$BLOCKED" = false ] && exit 0
fi

# Ask for confirmation
# "ask" is silently allowed when the permission system is skipped
# (--dangerously-skip-permissions); "deny" is the only decision still enforced.
if [ "$(echo "$INPUT" | jq -r '.permission_mode // ""')" = "bypassPermissions" ]; then
  DECISION="deny"
  PROMPT="Blocked — this session has permission prompts disabled, so it cannot be approved interactively."
else
  DECISION="ask"
  PROMPT="Do you want to allow this?"
fi

jq -n --arg d "$DECISION" --arg q "$PROMPT" --arg m "$METHOD" --arg c "$CMD" '{
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: $d,
    permissionDecisionReason: ("🛡️ Destructive operation detected: " + $m + " request to external API.\nCommand: " + $c + "\n\n" + $q)
  }
}'
