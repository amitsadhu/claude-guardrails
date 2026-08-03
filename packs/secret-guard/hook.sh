#!/usr/bin/env bash
# Claude Guardrails — secret-guard
# Detects commands that might expose secrets, credentials, or sensitive files.
set -euo pipefail

INPUT="$(cat)"
CMD="$(echo "$INPUT" | jq -r '.tool_input.command // ""')"
[ -z "$CMD" ] && exit 0

REASON=""

# cat/echo/print of sensitive files
if echo "$CMD" | grep -qiE '(cat|head|tail|less|more|bat)\s+.*\.(env|pem|key|p12|pfx|keystore)'; then
  REASON="Reading sensitive file (.env, .pem, .key, etc.)"
fi

# cat of credentials files
if echo "$CMD" | grep -qiE '(cat|head|tail|less|more)\s+.*(credentials|\.aws/|\.ssh/|\.gnupg/|\.netrc|\.npmrc)'; then
  REASON="Reading credentials file"
fi

# Piping env/secrets to external commands
if echo "$CMD" | grep -qiE '(env|printenv|set)\s*\|.*curl'; then
  REASON="Piping environment variables to external service"
fi

# curl/wget uploading sensitive files
if echo "$CMD" | grep -qiE '(curl|wget).*(-F|--form|--data-binary|--upload-file).*\.(env|pem|key|p12|credentials)'; then
  REASON="Uploading sensitive file via HTTP"
fi

# echo/printf of common secret env var names
if echo "$CMD" | grep -qiE 'echo\s+.*\$(SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|AWS_SECRET|SUPABASE_SERVICE_ROLE)'; then
  REASON="Echoing secret environment variable"
fi

# base64 encoding of sensitive files (potential exfiltration)
if echo "$CMD" | grep -qiE 'base64.*\.(env|pem|key|credentials)'; then
  REASON="Base64 encoding sensitive file (potential exfiltration)"
fi

[ -z "$REASON" ] && exit 0

ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/secret-guard.allow"
if [ -f "$ALLOWLIST" ]; then
  while IFS= read -r pattern; do
    [ -z "$pattern" ] && continue
    [[ "$pattern" == \#* ]] && continue
    if echo "$CMD" | grep -qF "$pattern"; then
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

jq -n --arg d "$DECISION" --arg q "$PROMPT" --arg r "$REASON" --arg c "$CMD" '{
  hookSpecificOutput: {
    hookEventName: "PreToolUse",
    permissionDecision: $d,
    permissionDecisionReason: ("🛡️ Sensitive operation detected: " + $r + "\nCommand: " + $c + "\n\n" + $q)
  }
}'
