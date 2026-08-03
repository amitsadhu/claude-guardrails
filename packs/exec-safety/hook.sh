#!/usr/bin/env bash
# Claude Guardrails — exec-safety
# Blocks risky execution patterns (curl|bash, eval, sudo, etc.)
set -euo pipefail

INPUT="$(cat)"
CMD="$(echo "$INPUT" | jq -r '.tool_input.command // ""')"
[ -z "$CMD" ] && exit 0

REASON=""

# curl | bash / wget | sh (pipe to shell)
if echo "$CMD" | grep -qiE '(curl|wget)\s+.*\|\s*(bash|sh|zsh|dash|source)'; then
  REASON="Piping remote content to shell — potential supply chain attack"
fi

# eval with variable/command substitution
if echo "$CMD" | grep -qiE '(^|[;&|[:space:]])eval\s+.*\$'; then
  REASON="eval with variable substitution — potential code injection"
fi

# sudo / pkexec (privilege escalation)
if echo "$CMD" | grep -qiE '(^|[;&|[:space:]])(sudo|pkexec)\s'; then
  REASON="Privilege escalation via sudo/pkexec"
fi

# Base64 decode piped to shell
if echo "$CMD" | grep -qiE 'base64\s+(-d|--decode).*\|\s*(bash|sh|eval)'; then
  REASON="Base64-decoded content piped to shell — obfuscated execution"
fi

# python/node -e with suspicious patterns
if echo "$CMD" | grep -qiE '(python|node|ruby|perl)\s+(-e|-c)\s+.*\b(exec|system|subprocess|child_process|os\.popen)\b'; then
  REASON="Inline script with process execution — potential command injection"
fi

# chmod 777
if echo "$CMD" | grep -qiE 'chmod\s+777'; then
  REASON="chmod 777 — world-writable permissions"
fi

[ -z "$REASON" ] && exit 0

ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/exec-safety.allow"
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
    permissionDecisionReason: ("🛡️ Risky execution pattern detected: " + $r + "\nCommand: " + $c + "\n\n" + $q)
  }
}'
