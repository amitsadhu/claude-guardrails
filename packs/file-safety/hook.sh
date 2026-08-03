#!/usr/bin/env bash
# Claude Guardrails — file-safety
# Blocks destructive file operations (rm -rf, find -delete, shred, etc.)
set -euo pipefail

INPUT="$(cat)"
CMD="$(echo "$INPUT" | jq -r '.tool_input.command // ""')"
[ -z "$CMD" ] && exit 0

REASON=""

# rm -rf with dangerous targets
if echo "$CMD" | grep -qiE 'rm\s+.*-[a-z]*r[a-z]*f|rm\s+.*-[a-z]*f[a-z]*r'; then
  # Block rm -rf / or rm -rf ~
  if echo "$CMD" | grep -qiE 'rm\s+.*-rf\s+(/|~|\$HOME|/home)'; then
    REASON="rm -rf on root/home directory"
  # Block rm -rf on protected directories
  elif echo "$CMD" | grep -qiE 'rm\s+.*-rf\s+.*\.(git|env|ssh|aws|gnupg)'; then
    REASON="rm -rf on protected directory (.git, .env, .ssh, etc.)"
  # Block rm -rf with wildcard at root level
  elif echo "$CMD" | grep -qiE 'rm\s+.*-rf\s+/[^/]*$'; then
    REASON="rm -rf on root-level directory"
  fi
fi

# find -delete
if echo "$CMD" | grep -qiE 'find\s+.*-delete'; then
  REASON="find with -delete flag — mass file deletion"
fi

# find -exec rm
if echo "$CMD" | grep -qiE 'find\s+.*-exec\s+rm'; then
  REASON="find with -exec rm — mass file deletion"
fi

# shred
if echo "$CMD" | grep -qiE '(^|[;&|[:space:]])shred\s'; then
  REASON="shred — irreversible file destruction"
fi

# truncate
if echo "$CMD" | grep -qiE '(^|[;&|[:space:]])truncate\s.*-s\s*0'; then
  REASON="truncate to zero — empties file contents"
fi

# Redirect overwrite on sensitive files
if echo "$CMD" | grep -qiE '>\s*(\.env|\.gitignore|Makefile|Dockerfile|package\.json|Cargo\.toml)'; then
  REASON="Redirect overwrite on sensitive project file"
fi

[ -z "$REASON" ] && exit 0

# Check allowlist
ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/file-safety.allow"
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
    permissionDecisionReason: ("🛡️ Destructive operation detected: " + $r + "\nCommand: " + $c + "\n\n" + $q)
  }
}'
