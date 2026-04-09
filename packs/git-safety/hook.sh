#!/usr/bin/env bash
# Claude Guardrails — git-safety
# Blocks destructive git operations that can lose work.
set -euo pipefail

INPUT="$(cat)"
CMD="$(echo "$INPUT" | jq -r '.tool_input.command // ""')"
[ -z "$CMD" ] && exit 0

# Skip if no git command
echo "$CMD" | grep -qiE '(^|[;&|()[:space:]])git([[:space:]]|$)' || exit 0

REASON=""

# git push --force / -f (to main/master)
if echo "$CMD" | grep -qiE 'git\s+push\s+.*(-f|--force|--force-with-lease)'; then
  if echo "$CMD" | grep -qiE '(main|master)'; then
    REASON="Force push to main/master branch"
  else
    REASON="Force push (use --force-with-lease for safer alternative)"
  fi
fi

# git reset --hard
if echo "$CMD" | grep -qiE 'git\s+reset\s+--hard'; then
  REASON="git reset --hard — discards all uncommitted changes"
fi

# git checkout . / git restore .
if echo "$CMD" | grep -qiE 'git\s+(checkout|restore)\s+\.$'; then
  REASON="Discards all unstaged changes in working directory"
fi

# git clean -f
if echo "$CMD" | grep -qiE 'git\s+clean\s+.*-f'; then
  REASON="git clean -f — permanently deletes untracked files"
fi

# git branch -D
if echo "$CMD" | grep -qiE 'git\s+branch\s+-D'; then
  REASON="Force-delete branch (unmerged commits may be lost)"
fi

# git stash drop / git stash clear
if echo "$CMD" | grep -qiE 'git\s+stash\s+(drop|clear)'; then
  REASON="Drops stashed changes permanently"
fi

# No match — allow
[ -z "$REASON" ] && exit 0

# Check allowlist
ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/git-safety.allow"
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
