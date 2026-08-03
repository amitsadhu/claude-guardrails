#!/usr/bin/env bash
# Claude Guardrails — infra-safety
# Blocks destructive infrastructure commands (terraform, kubectl, cloud CLI).
set -euo pipefail

INPUT="$(cat)"
CMD="$(echo "$INPUT" | jq -r '.tool_input.command // ""')"
[ -z "$CMD" ] && exit 0

REASON=""

# terraform destroy
if echo "$CMD" | grep -qiE 'terraform\s+destroy'; then
  REASON="terraform destroy — destroys all managed infrastructure"
fi

# terraform apply -auto-approve (dangerous in production)
if echo "$CMD" | grep -qiE 'terraform\s+apply\s+.*-auto-approve'; then
  REASON="terraform apply -auto-approve — applies changes without confirmation"
fi

# kubectl delete namespace/deployment/service/pod
if echo "$CMD" | grep -qiE 'kubectl\s+delete\s+(namespace|ns|deployment|deploy|service|svc|statefulset|daemonset|job|cronjob|pv|pvc|secret|configmap)'; then
  REASON="kubectl delete — removes Kubernetes resources"
fi

# aws delete operations
if echo "$CMD" | grep -qiE 'aws\s+\S+\s+delete-'; then
  REASON="AWS CLI delete operation"
fi

# gcloud delete operations
if echo "$CMD" | grep -qiE 'gcloud\s+.*\s+delete\s'; then
  REASON="Google Cloud CLI delete operation"
fi

# docker system prune
if echo "$CMD" | grep -qiE 'docker\s+system\s+prune\s+(-a|--all)'; then
  REASON="docker system prune -a — removes all unused images, containers, volumes"
fi

# docker rm -f / docker rmi -f with wildcards
if echo "$CMD" | grep -qiE 'docker\s+(rm|rmi)\s+.*-f.*\$\('; then
  REASON="Force-remove Docker resources with command substitution"
fi

# railway delete / heroku destroy
if echo "$CMD" | grep -qiE '(railway\s+delete|heroku\s+.*destroy)'; then
  REASON="Platform service destruction"
fi

[ -z "$REASON" ] && exit 0

ALLOWLIST="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/infra-safety.allow"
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
    permissionDecisionReason: ("🛡️ Destructive infrastructure operation detected: " + $r + "\nCommand: " + $c + "\n\n" + $q)
  }
}'
