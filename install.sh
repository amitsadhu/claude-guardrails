#!/usr/bin/env bash
# Claude Guardrails — Installer
# Installs safety hooks into Claude Code settings.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE="local"
PACKS="api-safety,git-safety,file-safety,db-safety,secret-guard,infra-safety,exec-safety"
ACTION="install"

# Parse arguments
while [[ $# -gt 0 ]]; do
  case $1 in
    --scope) SCOPE="$2"; shift 2 ;;
    --packs) PACKS="$2"; shift 2 ;;
    --disable) ACTION="disable"; PACKS="$2"; shift 2 ;;
    --help|-h) echo "Usage: $0 [--scope user|project|local] [--packs pack1,pack2,...] [--disable pack1,pack2,...]"; exit 0 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

# Determine settings file
case "$SCOPE" in
  user) SETTINGS_FILE="$HOME/.claude/settings.json" ;;
  project) SETTINGS_FILE=".claude/settings.json" ;;
  local) SETTINGS_FILE=".claude/settings.local.json" ;;
  *) echo "Invalid scope: $SCOPE (use user, project, or local)"; exit 1 ;;
esac

# Ensure directories exist
mkdir -p "$(dirname "$SETTINGS_FILE")"
mkdir -p "${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}"

# Install hook scripts
HOOKS_DIR="${CLAUDE_GUARDRAILS_DIR:-$HOME/.claude/guardrails}/hooks"
mkdir -p "$HOOKS_DIR"

echo "🛡️  Claude Guardrails Installer"
echo "   Scope: $SCOPE ($SETTINGS_FILE)"
echo "   Packs: $PACKS"
echo ""

# Copy hook scripts
IFS=',' read -ra PACK_LIST <<< "$PACKS"
COMMANDS=()

for pack in "${PACK_LIST[@]}"; do
  pack="$(echo "$pack" | xargs)" # trim whitespace
  HOOK_SRC="$SCRIPT_DIR/packs/$pack/hook.sh"

  if [ ! -f "$HOOK_SRC" ]; then
    echo "   ⚠️  Pack not found: $pack (skipping)"
    continue
  fi

  cp "$HOOK_SRC" "$HOOKS_DIR/$pack.sh"
  chmod +x "$HOOKS_DIR/$pack.sh"
  COMMANDS+=("$HOOKS_DIR/$pack.sh")
  echo "   ✅ Installed: $pack"
done

echo ""

# Read existing settings
if [ -f "$SETTINGS_FILE" ]; then
  EXISTING="$(cat "$SETTINGS_FILE")"
else
  EXISTING="{}"
fi

# Build hooks JSON
HOOK_ENTRIES=""
for cmd in "${COMMANDS[@]}"; do
  [ -n "$HOOK_ENTRIES" ] && HOOK_ENTRIES="$HOOK_ENTRIES,"
  HOOK_ENTRIES="$HOOK_ENTRIES{\"type\":\"command\",\"command\":\"$cmd\",\"statusMessage\":\"🛡️ Checking guardrails...\"}"
done

# Merge into settings (preserve existing hooks)
NEW_SETTINGS="$(echo "$EXISTING" | jq --argjson hooks "[{\"matcher\":\"Bash\",\"hooks\":[$HOOK_ENTRIES]}]" '
  .hooks.PreToolUse = (
    (.hooks.PreToolUse // [])
    | [.[] | select(.hooks[0].command | test("guardrails") | not)]
  ) + $hooks
')"

echo "$NEW_SETTINGS" > "$SETTINGS_FILE"

echo "   📝 Updated: $SETTINGS_FILE"
echo ""
echo "🎉 Claude Guardrails installed!"
echo "   Run ./verify.sh to test the hooks."
echo "   Run /hooks in Claude Code to see active hooks."
