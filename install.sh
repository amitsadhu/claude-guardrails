#!/usr/bin/env bash
# Claude Guardrails — Installer
# Installs safety hooks into Claude Code settings.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOPE="local"
PACKS="api-safety,git-safety,file-safety,db-safety,secret-guard,infra-safety,exec-safety,write-safety"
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
# "matcher<TAB>command" — packs no longer all share one matcher, and a matcher
# may itself contain "|" (e.g. "Write|Edit|MultiEdit"), so tab is the separator.
ENTRIES=()
TAB="$(printf '\t')"

for pack in "${PACK_LIST[@]}"; do
  pack="$(echo "$pack" | xargs)" # trim whitespace
  HOOK_SRC="$SCRIPT_DIR/packs/$pack/hook.sh"

  if [ ! -f "$HOOK_SRC" ]; then
    echo "   ⚠️  Pack not found: $pack (skipping)"
    continue
  fi

  # A pack declares which tools it guards; Bash is the default.
  MANIFEST="$SCRIPT_DIR/packs/$pack/manifest.json"
  MATCHER="Bash"
  [ -f "$MANIFEST" ] && MATCHER="$(jq -r '.matcher // "Bash"' "$MANIFEST")"

  cp "$HOOK_SRC" "$HOOKS_DIR/$pack.sh"
  chmod +x "$HOOKS_DIR/$pack.sh"
  ENTRIES+=("$MATCHER$TAB$HOOKS_DIR/$pack.sh")
  echo "   ✅ Installed: $pack ($MATCHER)"
done

echo ""

if [ "${#ENTRIES[@]}" -eq 0 ]; then
  echo "   ⚠️  No packs installed — nothing to write."
  exit 1
fi

# Read existing settings
if [ -f "$SETTINGS_FILE" ]; then
  EXISTING="$(cat "$SETTINGS_FILE")"
else
  EXISTING="{}"
fi

# Build one settings block per distinct matcher
BLOCKS="[]"
while IFS= read -r matcher; do
  [ -z "$matcher" ] && continue
  HOOK_ENTRIES="[]"
  for entry in "${ENTRIES[@]}"; do
    [ "${entry%%$TAB*}" = "$matcher" ] || continue
    HOOK_ENTRIES="$(echo "$HOOK_ENTRIES" | jq --arg c "${entry#*$TAB}" \
      '. + [{type:"command",command:$c,statusMessage:"🛡️ Checking guardrails..."}]')"
  done
  BLOCKS="$(echo "$BLOCKS" | jq --arg m "$matcher" --argjson h "$HOOK_ENTRIES" \
    '. + [{matcher:$m,hooks:$h}]')"
done <<< "$(printf '%s\n' "${ENTRIES[@]}" | cut -d"$TAB" -f1 | awk '!seen[$0]++')"

# Merge into settings (preserve existing hooks)
NEW_SETTINGS="$(echo "$EXISTING" | jq --argjson hooks "$BLOCKS" '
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
