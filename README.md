# Claude Guardrails

Safety hooks for Claude Code agents. Prevent destructive operations, protect secrets, and enforce policies — without slowing down your workflow.

> *"ESLint for agent safety."*

## Quick Start

```bash
# Install recommended guardrails (60 seconds)
curl -fsSL https://raw.githubusercontent.com/amitsadhu/claude-guardrails/main/install.sh | bash

# Or install specific packs
./install.sh --packs api-safety,git-safety,file-safety
```

## What It Does

Claude Code is powerful — but one wrong `curl -X DELETE` or `git push --force` can ruin your day. Claude Guardrails adds a safety layer that:

- **Catches** destructive API calls (DELETE/PUT/POST to external endpoints) and asks for confirmation
- **Flags** dangerous git operations (force push, reset --hard, branch -D) before execution
- **Protects** sensitive files (.env, credentials, SSH keys) with confirmation prompts
- **Detects** database destructive commands (DROP TABLE, TRUNCATE) and pauses for approval
- **Alerts** on secret/credential leakage in commands
- **Guards** infrastructure operations (terraform destroy, kubectl delete) with explicit approval
- **Covers** the Write/Edit tools too, so secrets can't be overwritten without passing through a shell

All hooks are deterministic (no LLM judgment) — they block or allow based on pattern matching. Fast, reliable, predictable.

## Guardrail Packs

| Pack | What it blocks | Risk level |
|------|---------------|------------|
| **api-safety** | DELETE/PUT/POST/PATCH curl to external APIs | Critical |
| **git-safety** | force push, reset --hard, clean -f, branch -D, checkout . | Critical |
| **file-safety** | rm -rf, find -delete, shred, truncate on protected paths | Critical |
| **db-safety** | DROP TABLE, TRUNCATE, DELETE without WHERE | Critical |
| **secret-guard** | Commands that expose .env, credentials, API keys | High |
| **infra-safety** | terraform destroy, kubectl delete, cloud resource deletion | High |
| **exec-safety** | curl \| bash, eval, sudo, pkexec, obfuscated execution | High |
| **write-safety** | Write/Edit to .env, keys, certs, `.ssh/`, `.aws/`, `.gnupg/` | Critical |

## Installation

### One-liner (recommended profile)

```bash
curl -fsSL https://raw.githubusercontent.com/amitsadhu/claude-guardrails/main/install.sh | bash
```

### Manual install (pick packs)

```bash
git clone https://github.com/amitsadhu/claude-guardrails.git
cd claude-guardrails
./install.sh --packs api-safety,git-safety,file-safety --scope project
```

### Scope options

| Flag | Installs to | Who it affects |
|------|------------|----------------|
| `--scope user` | `~/.claude/settings.json` | All your projects |
| `--scope project` | `.claude/settings.json` | This project (team-wide) |
| `--scope local` | `.claude/settings.local.json` | Just you, this project |

## How It Works

Each guardrail pack is a shell script that runs as a Claude Code [PreToolUse hook](https://docs.anthropic.com/en/docs/claude-code/hooks). Most packs match the `Bash` tool; `write-safety` matches `Write|Edit|MultiEdit`. Each pack declares its own `matcher` in `manifest.json`, and the installer groups packs into one settings block per matcher.

1. The hook receives the tool call as JSON on stdin
2. Extracts `tool_input.command` (or `tool_input.file_path`) with `jq`
3. Pattern-matches against known dangerous operations
4. Returns `permissionDecision: "ask"` to prompt, `"deny"` to block, or exits 0 to allow

```
Claude: "I'll delete the old resource..."
  → curl -X DELETE https://api.example.com/resource/123
  → Hook: 🛡️ Destructive operation detected: DELETE request to external API
  → User sees confirmation prompt: "Do you want to allow this?"
  → User decides: Allow or Deny
```

### Sessions that skip permissions

If Claude Code runs with `--dangerously-skip-permissions` (which is what some
wrappers pass for their "auto"/YOLO toggle — Orca, for one), the permission
system is skipped entirely and an `ask` decision is **silently allowed**. `deny`
is the only decision still enforced there.

Every pack reads `permission_mode` from the hook payload and returns `deny`
instead of `ask` when it is `bypassPermissions`, so guardrails still hold. The
tradeoff is that the operation cannot be approved interactively in such a
session — re-run without the flag if you need to allow it, or add an allowlist
entry.

## Verification

After installing, verify hooks are working:

```bash
./verify.sh
```

This runs test payloads against each installed hook and confirms they block correctly.

## Configuration

### Allowlists

Each pack supports allowlists for known-safe operations:

```bash
# Allow DELETE to specific endpoints
echo "https://api.myapp.com/cache" >> ~/.claude/guardrails/api-safety.allow

# Allow force push to specific branches
echo "feature/*" >> ~/.claude/guardrails/git-safety.allow
```

### Disable a pack temporarily

```bash
./install.sh --disable api-safety
```

## Pack Details

### api-safety

Blocks `curl`, `wget`, `httpie` commands with destructive HTTP methods (DELETE, PUT, POST, PATCH) to external endpoints.

**Allows:**
- GET requests (always)
- Requests to localhost/127.0.0.1/::1
- Requests to allowlisted endpoints

**Blocks:**
- `-X DELETE`, `-X PUT`, `-X POST`, `-X PATCH`
- `--request DELETE/PUT/POST/PATCH`
- Implicit POST (`-d`, `--data`, `--json`, `-F`)

### git-safety

Blocks destructive git operations that can lose work.

**Blocks:**
- `git push --force` / `git push -f` (to main/master)
- `git reset --hard`
- `git checkout .` / `git restore .`
- `git clean -f` / `git clean -fd`
- `git branch -D`
- `git rebase` with `--no-edit`

### file-safety

Blocks commands that delete or overwrite files irreversibly.

**Blocks:**
- `rm -rf /` and `rm -rf ~`
- `rm -rf` on protected directories (.git, node_modules root, etc.)
- `find ... -delete` / `find ... -exec rm`
- `truncate` on non-empty files
- `shred`
- `> /path/to/file` (redirect overwrite on protected files)

### db-safety

Blocks destructive database commands.

**Blocks:**
- `DROP TABLE` / `DROP DATABASE`
- `TRUNCATE TABLE`
- `DELETE FROM` without `WHERE`
- `ALTER TABLE ... DROP`

### secret-guard

Detects commands that might leak secrets.

**Blocks:**
- `cat/echo/print` of `.env`, `.env.*`, `credentials`, `*.pem`, `*.key`
- `curl/wget` that include file upload of sensitive files
- Commands that pipe secrets to external services
- `env` / `printenv` piped to curl/external

### infra-safety

Blocks destructive infrastructure commands.

**Blocks:**
- `terraform destroy`
- `kubectl delete namespace/deployment/service`
- `aws ... delete-*` / `gcloud ... delete`
- `docker system prune -a`

### exec-safety

Blocks risky execution patterns.

**Blocks:**
- `curl ... | bash` / `wget ... | sh`
- `eval` with untrusted input
- `sudo` / `pkexec`
- Base64-encoded command execution

### write-safety

The other packs match the `Bash` tool only, so `Write`, `Edit`, and `MultiEdit`
reach the filesystem without passing through any of them — an agent can
overwrite `.env` directly even with `secret-guard` installed. This pack closes
that path by matching on `tool_input.file_path`.

**Blocks:**
- `.env`, `.env.*`, `*.env`
- `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.keystore`
- `.netrc`, `.npmrc`, `.htpasswd`
- Any filename containing `credential`
- Anything under `.ssh/`, `.aws/`, `.gnupg/`, `.config/gcloud/`

**Allows:**
- Templates: `*.example`, `*.sample`, `*.template`, `*.dist`
- Everything else, including `package.json` / `Dockerfile` / `Makefile` — these
  are edited constantly and live in version control, so prompting on them is
  noise rather than safety

## Contributing

We welcome new guardrail packs! See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a pack.

Each pack needs:
1. `hook.sh` — the hook script
2. `manifest.json` — metadata (events, matchers, description)
3. `tests/` — test payloads (both block and allow cases)
4. `README.md` — what it does and how to configure

## License

MIT
