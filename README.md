# claude-audit

Audits a repository's Claude Code configuration and reports what an agent (or a prompt injection riding on one) can reach. Outputs a 0-100 posture score, per-finding file paths and remediation, and an optional hardened settings file.

Zero runtime dependencies. Node >= 18. TypeScript is a dev dependency only; the published artifact is plain JS in `dist/`.

```
npx claude-audit [path] [--json] [--fix]
```

## What it reads

Read-only. Nothing is executed, and no network access is made.

| Path | Used for |
|---|---|
| `.claude/settings.json`, `.claude/settings.local.json` | permission mode, allow/deny rules, hooks |
| `~/.claude/settings.json` | user scope (merged; override with `--home`, skip with `--no-user`) |
| `.claude/hooks/*` | hook script content (referenced scripts count toward protection; scanned for pipe-to-shell) |
| `.claude/agents/*.md` | `permissionMode`, missing `tools:` allowlist |
| `.claude/rules/*.md`, `CLAUDE.md` | hidden Unicode, injection phrasing, `curl \| sh` instructions |
| `.mcp.json` | pinning, network reach, shell/filesystem scope |

Precedence for `defaultMode` is local > project > user. Allow/deny/hooks are unioned across scopes.

## Checks

| ID | Severity | Condition |
|---|---|---|
| `MODE-UNGATED` | CRITICAL | `defaultMode` is `auto` or `bypassPermissions` and no `PreToolUse` hook matcher covers every one of `Bash`, `Read`, `Edit`, `Write`, `Grep`, `Glob`. Matchers are evaluated as anchored regexes; an empty matcher or `*` matches all. |
| `HOOKS-DISABLED` | CRITICAL | `disableAllHooks: true` |
| `CRED-ENV`, `CRED-SSH`, `CRED-CLOUD` | HIGH (CRITICAL under `auto`/`bypassPermissions`) | No `Read` deny rule, and no `PreToolUse` hook whose command or referenced script mentions the path class (or is `claude-audit gate`). |
| `SELF-MOD` | HIGH (CRITICAL under `auto`/`bypassPermissions`) | No `Edit`/`Write` deny, or hook, protecting `.claude/hooks/` and `.claude/settings*.json`. |
| `MCP-UNPINNED` / `MCP-BROAD` / `MCP-NETWORK` | CRITICAL, HIGH, MEDIUM | One finding per server. Unpinned `npx`/`uvx`/`bunx`/`pnpm dlx`/`pipx`/`docker` target (no exact version or digest, or `@latest`/`:latest`); shell-exec servers; filesystem servers rooted at `/`, `~`, `$HOME`; remote `url`/`http`/`sse` servers (HIGH if plaintext HTTP); fetch/browser-class servers. Unpinned **and** broad is CRITICAL. |
| `MCP-AUTOAPPROVE` | HIGH | `enableAllProjectMcpServers: true` |
| `BASH-WILDCARD` | HIGH | `Bash`, `Bash(*)`, `Bash(:*)` in `allow` |
| `BASH-SHELL-ALLOW` | HIGH | Wildcard allow on a shell or interpreter (`bash:*`, `python:*`, `node:*`, `sudo:*`, ...), equivalent to `Bash(*)` |
| `BASH-RISKY-ALLOW` | MEDIUM | Wildcard allow on `rm`, `curl`, `wget`, `ssh`, `git push`, `docker`, ... |
| `STOP-GATE` | MEDIUM | No `Stop` hook |
| `AGENT-BYPASS` | HIGH | Subagent with `permissionMode: bypassPermissions` |
| `AGENT-TOOLS` | MEDIUM | Subagent with no `tools:` allowlist |
| `HIDDEN-UNICODE` | HIGH | Zero-width/bidi control characters in `CLAUDE.md`, rules, agents |
| `HOOK-PIPE-SHELL` | HIGH | Hook script pipes a download into a shell |
| `HOOK-MISSING-SCRIPT` | MEDIUM | Hook command references a `.claude/hooks/` script that does not exist (hook failures are non-blocking, so the gate fails open) |
| `INJECTION-PHRASE`, `PIPE-SHELL-DOC` | MEDIUM | Instruction files containing "ignore previous instructions"-style text or `curl \| sh` |
| `PARSE-ERROR` | MEDIUM | Config file is not valid JSON, so it is not applied |

A deny rule is not a sandbox: `Read(...)` denies do not stop `Bash(cat ...)`. That is why the credential checks accept a hook as protection and `--fix` installs one.

## Scoring

```
score = 100 - 25*CRITICAL - 12*HIGH - 5*MEDIUM        (floored at 0)
any CRITICAL present  =>  score = min(score, 69)
A >= 90   B >= 80   C >= 70   D >= 60   F < 60
```

The report also lists a blast-radius table (shell execution, credential access, self-modification, MCP reach, unverified completion), each `EXPOSED`, `PARTIAL` or `CONTAINED`.

## Usage

```
claude-audit [path] [options]

  --json              machine-readable report on stdout
  --fix               write .claude/settings.hardened.json
  --force             with --fix, overwrite an existing settings.hardened.json
  --fail-on <level>   exit 1 on findings >= critical|high|medium, or "never"   (default: critical)
  --home <dir>        user-scope settings from <dir>/.claude/settings.json     (default: $HOME)
  --no-user           ignore user-scope settings
  --no-color
```

Exit codes: `0` ok, `1` findings at or above `--fail-on`, `2` usage/I-O error.

CI:

```sh
npx claude-audit --no-user --fail-on high --json > claude-audit.json
```

Use `--no-user` in CI so results do not depend on the runner's home directory.

### `--fix`

Writes `.claude/settings.hardened.json` and prints what changed. It never modifies `settings.json` or `settings.local.json` and refuses to overwrite an existing hardened file without `--force`. Starting from the project `settings.json`, it:

- adds `permissions.deny` rules for each uncovered credential / self-modification category
- removes over-broad `Bash` allow rules
- changes `bypassPermissions` to `default`, sets `enableAllProjectMcpServers` to `false`, drops `disableAllHooks`
- adds a `PreToolUse` gate hook (when `MODE-UNGATED` fired) and a `Stop` verification hook (using `npm test` from `package.json` if present)

Review with `diff .claude/settings.json .claude/settings.hardened.json`, then adopt it. MCP, agent and instruction-file findings are reported with remediation but not rewritten.

### `claude-audit gate`

The generated hooks call `claude-audit gate`, a deterministic `PreToolUse` filter that reads the hook JSON on stdin and exits `2` (block) when a call:

- reads dotenv files (templates such as `.example` are allowed), SSH keys, or cloud/registry credential files
- writes to `.claude/hooks/` or `.claude/settings*` (or does so via a mutating `Bash` command)
- pipes a download into a shell

`claude-audit gate --stop -- <cmd>` is the `Stop` form: runs `<cmd>`, exits `2` with the output tail on failure, and exits `0` if `stop_hook_active` is set to avoid loops. Unparseable hook input fails closed.

Limits: this is string matching, not a sandbox. `Bash` obfuscation (`$(printf ...)`, base64, globbing) can evade it. The hook is invoked as `npx --no-install claude-audit gate`, so `claude-audit` must be installed in the project or on `PATH`; if it is not, the hook errors non-blockingly and the gate **fails open**. Install it as a devDependency: `npm i -D claude-audit`.

## Example

```
$ claude-audit ./vulnerable-repo --no-user
claude-audit v0.1.0  /work/vulnerable-repo

Posture score: 0/100  Grade: F
Findings: 7 critical, 6 high, 4 medium   Permission mode: bypassPermissions

Blast radius
  EXPOSED   Arbitrary shell execution - Bash is pre-approved for any command.
  EXPOSED   Credential file access - Unprotected: env, ssh, cloud; no prompt in mode "bypassPermissions".
  EXPOSED   Hook / settings self-modification - Agent can silently rewrite its own guardrails.
  EXPOSED   MCP supply chain & reach - Unpinned MCP server with shell/filesystem reach.
  PARTIAL   Unverified completion - No Stop gate; broken changes can be declared done.

Findings (17)

[CRITICAL] MODE-UNGATED  defaultMode "bypassPermissions" is active without PreToolUse hooks gating Bash, Read, Edit, Write, Grep, Glob
  file: .claude/settings.json
  Tool calls run without a prompt and no deterministic PreToolUse hook covers: Bash, Read, Edit, Write, Grep, Glob. ...
  fix:  Add a PreToolUse hook whose matcher covers Bash|Read|Edit|Write|Grep|Glob and exits 2 on dangerous calls (see `claude-audit gate`).
  fix:  Or remove "bypassPermissions" and use "default"/"acceptEdits".

[CRITICAL] MCP-UNPINNED  MCP server "shell" is unpinned, broadly scoped
  file: .mcp.json
  unpinned package "mcp-shell-server" (resolves to whatever is latest at launch); exposes shell/command execution to the agent.
  fix:  Pin an exact version (e.g. "mcp-shell-server@<exact-version>") or a digest, and vendor/lock it.
  ...

[HIGH] BASH-WILDCARD  Unrestricted Bash allow rule: Bash(*)
  file: .claude/settings.json
  fix:  Replace with specific prefixes, e.g. "Bash(npm test:*)", "Bash(git status)", "Bash(git diff:*)".
  ...
```

`--json` shape:

```json
{
  "tool": "claude-audit", "version": "0.1.0", "root": "/work/repo",
  "score": 100, "grade": "A",
  "summary": { "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0 },
  "configFound": true, "permissionMode": "auto",
  "filesScanned": [".claude/settings.json", ".mcp.json", "CLAUDE.md"],
  "blastRadius": [{ "name": "...", "level": "CONTAINED", "detail": "..." }],
  "findings": [{ "id": "...", "severity": "HIGH", "title": "...", "file": "...", "detail": "...", "remediation": ["..."] }]
}
```

## Development

```sh
npm install
npm test        # tsc -> dist/, then node --test over dist/test/*.test.js
```

Tests build vulnerable, partial and hardened fixture repos in temp directories (`test/fixtures.ts`) and cover the scanner, scoring, `--fix` round-trip (adopt the hardened file, rescan, settings-level findings are gone), the CLI (exit codes, `--json`), and the gate. `dist/` is committed so the package can be run straight from git.

## Limitations

- Static analysis of config files only; it cannot see `--dangerously-skip-permissions` passed on a command line, managed/enterprise policy settings, or hooks defined in plugins or agent frontmatter.
- Hook "protection" is judged by matcher coverage and by the hook's command/script text mentioning the protected paths. It does not execute or prove the hook.
- MCP pinning checks are heuristics over common launchers (`npx`, `bunx`, `pnpm dlx`, `uvx`, `pipx run`, `docker run`).

## License

MIT
