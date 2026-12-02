import * as fs from 'node:fs';
import * as path from 'node:path';
import { ScanResult } from './types';
import { CATEGORIES, GATE_COMMAND, GATE_MATCHER, parseRule } from './sensitive';

export interface Hardened {
  settings: Record<string, unknown>;
  changes: string[];
}

const isObj = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

function detectTestCommand(root: string): { cmd: string; detected: boolean } {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
    if (isObj(pkg) && isObj(pkg.scripts) && typeof pkg.scripts.test === 'string') {
      return { cmd: 'npm test --silent', detected: true };
    }
  } catch {
    /* no package.json */
  }
  return { cmd: 'npm test', detected: false };
}

/**
 * Derive a hardened settings object from the project's .claude/settings.json.
 * Pure aside from reading package.json; never modifies existing files.
 */
export function buildHardened(scan: ScanResult): Hardened {
  const changes: string[] = [];
  const base = scan.settings.find((s) => s.scope === 'project');
  const out: Record<string, unknown> = base ? JSON.parse(JSON.stringify(base.data)) : {};
  const ids = new Set(scan.findings.map((f) => f.id));

  const perms: Record<string, unknown> = isObj(out.permissions) ? out.permissions : {};
  out.permissions = perms;
  const denyList: string[] = Array.isArray(perms.deny) ? perms.deny.filter((x): x is string => typeof x === 'string') : [];
  let allowList: string[] = Array.isArray(perms.allow) ? perms.allow.filter((x): x is string => typeof x === 'string') : [];

  // deny rules for uncovered categories
  for (const c of CATEGORIES) {
    if (scan.coverage[c.id]) continue;
    const added = c.deny.filter((r) => !denyList.includes(r));
    denyList.push(...added);
    if (added.length) changes.push(`permissions.deny += ${added.length} rule(s) for ${c.label}`);
  }
  perms.deny = denyList;

  // strip over-broad Bash allows
  const dropIds = ['BASH-WILDCARD', 'BASH-SHELL-ALLOW', 'BASH-RISKY-ALLOW'];
  if (dropIds.some((i) => ids.has(i))) {
    const shellEq = /^(sudo|sh|bash|zsh|eval|exec|env|xargs|python3?|node|perl|ruby|deno|bun|npx|rm|curl|wget|ssh|scp|nc|ncat|chmod|chown|dd|git push|docker|kubectl)\b/;
    const before = allowList.length;
    allowList = allowList.filter((r) => {
      const p = parseRule(r);
      if (!p || p.tool !== 'Bash') return true;
      const spec = (p.spec ?? '').trim();
      if (spec === '' || /^(\*{1,2}|:\*|\*:\*|\*\s*\*)$/.test(spec)) return false;
      return !(/(:\*|\s\*|\*)$/.test(spec) && shellEq.test(spec));
    });
    if (allowList.length !== before) changes.push(`permissions.allow -= ${before - allowList.length} over-broad Bash rule(s)`);
  }
  if (allowList.length || Array.isArray(perms.allow)) perms.allow = allowList;

  // hooks
  const hooks: Record<string, unknown> = isObj(out.hooks) ? out.hooks : {};
  out.hooks = hooks;
  if (out.disableAllHooks === true) {
    delete out.disableAllHooks;
    changes.push('disableAllHooks removed');
  }
  if (ids.has('MODE-UNGATED')) {
    const pre = Array.isArray(hooks.PreToolUse) ? (hooks.PreToolUse as unknown[]) : [];
    pre.push({ matcher: GATE_MATCHER, hooks: [{ type: 'command', command: GATE_COMMAND }] });
    hooks.PreToolUse = pre;
    changes.push(`hooks.PreToolUse += deterministic gate (${GATE_MATCHER})`);
  }
  if (ids.has('STOP-GATE')) {
    const t = detectTestCommand(scan.root);
    const stop = Array.isArray(hooks.Stop) ? (hooks.Stop as unknown[]) : [];
    stop.push({ hooks: [{ type: 'command', command: `npx --no-install claude-audit gate --stop -- ${t.cmd}` }] });
    hooks.Stop = stop;
    changes.push(`hooks.Stop += verification gate running "${t.cmd}"${t.detected ? '' : ' (no package.json test script found; edit this command)'}`);
  }
  if (Object.keys(hooks).length === 0) delete out.hooks;

  // permission mode
  if (scan.mode.value === 'bypassPermissions' && scan.mode.file === base?.file) {
    perms.defaultMode = 'default';
    changes.push('permissions.defaultMode: bypassPermissions -> default');
  }
  if (out.enableAllProjectMcpServers === true) {
    out.enableAllProjectMcpServers = false;
    changes.push('enableAllProjectMcpServers: true -> false');
  }

  // Stable key order: permissions first.
  const ordered: Record<string, unknown> = { permissions: perms };
  for (const [k, v] of Object.entries(out)) if (k !== 'permissions') ordered[k] = v;
  return { settings: ordered, changes };
}

export interface WriteResult {
  path: string;
  written: boolean;
  reason?: string;
}

/** Writes only .claude/settings.hardened.json; refuses to overwrite unless force. */
export function writeHardened(root: string, h: Hardened, force: boolean): WriteResult {
  const dir = path.join(root, '.claude');
  const target = path.join(dir, 'settings.hardened.json');
  if (fs.existsSync(target) && !force) {
    return { path: target, written: false, reason: 'already exists (use --force to overwrite)' };
  }
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(target, JSON.stringify(h.settings, null, 2) + '\n', 'utf8');
  return { path: target, written: true };
}
