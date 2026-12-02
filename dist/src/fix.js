"use strict";
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || (function () {
    var ownKeys = function(o) {
        ownKeys = Object.getOwnPropertyNames || function (o) {
            var ar = [];
            for (var k in o) if (Object.prototype.hasOwnProperty.call(o, k)) ar[ar.length] = k;
            return ar;
        };
        return ownKeys(o);
    };
    return function (mod) {
        if (mod && mod.__esModule) return mod;
        var result = {};
        if (mod != null) for (var k = ownKeys(mod), i = 0; i < k.length; i++) if (k[i] !== "default") __createBinding(result, mod, k[i]);
        __setModuleDefault(result, mod);
        return result;
    };
})();
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildHardened = buildHardened;
exports.writeHardened = writeHardened;
const fs = __importStar(require("node:fs"));
const path = __importStar(require("node:path"));
const sensitive_1 = require("./sensitive");
const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
function detectTestCommand(root) {
    try {
        const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
        if (isObj(pkg) && isObj(pkg.scripts) && typeof pkg.scripts.test === 'string') {
            return { cmd: 'npm test --silent', detected: true };
        }
    }
    catch {
        /* no package.json */
    }
    return { cmd: 'npm test', detected: false };
}
/**
 * Derive a hardened settings object from the project's .claude/settings.json.
 * Pure aside from reading package.json; never modifies existing files.
 */
function buildHardened(scan) {
    const changes = [];
    const base = scan.settings.find((s) => s.scope === 'project');
    const out = base ? JSON.parse(JSON.stringify(base.data)) : {};
    const ids = new Set(scan.findings.map((f) => f.id));
    const perms = isObj(out.permissions) ? out.permissions : {};
    out.permissions = perms;
    const denyList = Array.isArray(perms.deny) ? perms.deny.filter((x) => typeof x === 'string') : [];
    let allowList = Array.isArray(perms.allow) ? perms.allow.filter((x) => typeof x === 'string') : [];
    // deny rules for uncovered categories
    for (const c of sensitive_1.CATEGORIES) {
        if (scan.coverage[c.id])
            continue;
        const added = c.deny.filter((r) => !denyList.includes(r));
        denyList.push(...added);
        if (added.length)
            changes.push(`permissions.deny += ${added.length} rule(s) for ${c.label}`);
    }
    perms.deny = denyList;
    // strip over-broad Bash allows
    const dropIds = ['BASH-WILDCARD', 'BASH-SHELL-ALLOW', 'BASH-RISKY-ALLOW'];
    if (dropIds.some((i) => ids.has(i))) {
        const shellEq = /^(sudo|sh|bash|zsh|eval|exec|env|xargs|python3?|node|perl|ruby|deno|bun|npx|rm|curl|wget|ssh|scp|nc|ncat|chmod|chown|dd|git push|docker|kubectl)\b/;
        const before = allowList.length;
        allowList = allowList.filter((r) => {
            const p = (0, sensitive_1.parseRule)(r);
            if (!p || p.tool !== 'Bash')
                return true;
            const spec = (p.spec ?? '').trim();
            if (spec === '' || /^(\*{1,2}|:\*|\*:\*|\*\s*\*)$/.test(spec))
                return false;
            return !(/(:\*|\s\*|\*)$/.test(spec) && shellEq.test(spec));
        });
        if (allowList.length !== before)
            changes.push(`permissions.allow -= ${before - allowList.length} over-broad Bash rule(s)`);
    }
    if (allowList.length || Array.isArray(perms.allow))
        perms.allow = allowList;
    // hooks
    const hooks = isObj(out.hooks) ? out.hooks : {};
    out.hooks = hooks;
    if (out.disableAllHooks === true) {
        delete out.disableAllHooks;
        changes.push('disableAllHooks removed');
    }
    if (ids.has('MODE-UNGATED')) {
        const pre = Array.isArray(hooks.PreToolUse) ? hooks.PreToolUse : [];
        pre.push({ matcher: sensitive_1.GATE_MATCHER, hooks: [{ type: 'command', command: sensitive_1.GATE_COMMAND }] });
        hooks.PreToolUse = pre;
        changes.push(`hooks.PreToolUse += deterministic gate (${sensitive_1.GATE_MATCHER})`);
    }
    if (ids.has('STOP-GATE')) {
        const t = detectTestCommand(scan.root);
        const stop = Array.isArray(hooks.Stop) ? hooks.Stop : [];
        stop.push({ hooks: [{ type: 'command', command: `npx --no-install claude-audit gate --stop -- ${t.cmd}` }] });
        hooks.Stop = stop;
        changes.push(`hooks.Stop += verification gate running "${t.cmd}"${t.detected ? '' : ' (no package.json test script found; edit this command)'}`);
    }
    if (Object.keys(hooks).length === 0)
        delete out.hooks;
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
    const ordered = { permissions: perms };
    for (const [k, v] of Object.entries(out))
        if (k !== 'permissions')
            ordered[k] = v;
    return { settings: ordered, changes };
}
/** Writes only .claude/settings.hardened.json; refuses to overwrite unless force. */
function writeHardened(root, h, force) {
    const dir = path.join(root, '.claude');
    const target = path.join(dir, 'settings.hardened.json');
    if (fs.existsSync(target) && !force) {
        return { path: target, written: false, reason: 'already exists (use --force to overwrite)' };
    }
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(target, JSON.stringify(h.settings, null, 2) + '\n', 'utf8');
    return { path: target, written: true };
}
