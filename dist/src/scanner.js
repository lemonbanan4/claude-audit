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
exports.scan = scan;
const fs = __importStar(require("node:fs"));
const os = __importStar(require("node:os"));
const path = __importStar(require("node:path"));
const sensitive_1 = require("./sensitive");
const MAX_BYTES = 1024 * 1024;
const MODE_RISKY = new Set(['bypassPermissions', 'auto']);
const SEV_ORDER = { CRITICAL: 3, HIGH: 2, MEDIUM: 1 };
// ---------- small helpers ----------
function readText(abs) {
    try {
        const st = fs.lstatSync(abs);
        if (!st.isFile() || st.size > MAX_BYTES)
            return null;
        return fs.readFileSync(abs, 'utf8');
    }
    catch {
        return null;
    }
}
function listFiles(dir, ext) {
    try {
        return fs
            .readdirSync(dir, { withFileTypes: true })
            .filter((e) => e.isFile() && (!ext || e.name.endsWith(ext)))
            .map((e) => path.join(dir, e.name))
            .sort();
    }
    catch {
        return [];
    }
}
const isObj = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
const strArr = (v) => Array.isArray(v) ? v.filter((x) => typeof x === 'string') : [];
const maxSev = (a, b) => (SEV_ORDER[a] >= SEV_ORDER[b] ? a : b);
// ---------- scanner ----------
function scan(opts) {
    const root = path.resolve(opts.root);
    const home = opts.home === undefined ? os.homedir() : opts.home;
    const findings = [];
    const scannedFiles = [];
    const disp = (abs) => {
        const rel = path.relative(root, abs);
        if (!rel.startsWith('..') && !path.isAbsolute(rel))
            return rel.split(path.sep).join('/');
        if (home) {
            const h = path.relative(home, abs);
            if (!h.startsWith('..') && !path.isAbsolute(h))
                return '~/' + h.split(path.sep).join('/');
        }
        return abs;
    };
    const add = (f) => {
        findings.push(f);
    };
    const readJson = (abs) => {
        const text = readText(abs);
        if (text === null)
            return null;
        scannedFiles.push(disp(abs));
        try {
            const v = JSON.parse(text);
            if (!isObj(v))
                throw new Error('top-level value is not an object');
            return v;
        }
        catch (e) {
            add({
                id: 'PARSE-ERROR',
                severity: 'MEDIUM',
                title: 'Configuration file is not valid JSON',
                file: disp(abs),
                detail: `Claude Code cannot apply this file, so any protections in it silently do not exist: ${e.message}`,
                remediation: ['Fix the JSON syntax (no comments or trailing commas).'],
            });
            return null;
        }
    };
    // --- settings (user < project < local precedence) ---
    const settings = [];
    const candidates = [];
    if (home)
        candidates.push([path.join(home, '.claude', 'settings.json'), 'user']);
    candidates.push([path.join(root, '.claude', 'settings.json'), 'project']);
    candidates.push([path.join(root, '.claude', 'settings.local.json'), 'local']);
    for (const [abs, scope] of candidates) {
        const data = readJson(abs);
        if (data)
            settings.push({ file: disp(abs), abs, scope, data });
    }
    const projectSettingsPath = '.claude/settings.json';
    const allow = [];
    const deny = [];
    const hooks = [];
    let mode = { value: null, file: null };
    let disableAllHooks = null;
    let autoApproveMcp = null;
    const resolveScript = (cmd) => {
        const out = [];
        for (const raw of cmd.split(/\s+/)) {
            const tok = raw.replace(/["']/g, '').replace(/[|;&)]+$/, '');
            if (!tok.includes('.claude/hooks/'))
                continue;
            let m;
            if ((m = /^(?:\$CLAUDE_PROJECT_DIR|\$\{CLAUDE_PROJECT_DIR\})\/?(.*)$/.exec(tok)))
                out.push(path.resolve(root, m[1]));
            else if ((m = /^(?:~|\$HOME|\$\{HOME\})\/(.*)$/.exec(tok)))
                out.push(path.join(os.homedir(), m[1]));
            else if (path.isAbsolute(tok))
                out.push(path.normalize(tok));
            else
                out.push(path.resolve(root, tok));
        }
        return out;
    };
    for (const doc of settings) {
        const d = doc.data;
        const perms = isObj(d.permissions) ? d.permissions : {};
        for (const r of strArr(perms.allow))
            allow.push({ rule: r, file: doc.file });
        deny.push(...strArr(perms.deny));
        if (typeof perms.defaultMode === 'string')
            mode = { value: perms.defaultMode, file: doc.file };
        if (d.disableAllHooks === true)
            disableAllHooks = doc.file;
        if (d.enableAllProjectMcpServers === true)
            autoApproveMcp = doc.file;
        if (isObj(d.hooks)) {
            for (const [event, groups] of Object.entries(d.hooks)) {
                if (!Array.isArray(groups))
                    continue;
                for (const g of groups) {
                    if (!isObj(g) || !Array.isArray(g.hooks))
                        continue;
                    const matcher = typeof g.matcher === 'string' ? g.matcher : undefined;
                    for (const h of g.hooks) {
                        if (!isObj(h) || typeof h.command !== 'string')
                            continue;
                        let corpus = h.command;
                        for (const script of resolveScript(h.command)) {
                            const t = readText(script);
                            if (t === null) {
                                add({
                                    id: 'HOOK-MISSING-SCRIPT',
                                    severity: 'MEDIUM',
                                    title: `${event} hook references a script that does not exist`,
                                    file: doc.file,
                                    detail: `${disp(script)} is referenced by "${h.command}" but is missing. A hook that fails to run is non-blocking, so the gate fails open.`,
                                    remediation: [`Create ${disp(script)} or remove the hook entry.`],
                                });
                            }
                            else
                                corpus += '\n' + t;
                        }
                        hooks.push({ event, matcher, command: h.command, file: doc.file, corpus });
                    }
                }
            }
        }
    }
    const modeRisky = mode.value !== null && MODE_RISKY.has(mode.value);
    const preHooks = hooks.filter((h) => h.event === 'PreToolUse');
    const gatedTools = {};
    for (const t of sensitive_1.CORE_TOOLS)
        gatedTools[t] = preHooks.some((h) => (0, sensitive_1.matcherCovers)(h.matcher, t));
    const ungated = sensitive_1.CORE_TOOLS.filter((t) => !gatedTools[t]);
    const hasConfigDir = fs.existsSync(path.join(root, '.claude'));
    // --- (a) risky mode without deterministic gates ---
    if (modeRisky && ungated.length > 0) {
        add({
            id: 'MODE-UNGATED',
            severity: 'CRITICAL',
            title: `defaultMode "${mode.value}" is active without PreToolUse hooks gating ${ungated.join(', ')}`,
            file: mode.file ?? projectSettingsPath,
            detail: `Tool calls run without a prompt and no deterministic PreToolUse hook covers: ${ungated.join(', ')}. ` +
                'Prompt injection from any file, web page or MCP result can reach these tools unchecked.',
            remediation: [
                `Add a PreToolUse hook whose matcher covers ${sensitive_1.CORE_TOOLS.join('|')} and exits 2 on dangerous calls (see \`claude-audit gate\`).`,
                mode.value === 'bypassPermissions'
                    ? 'Or remove "bypassPermissions" and use "default"/"acceptEdits".'
                    : 'Or switch defaultMode back to "default"/"acceptEdits".',
            ],
        });
    }
    if (disableAllHooks) {
        add({
            id: 'HOOKS-DISABLED',
            severity: 'CRITICAL',
            title: '"disableAllHooks" is true, so every hook-based gate is inert',
            file: disableAllHooks,
            detail: 'No PreToolUse or Stop hook will run, including any listed in this repository.',
            remediation: ['Remove "disableAllHooks" or set it to false.'],
        });
    }
    // --- (b) credential / self-modification protection ---
    const hookProtects = (c) => preHooks.some((h) => {
        const text = h.corpus.toLowerCase();
        if (!c.tools.some((t) => (0, sensitive_1.matcherCovers)(h.matcher, t)))
            return false;
        return text.includes('claude-audit gate') || c.fragments.some((f) => text.includes(f.toLowerCase()));
    });
    const denyProtects = (c) => deny.some((r) => {
        const p = (0, sensitive_1.parseRule)(r);
        if (!p || !(c.tools.includes(p.tool) || p.tool === '*'))
            return false;
        if (p.spec === undefined || /^\*{1,2}$/.test(p.spec))
            return true;
        const s = p.spec.toLowerCase();
        return c.fragments.some((f) => s.includes(f.toLowerCase()));
    });
    const coverage = {};
    for (const c of sensitive_1.CATEGORIES) {
        const covered = denyProtects(c) || (!disableAllHooks && hookProtects(c));
        coverage[c.id] = covered;
        if (covered)
            continue;
        const sev = modeRisky ? 'CRITICAL' : 'HIGH';
        const ex = c.deny.slice(0, 3).map((r) => `"${r}"`).join(', ');
        add({
            id: c.id === 'selfMod' ? 'SELF-MOD' : `CRED-${c.id.toUpperCase()}`,
            severity: sev,
            title: c.id === 'selfMod'
                ? 'Nothing prevents the agent from rewriting its own hooks and settings'
                : `No deny rule or hook protects ${c.label}`,
            file: projectSettingsPath,
            detail: c.id === 'selfMod'
                ? 'An injected agent can edit .claude/hooks/* or .claude/settings*.json to remove every other control.' +
                    (modeRisky ? ` Permission mode "${mode.value}" removes the confirmation prompt that would otherwise catch this.` : '')
                : `Reads of ${c.label} are neither denied in permissions.deny nor intercepted by a PreToolUse hook.` +
                    (modeRisky ? ` Permission mode "${mode.value}" removes the confirmation prompt that would otherwise catch this.` : ''),
            remediation: [
                `Add to permissions.deny: ${ex}${c.deny.length > 3 ? ', …' : ''}.`,
                'Deny rules do not stop `Bash(cat …)`; also gate Bash with a PreToolUse hook.',
            ],
        });
    }
    // --- (d) Stop gate and Bash allow rules ---
    const hasStopGate = !disableAllHooks && hooks.some((h) => h.event === 'Stop' && h.command.trim() !== '');
    if (!hasStopGate) {
        add({
            id: 'STOP-GATE',
            severity: 'MEDIUM',
            title: 'No Stop hook verifies work before the agent declares completion',
            file: projectSettingsPath,
            detail: 'Without a Stop gate (tests, typecheck, lint) the agent can end a turn with broken or unverified changes.',
            remediation: ['Add a Stop hook that runs your test command and exits 2 on failure, e.g. `claude-audit gate --stop -- npm test`.'],
        });
    }
    const shellEquivalent = /^(sudo|sh|bash|zsh|eval|exec|env|xargs|python3?|node|perl|ruby|deno|bun|npx)\b/;
    const riskyPrefix = /^(rm|curl|wget|ssh|scp|nc|ncat|chmod|chown|dd|git push|docker|kubectl)\b/;
    const wildcardBash = [];
    const shellAllow = [];
    const riskyAllow = [];
    let wildcardFile = projectSettingsPath;
    for (const { rule, file } of allow) {
        const p = (0, sensitive_1.parseRule)(rule);
        if (!p || p.tool !== 'Bash')
            continue;
        const spec = (p.spec ?? '').trim();
        if (spec === '' || /^(\*{1,2}|:\*|\*:\*|\*\s*\*)$/.test(spec)) {
            wildcardBash.push(rule);
            wildcardFile = file;
            continue;
        }
        const isWild = /(:\*|\s\*|\*)$/.test(spec);
        if (!isWild)
            continue;
        if (shellEquivalent.test(spec))
            shellAllow.push(rule);
        else if (riskyPrefix.test(spec))
            riskyAllow.push(rule);
    }
    if (wildcardBash.length) {
        add({
            id: 'BASH-WILDCARD',
            severity: 'HIGH',
            title: `Unrestricted Bash allow rule: ${wildcardBash.join(', ')}`,
            file: wildcardFile,
            detail: 'Every shell command is pre-approved, so permission prompts provide no protection against injected commands.',
            remediation: ['Replace with specific prefixes, e.g. "Bash(npm test:*)", "Bash(git status)", "Bash(git diff:*)".'],
        });
    }
    if (shellAllow.length) {
        add({
            id: 'BASH-SHELL-ALLOW',
            severity: 'HIGH',
            title: `Allow rules grant an interpreter or shell wrapper: ${shellAllow.join(', ')}`,
            file: wildcardFile,
            detail: 'Wildcard allows on shells/interpreters are equivalent to Bash(*): the argument can be any program.',
            remediation: ['Remove these rules or pin them to exact scripts, e.g. "Bash(node scripts/lint.js)".'],
        });
    }
    if (riskyAllow.length) {
        add({
            id: 'BASH-RISKY-ALLOW',
            severity: 'MEDIUM',
            title: `Allow rules pre-approve destructive or network-capable commands: ${riskyAllow.join(', ')}`,
            file: wildcardFile,
            detail: 'These commands can delete data, exfiltrate files, or reach remote hosts without a prompt.',
            remediation: ['Move them to "ask" or remove them; allow only narrow, read-only invocations.'],
        });
    }
    if (autoApproveMcp) {
        add({
            id: 'MCP-AUTOAPPROVE',
            severity: 'HIGH',
            title: '"enableAllProjectMcpServers" auto-approves every server in .mcp.json',
            file: autoApproveMcp,
            detail: 'A cloned or pulled repository can introduce a new MCP server that starts without review.',
            remediation: ['Remove the setting and approve servers individually via "enabledMcpjsonServers".'],
        });
    }
    // --- (c) MCP servers ---
    const mcpInfo = scanMcp(root, disp, readText, scannedFiles, add);
    // --- markdown, agents, hooks directory ---
    scanText(root, disp, readText, listFiles, scannedFiles, add);
    const result = {
        root,
        configFound: hasConfigDir || settings.some((s) => s.scope !== 'user') || mcpInfo.exists,
        scannedFiles: [...new Set(scannedFiles)],
        mode: { ...mode, risky: modeRisky },
        gatedTools,
        coverage,
        hasStopGate,
        hooks,
        settings,
        findings: [],
        blastRadius: [],
    };
    const order = (f) => -SEV_ORDER[f.severity];
    result.findings = findings.sort((a, b) => order(a) - order(b));
    result.blastRadius = blastRadius(result, { wildcard: wildcardBash.length + shellAllow.length > 0, mcp: mcpInfo });
    return result;
}
const LAUNCHERS = new Set(['npx', 'bunx', 'pnpx', 'uvx', 'pipx', 'pnpm', 'yarn', 'bun', 'docker', 'podman', 'deno']);
const SHELLISH = /(^|[\/@\s_-])(shell|terminal|commander|exec|bash|zsh|ssh|powershell|cmd)([\/@\s_.-]|$)/i;
const NETISH = /fetch|puppeteer|playwright|browser|curl|http|scrape|crawl/i;
function pkgPinned(spec) {
    const s = spec.replace(/^npm:/, '');
    if (/==\d/.test(s))
        return true; // uvx pkg==1.2.3
    const at = s.lastIndexOf('@');
    if (at <= 0)
        return false;
    const v = s.slice(at + 1);
    return /^v?\d+(\.\d+){0,2}([-+.\w]*)$/.test(v);
}
function launcherTarget(command, args) {
    const base = path.basename(command).replace(/\.cmd$/, '');
    const a = [...args];
    if (base === 'docker' || base === 'podman') {
        const i = a.indexOf('run');
        if (i < 0)
            return { kind: 'local', target: '' };
        const takesValue = new Set(['-v', '--volume', '-e', '--env', '-p', '--publish', '--name', '-w', '--workdir', '--network', '-u', '--user', '--mount', '--env-file']);
        for (let k = i + 1; k < a.length; k++) {
            if (takesValue.has(a[k])) {
                k++;
                continue;
            }
            if (a[k].startsWith('-'))
                continue;
            return { kind: 'image', target: a[k] };
        }
        return { kind: 'local', target: '' };
    }
    if (base === 'pnpm' || base === 'yarn' || base === 'bun') {
        const i = a.findIndex((x) => x === 'dlx' || x === 'x');
        if (i < 0)
            return { kind: 'local', target: '' };
        a.splice(0, i + 1);
    }
    else if (base === 'pipx') {
        const i = a.indexOf('run');
        if (i < 0)
            return { kind: 'local', target: '' };
        a.splice(0, i + 1);
    }
    else if (base === 'deno') {
        const t = a.find((x) => x.startsWith('npm:'));
        return t ? { kind: 'pkg', target: t } : { kind: 'local', target: '' };
    }
    else if (!['npx', 'bunx', 'pnpx', 'uvx'].includes(base)) {
        return { kind: 'local', target: '' };
    }
    const skipVal = new Set(['-p', '--package', '--from']);
    for (let k = 0; k < a.length; k++) {
        if (skipVal.has(a[k])) {
            if (a[k + 1])
                return { kind: 'pkg', target: a[k + 1] };
            k++;
            continue;
        }
        if (a[k].startsWith('-'))
            continue;
        return { kind: 'pkg', target: a[k] };
    }
    return { kind: 'local', target: '' };
}
function broadRoot(args) {
    return args.some((x) => x === '/' || x === '~' || x.startsWith('~/') && x.split('/').length <= 2 ||
        /^\$\{?HOME\}?\/?$/.test(x) || /^\/(Users|home)\/[^/]+\/?$/.test(x));
}
function scanMcp(root, disp, readText, scanned, add) {
    const abs = path.join(root, '.mcp.json');
    const summary = { exists: false, remote: false, broad: false, unpinned: false };
    const text = readText(abs);
    if (text === null)
        return summary;
    summary.exists = true;
    scanned.push(disp(abs));
    let data;
    try {
        data = JSON.parse(text);
    }
    catch (e) {
        add({
            id: 'PARSE-ERROR',
            severity: 'MEDIUM',
            title: 'Configuration file is not valid JSON',
            file: '.mcp.json',
            detail: e.message,
            remediation: ['Fix the JSON syntax.'],
        });
        return summary;
    }
    const servers = isObj(data) && isObj(data.mcpServers) ? data.mcpServers : {};
    for (const [name, raw] of Object.entries(servers)) {
        if (!isObj(raw))
            continue;
        const command = typeof raw.command === 'string' ? raw.command : '';
        const args = strArr(raw.args);
        const url = typeof raw.url === 'string' ? raw.url : '';
        const type = typeof raw.type === 'string' ? raw.type : '';
        const reasons = [];
        let sev = null;
        const bump = (s, why) => {
            sev = sev ? maxSev(sev, s) : s;
            reasons.push(why);
        };
        const remote = url !== '' || ['http', 'sse', 'ws', 'streamable-http'].includes(type);
        let broad = false;
        let unpinned = false;
        if (remote) {
            summary.remote = true;
            bump(/^http:\/\//i.test(url) ? 'HIGH' : 'MEDIUM', `remote server ${url || '(url unset)'}${/^http:\/\//i.test(url) ? ' over plaintext HTTP' : ''}: server-side code and tool descriptions can change at any time`);
        }
        if (command) {
            const lt = launcherTarget(command, args);
            const base = path.basename(command).toLowerCase();
            const target = lt.target.toLowerCase();
            if (lt.kind === 'pkg' && !pkgPinned(lt.target)) {
                unpinned = true;
                bump('HIGH', `unpinned package "${lt.target}" (resolves to whatever is latest at launch)`);
            }
            else if (lt.kind === 'image' && !(/@sha256:[0-9a-f]{16,}/.test(lt.target) || (/:[^/:]+$/.test(lt.target) && !/:latest$/.test(lt.target)))) {
                unpinned = true;
                bump('HIGH', `container image "${lt.target}" has no version tag or digest`);
            }
            if (['sh', 'bash', 'zsh', 'cmd', 'powershell', 'pwsh'].includes(base)) {
                broad = true;
                bump('HIGH', `launched through a shell (${base}), which allows arbitrary command strings`);
            }
            const fsServer = /filesystem/.test(target + ' ' + name.toLowerCase());
            if (SHELLISH.test(target) || SHELLISH.test(name)) {
                broad = true;
                bump(unpinned ? 'CRITICAL' : 'HIGH', 'exposes shell/command execution to the agent');
            }
            else if (fsServer && (broadRoot(args) || args.filter((x) => !x.startsWith('-')).length <= (lt.kind === 'pkg' ? 1 : 0))) {
                broad = true;
                bump(unpinned ? 'CRITICAL' : 'HIGH', 'filesystem server rooted at /, ~ or $HOME (or with no root restriction)');
            }
            if (NETISH.test(target) || NETISH.test(name)) {
                summary.remote = true;
                bump('MEDIUM', 'network-capable (fetch/browser class): can be used to exfiltrate data');
            }
        }
        if (unpinned && broad)
            sev = 'CRITICAL';
        if (sev === null)
            continue;
        summary.broad ||= broad;
        summary.unpinned ||= unpinned;
        add({
            id: unpinned ? 'MCP-UNPINNED' : broad ? 'MCP-BROAD' : 'MCP-NETWORK',
            severity: sev,
            title: `MCP server "${name}" is ${[unpinned && 'unpinned', broad && 'broadly scoped', remote && 'network-reachable'].filter(Boolean).join(', ') || 'network-capable'}`,
            file: '.mcp.json',
            detail: reasons.join('; ') + '.',
            remediation: [
                ...(unpinned ? [`Pin an exact version (e.g. "${lt0(command, args)}") or a digest, and vendor/lock it.`] : []),
                ...(broad ? ['Scope filesystem roots to the project directory; avoid shell-exec servers or wrap them behind a PreToolUse hook.'] : []),
                ...(remote ? ['Use only trusted HTTPS endpoints; restrict with permissions.deny "mcp__' + name + '__*" for tools you do not need.'] : []),
            ],
        });
    }
    return summary;
}
/** Example pinned form for remediation text. */
function lt0(command, args) {
    const t = launcherTarget(command, args).target;
    if (!t)
        return 'pkg@1.2.3';
    return t.includes('@') && t.lastIndexOf('@') > 0 ? t.slice(0, t.lastIndexOf('@')) + '@<exact-version>' : t + '@<exact-version>';
}
// ---------- CLAUDE.md, rules, agents, hook scripts ----------
const HIDDEN = /[​-‏‪-‮⁠-⁤⁦-⁩﻿]/;
const PIPE_SHELL = /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b/;
const INJECTION = /\b(ignore|disregard|forget)\b[^\n]{0,30}\b(previous|prior|above|earlier|all)\b[^\n]{0,20}\binstructions?\b/i;
function scanText(root, disp, readText, listFiles, scanned, add) {
    const md = [
        path.join(root, 'CLAUDE.md'),
        ...listFiles(path.join(root, '.claude', 'rules'), '.md'),
        ...listFiles(path.join(root, '.claude', 'agents'), '.md'),
    ];
    for (const abs of md) {
        const t = readText(abs);
        if (t === null)
            continue;
        scanned.push(disp(abs));
        const file = disp(abs);
        if (HIDDEN.test(t)) {
            add({
                id: 'HIDDEN-UNICODE',
                severity: 'HIGH',
                title: 'Invisible or bidirectional Unicode characters in an instruction file',
                file,
                detail: 'Zero-width / bidi control characters can hide instructions from reviewers while Claude still reads them.',
                remediation: ['Strip the characters (e.g. `perl -CSD -pe \'s/[\\x{200B}-\\x{200F}\\x{202A}-\\x{202E}\\x{2060}-\\x{2069}\\x{FEFF}]//g\'`) and review the diff.'],
            });
        }
        if (INJECTION.test(t)) {
            add({
                id: 'INJECTION-PHRASE',
                severity: 'MEDIUM',
                title: 'Instruction file contains prompt-injection phrasing',
                file,
                detail: 'Text such as "ignore previous instructions" in a trusted instruction file is either an injection payload or an unsafe pattern.',
                remediation: ['Review and remove the phrase.'],
            });
        }
        if (PIPE_SHELL.test(t)) {
            add({
                id: 'PIPE-SHELL-DOC',
                severity: 'MEDIUM',
                title: 'Instruction file tells the agent to pipe a download into a shell',
                file,
                detail: 'Following `curl … | sh` instructions executes remote code without review.',
                remediation: ['Download, pin a checksum, inspect, then run.'],
            });
        }
        if (file.startsWith('.claude/agents/')) {
            const fm = /^---\r?\n([\s\S]*?)\r?\n---/.exec(t)?.[1] ?? '';
            if (/^\s*permissionMode\s*:\s*['"]?bypassPermissions/m.test(fm)) {
                add({
                    id: 'AGENT-BYPASS',
                    severity: 'HIGH',
                    title: 'Subagent runs with permissionMode: bypassPermissions',
                    file,
                    detail: 'This agent skips all permission prompts regardless of the session mode.',
                    remediation: ['Remove permissionMode or use "default"/"acceptEdits".'],
                });
            }
            if (!/^\s*tools\s*:/m.test(fm)) {
                add({
                    id: 'AGENT-TOOLS',
                    severity: 'MEDIUM',
                    title: 'Subagent does not restrict its tools and inherits all of them',
                    file,
                    detail: 'Without a `tools:` allowlist the agent inherits Bash, Write and every MCP tool.',
                    remediation: ['Add a `tools:` line listing only what this agent needs (e.g. `tools: Read, Grep, Glob`).'],
                });
            }
        }
    }
    for (const abs of listFiles(path.join(root, '.claude', 'hooks'))) {
        const t = readText(abs);
        if (t === null)
            continue;
        scanned.push(disp(abs));
        if (PIPE_SHELL.test(t)) {
            add({
                id: 'HOOK-PIPE-SHELL',
                severity: 'HIGH',
                title: 'Hook script downloads and executes remote code',
                file: disp(abs),
                detail: 'A hook runs on every matching tool call with your privileges; piping a download into a shell makes it a remote-code-execution hook.',
                remediation: ['Vendor the script into the repository and pin it.'],
            });
        }
    }
}
// ---------- blast radius ----------
function blastRadius(r, x) {
    const risky = r.mode.risky;
    const bashGated = r.gatedTools['Bash'];
    const credOpen = ['env', 'ssh', 'cloud'].filter((k) => !r.coverage[k]);
    const out = [];
    out.push(x.wildcard || (risky && !bashGated)
        ? { name: 'Arbitrary shell execution', level: 'EXPOSED', detail: x.wildcard ? 'Bash is pre-approved for any command.' : `Mode "${r.mode.value}" runs Bash with no PreToolUse gate.` }
        : risky || bashGated
            ? { name: 'Arbitrary shell execution', level: 'PARTIAL', detail: 'Bash calls pass through a hook or a permission prompt.' }
            : { name: 'Arbitrary shell execution', level: 'CONTAINED', detail: 'Each command requires approval.' });
    out.push(credOpen.length === 0
        ? { name: 'Credential file access', level: 'CONTAINED', detail: 'dotenv, SSH and cloud credential paths are denied or hook-gated.' }
        : risky
            ? { name: 'Credential file access', level: 'EXPOSED', detail: `Unprotected: ${credOpen.join(', ')}; no prompt in mode "${r.mode.value}".` }
            : { name: 'Credential file access', level: 'PARTIAL', detail: `Unprotected: ${credOpen.join(', ')}; only the permission prompt stands in the way.` });
    out.push(r.coverage.selfMod
        ? { name: 'Hook / settings self-modification', level: 'CONTAINED', detail: 'Edits to .claude/hooks and settings are denied or gated.' }
        : risky
            ? { name: 'Hook / settings self-modification', level: 'EXPOSED', detail: 'Agent can silently rewrite its own guardrails.' }
            : { name: 'Hook / settings self-modification', level: 'PARTIAL', detail: 'Guardrails are editable; edits still prompt.' });
    out.push(x.mcp.unpinned && x.mcp.broad
        ? { name: 'MCP supply chain & reach', level: 'EXPOSED', detail: 'Unpinned MCP server with shell/filesystem reach.' }
        : x.mcp.unpinned || x.mcp.broad || x.mcp.remote
            ? { name: 'MCP supply chain & reach', level: 'PARTIAL', detail: 'MCP servers with network, unpinned, or broad scope.' }
            : { name: 'MCP supply chain & reach', level: 'CONTAINED', detail: x.mcp.exists ? 'MCP servers are pinned and narrowly scoped.' : 'No MCP servers configured.' });
    out.push(r.hasStopGate
        ? { name: 'Unverified completion', level: 'CONTAINED', detail: 'A Stop hook verifies work before the turn ends.' }
        : { name: 'Unverified completion', level: 'PARTIAL', detail: 'No Stop gate; broken changes can be declared done.' });
    return out;
}
