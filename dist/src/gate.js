"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.evaluateGate = evaluateGate;
exports.runGate = runGate;
const node_child_process_1 = require("node:child_process");
const sensitive_1 = require("./sensitive");
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&');
const SAFE_TEMPLATES = '(?:example|sample|template|dist|defaults?)';
// Boundary-delimited path component matcher.
const comp = (name) => new RegExp(`(?:^|[/\\s'"=:~])${esc(name)}(?![\\w-])`, 'i');
const SENSITIVE = [
    { label: 'dotenv file', re: new RegExp(`(?:^|[/\\s'"=:])${esc(sensitive_1.N.dotenv)}(?!\\.${SAFE_TEMPLATES}\\b)(?![\\w-])`, 'i') },
    { label: 'SSH material', re: comp(sensitive_1.N.ssh) },
    { label: 'SSH private key', re: new RegExp(`${esc(sensitive_1.N.idRsa)}|${esc(sensitive_1.N.idEd)}|${esc(sensitive_1.N.idEcdsa)}|${esc(sensitive_1.N.pem)}\\b`, 'i') },
    { label: 'cloud credentials', re: new RegExp([sensitive_1.N.aws, sensitive_1.N.azure, sensitive_1.N.kube, sensitive_1.N.gnupg, sensitive_1.N.npmrc, sensitive_1.N.netrc].map((n) => `(?:^|[/\\s'"=:~])${esc(n)}(?![\\w-])`).join('|') + `|${esc(sensitive_1.N.gcloud)}/`, 'i') },
];
const SELF_MOD_PATH = new RegExp(`${esc(sensitive_1.N.claudeHooks)}(?:/|$)|${esc(sensitive_1.N.claudeSettings)}`, 'i');
const MUTATORS = /(>|\btee\b|\bsed\s+-i|\bperl\s+-i|\bmv\b|\brm\b|\bcp\b|\bchmod\b|\bln\b|\btruncate\b|\bdd\b|\binstall\b|\bpython3?\b|\bnode\b)/;
const PIPE_SHELL = /\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?(ba|z)?sh\b/;
const FILE_TOOLS = new Set(['Read', 'Edit', 'Write', 'MultiEdit', 'NotebookEdit']);
const WRITE_TOOLS = new Set(['Edit', 'Write', 'MultiEdit', 'NotebookEdit']);
function strings(input, keys) {
    return keys.map((k) => input[k]).filter((v) => typeof v === 'string');
}
function evaluateGate(input) {
    const tool = input.tool_name ?? '';
    const ti = input.tool_input ?? {};
    const norm = (s) => s.replace(/\\/g, '/');
    let targets = [];
    if (FILE_TOOLS.has(tool))
        targets = strings(ti, ['file_path', 'notebook_path', 'path']);
    else if (tool === 'Grep' || tool === 'Glob')
        targets = strings(ti, ['path', 'pattern', 'glob']);
    else if (tool === 'Bash')
        targets = strings(ti, ['command']);
    else
        return { allow: true };
    for (const raw of targets.map(norm)) {
        for (const s of SENSITIVE) {
            if (s.re.test(raw))
                return { allow: false, reason: `claude-audit gate: ${tool} touches ${s.label} (${truncate(raw)})` };
        }
        if (WRITE_TOOLS.has(tool) && SELF_MOD_PATH.test(raw)) {
            return { allow: false, reason: `claude-audit gate: ${tool} would modify hook/settings files (${truncate(raw)})` };
        }
        if (tool === 'Bash') {
            if (SELF_MOD_PATH.test(raw) && MUTATORS.test(raw)) {
                return { allow: false, reason: 'claude-audit gate: Bash command appears to modify hook/settings files' };
            }
            if (PIPE_SHELL.test(raw)) {
                return { allow: false, reason: 'claude-audit gate: Bash pipes a download into a shell' };
            }
        }
    }
    return { allow: true };
}
function truncate(s) {
    return s.length > 80 ? s.slice(0, 77) + '...' : s;
}
/** Entry for `claude-audit gate [--stop [-- cmd...]]`. Returns the process exit code. */
function runGate(argv, stdin, stderr) {
    const stopIdx = argv.indexOf('--stop');
    let input = {};
    try {
        input = stdin.trim() ? JSON.parse(stdin) : {};
    }
    catch {
        stderr('claude-audit gate: could not parse hook input as JSON; blocking by default.\n');
        return 2;
    }
    if (stopIdx >= 0) {
        if (input.stop_hook_active)
            return 0; // avoid infinite Stop loops
        const dd = argv.indexOf('--', stopIdx);
        const cmd = dd >= 0 ? argv.slice(dd + 1).join(' ') : '';
        if (!cmd)
            return 0;
        const r = (0, node_child_process_1.spawnSync)(cmd, { shell: true, cwd: input.cwd || process.cwd(), encoding: 'utf8', timeout: 10 * 60 * 1000 });
        if (r.status === 0)
            return 0;
        const tail = ((r.stdout ?? '') + (r.stderr ?? '')).split('\n').slice(-30).join('\n');
        stderr(`claude-audit gate: verification command failed (${cmd}). Fix before finishing.\n${tail}\n`);
        return 2;
    }
    const d = evaluateGate(input);
    if (!d.allow) {
        stderr((d.reason ?? 'blocked') + '\n');
        return 2;
    }
    return 0;
}
