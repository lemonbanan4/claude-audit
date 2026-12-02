"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CRITICAL_CAP = exports.WEIGHTS = void 0;
exports.score = score;
exports.buildReport = buildReport;
exports.renderJson = renderJson;
exports.renderText = renderText;
exports.WEIGHTS = { CRITICAL: 25, HIGH: 12, MEDIUM: 5 };
/** Any CRITICAL finding caps the score here (grade D at best). */
exports.CRITICAL_CAP = 69;
function score(findings) {
    let s = 100;
    for (const f of findings)
        s -= exports.WEIGHTS[f.severity];
    if (findings.some((f) => f.severity === 'CRITICAL'))
        s = Math.min(s, exports.CRITICAL_CAP);
    s = Math.max(0, s);
    const grade = s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 60 ? 'D' : 'F';
    return { score: s, grade };
}
function buildReport(scan, version) {
    const { score: s, grade } = score(scan.findings);
    const summary = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
    for (const f of scan.findings)
        summary[f.severity]++;
    return {
        tool: 'claude-audit',
        version,
        root: scan.root,
        score: s,
        grade,
        summary,
        configFound: scan.configFound,
        filesScanned: scan.scannedFiles,
        permissionMode: scan.mode.value,
        blastRadius: scan.blastRadius,
        findings: scan.findings,
    };
}
function renderJson(report) {
    return JSON.stringify(report, null, 2) + '\n';
}
const ANSI = {
    reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
    red: '\x1b[31m', yellow: '\x1b[33m', green: '\x1b[32m', magenta: '\x1b[35m',
};
function renderText(report, color) {
    const c = (code, s) => (color ? ANSI[code] + s + ANSI.reset : s);
    const sevColor = (s) => c(s === 'CRITICAL' ? 'magenta' : s === 'HIGH' ? 'red' : 'yellow', `[${s}]`);
    const lvl = (l) => c(l === 'EXPOSED' ? 'red' : l === 'PARTIAL' ? 'yellow' : 'green', l.padEnd(9));
    const out = [];
    out.push(c('bold', `claude-audit v${report.version}`) + c('dim', `  ${report.root}`));
    out.push('');
    const gc = report.grade === 'A' || report.grade === 'B' ? 'green' : report.grade === 'C' || report.grade === 'D' ? 'yellow' : 'red';
    out.push(`Posture score: ${c(gc, `${report.score}/100`)}  Grade: ${c('bold', c(gc, report.grade))}`);
    out.push(`Findings: ${report.summary.CRITICAL} critical, ${report.summary.HIGH} high, ${report.summary.MEDIUM} medium` +
        `   Permission mode: ${report.permissionMode ?? 'default (unset)'}`);
    if (!report.configFound)
        out.push(c('dim', 'No Claude Code configuration found in this repository; findings reflect built-in defaults.'));
    out.push('');
    out.push(c('bold', 'Blast radius'));
    for (const b of report.blastRadius)
        out.push(`  ${lvl(b.level)} ${b.name} - ${b.detail}`);
    out.push('');
    if (report.findings.length === 0) {
        out.push(c('green', 'No findings.'));
    }
    else {
        out.push(c('bold', `Findings (${report.findings.length})`));
        for (const f of report.findings) {
            out.push('');
            out.push(`${sevColor(f.severity)} ${f.id}  ${f.title}`);
            out.push(`  file: ${f.file}`);
            out.push(`  ${f.detail}`);
            for (const r of f.remediation)
                out.push(`  fix:  ${r}`);
        }
    }
    out.push('');
    out.push(c('dim', `Scanned ${report.filesScanned.length} file(s). Run with --fix to write .claude/settings.hardened.json.`));
    return out.join('\n') + '\n';
}
