import { Finding, ScanResult, Severity } from './types';

export const WEIGHTS: Record<Severity, number> = { CRITICAL: 25, HIGH: 12, MEDIUM: 5 };
/** Any CRITICAL finding caps the score here (grade D at best). */
export const CRITICAL_CAP = 69;

export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';

export function score(findings: Finding[]): { score: number; grade: Grade } {
  let s = 100;
  for (const f of findings) s -= WEIGHTS[f.severity];
  if (findings.some((f) => f.severity === 'CRITICAL')) s = Math.min(s, CRITICAL_CAP);
  s = Math.max(0, s);
  const grade: Grade = s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 60 ? 'D' : 'F';
  return { score: s, grade };
}

export interface Report {
  tool: 'claude-audit';
  version: string;
  root: string;
  score: number;
  grade: Grade;
  summary: Record<Severity, number>;
  configFound: boolean;
  filesScanned: string[];
  permissionMode: string | null;
  blastRadius: ScanResult['blastRadius'];
  findings: Finding[];
}

export function buildReport(scan: ScanResult, version: string): Report {
  const { score: s, grade } = score(scan.findings);
  const summary: Record<Severity, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0 };
  for (const f of scan.findings) summary[f.severity]++;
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

export function renderJson(report: Report): string {
  return JSON.stringify(report, null, 2) + '\n';
}

const ANSI = {
  reset: '\x1b[0m', bold: '\x1b[1m', dim: '\x1b[2m',
  red: '\x1b[31m', yellow: '\x1b[33m', green: '\x1b[32m', magenta: '\x1b[35m',
};

export function renderText(report: Report, color: boolean): string {
  const c = (code: keyof typeof ANSI, s: string): string => (color ? ANSI[code] + s + ANSI.reset : s);
  const sevColor = (s: Severity): string =>
    c(s === 'CRITICAL' ? 'magenta' : s === 'HIGH' ? 'red' : 'yellow', `[${s}]`);
  const lvl = (l: string): string =>
    c(l === 'EXPOSED' ? 'red' : l === 'PARTIAL' ? 'yellow' : 'green', l.padEnd(9));
  const out: string[] = [];

  out.push(c('bold', `claude-audit v${report.version}`) + c('dim', `  ${report.root}`));
  out.push('');
  const gc = report.grade === 'A' || report.grade === 'B' ? 'green' : report.grade === 'C' || report.grade === 'D' ? 'yellow' : 'red';
  out.push(`Posture score: ${c(gc, `${report.score}/100`)}  Grade: ${c('bold', c(gc, report.grade))}`);
  out.push(
    `Findings: ${report.summary.CRITICAL} critical, ${report.summary.HIGH} high, ${report.summary.MEDIUM} medium` +
      `   Permission mode: ${report.permissionMode ?? 'default (unset)'}`,
  );
  if (!report.configFound) out.push(c('dim', 'No Claude Code configuration found in this repository; findings reflect built-in defaults.'));
  out.push('');
  out.push(c('bold', 'Blast radius'));
  for (const b of report.blastRadius) out.push(`  ${lvl(b.level)} ${b.name} - ${b.detail}`);
  out.push('');

  if (report.findings.length === 0) {
    out.push(c('green', 'No findings.'));
  } else {
    out.push(c('bold', `Findings (${report.findings.length})`));
    for (const f of report.findings) {
      out.push('');
      out.push(`${sevColor(f.severity)} ${f.id}  ${f.title}`);
      out.push(`  file: ${f.file}`);
      out.push(`  ${f.detail}`);
      for (const r of f.remediation) out.push(`  fix:  ${r}`);
    }
  }
  out.push('');
  out.push(c('dim', `Scanned ${report.filesScanned.length} file(s). Run with --fix to write .claude/settings.hardened.json.`));
  return out.join('\n') + '\n';
}
