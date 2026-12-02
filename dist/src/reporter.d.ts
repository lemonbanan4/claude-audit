import { Finding, ScanResult, Severity } from './types';
export declare const WEIGHTS: Record<Severity, number>;
/** Any CRITICAL finding caps the score here (grade D at best). */
export declare const CRITICAL_CAP = 69;
export type Grade = 'A' | 'B' | 'C' | 'D' | 'F';
export declare function score(findings: Finding[]): {
    score: number;
    grade: Grade;
};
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
export declare function buildReport(scan: ScanResult, version: string): Report;
export declare function renderJson(report: Report): string;
export declare function renderText(report: Report, color: boolean): string;
