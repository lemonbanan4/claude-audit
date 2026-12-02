export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM';
export interface Finding {
    id: string;
    severity: Severity;
    title: string;
    /** Display path (relative to repo root, or ~/ for user scope) of the file to change. */
    file: string;
    detail: string;
    remediation: string[];
}
export type Scope = 'user' | 'project' | 'local';
export interface SettingsDoc {
    file: string;
    abs: string;
    scope: Scope;
    data: Record<string, unknown>;
}
export interface HookEntry {
    event: string;
    matcher: string | undefined;
    command: string;
    file: string;
    /** Command text plus contents of any repo hook scripts it references. */
    corpus: string;
}
export interface Capability {
    name: string;
    level: 'EXPOSED' | 'PARTIAL' | 'CONTAINED';
    detail: string;
}
export interface Coverage {
    env: boolean;
    ssh: boolean;
    cloud: boolean;
    selfMod: boolean;
}
export interface ScanResult {
    root: string;
    configFound: boolean;
    scannedFiles: string[];
    mode: {
        value: string | null;
        file: string | null;
        risky: boolean;
    };
    gatedTools: Record<string, boolean>;
    coverage: Coverage;
    hasStopGate: boolean;
    hooks: HookEntry[];
    settings: SettingsDoc[];
    findings: Finding[];
    blastRadius: Capability[];
}
