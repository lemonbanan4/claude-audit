import { ScanResult } from './types';
export interface Hardened {
    settings: Record<string, unknown>;
    changes: string[];
}
/**
 * Derive a hardened settings object from the project's .claude/settings.json.
 * Pure aside from reading package.json; never modifies existing files.
 */
export declare function buildHardened(scan: ScanResult): Hardened;
export interface WriteResult {
    path: string;
    written: boolean;
    reason?: string;
}
/** Writes only .claude/settings.hardened.json; refuses to overwrite unless force. */
export declare function writeHardened(root: string, h: Hardened, force: boolean): WriteResult;
