import { ScanResult } from './types';
export interface ScanOptions {
    root: string;
    /** Home directory holding ~/.claude/settings.json. null skips user scope. */
    home?: string | null;
}
export declare function scan(opts: ScanOptions): ScanResult;
