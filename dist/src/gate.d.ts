export interface GateInput {
    tool_name?: string;
    tool_input?: Record<string, unknown>;
    stop_hook_active?: boolean;
    cwd?: string;
}
export interface GateDecision {
    allow: boolean;
    reason?: string;
}
export declare function evaluateGate(input: GateInput): GateDecision;
/** Entry for `claude-audit gate [--stop [-- cmd...]]`. Returns the process exit code. */
export declare function runGate(argv: string[], stdin: string, stderr: (s: string) => void): number;
