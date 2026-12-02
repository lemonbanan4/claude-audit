export interface Fixture {
    root: string;
    home: string;
    cleanup(): void;
}
export declare function make(files: Record<string, string | object>, homeFiles?: Record<string, string | object>): Fixture;
/** bypassPermissions, no hooks, no denies, Bash(*), unpinned shell MCP, hidden unicode. */
export declare function vulnerable(): Fixture;
/** Default mode, some denies, no hooks, no Stop gate, pinned MCP. */
export declare function partial(): Fixture;
/** auto mode fully gated, all categories denied, Stop gate, pinned scoped MCP. */
export declare function hardened(): Fixture;
