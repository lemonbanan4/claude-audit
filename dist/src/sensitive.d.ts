export declare const N: {
    dotenv: string;
    ssh: string;
    aws: string;
    azure: string;
    kube: string;
    gnupg: string;
    npmrc: string;
    netrc: string;
    gcloud: string;
    idRsa: string;
    idEd: string;
    idEcdsa: string;
    pem: string;
    claudeHooks: string;
    claudeSettings: string;
};
export type CategoryId = 'env' | 'ssh' | 'cloud' | 'selfMod';
export interface Category {
    id: CategoryId;
    label: string;
    /** Lowercase substrings; a deny rule or hook referencing any of these covers the category. */
    fragments: string[];
    /** Tools whose deny rules count as coverage. */
    tools: string[];
    /** Deny rules the fix generator adds when the category is uncovered. */
    deny: string[];
}
export declare const CATEGORIES: Category[];
export declare const CORE_TOOLS: readonly ["Bash", "Read", "Edit", "Write", "Grep", "Glob"];
/** Matcher used by the generated gate hook. */
export declare const GATE_MATCHER = "Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Glob";
export declare const GATE_COMMAND = "npx --no-install claude-audit gate";
export declare function parseRule(rule: string): {
    tool: string;
    spec: string | undefined;
} | null;
export declare function matcherCovers(matcher: string | undefined, tool: string): boolean;
