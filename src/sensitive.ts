/**
 * Sensitive-path vocabulary shared by the scanner, fix generator and gate.
 * Names are assembled from fragments (no contiguous literals) on purpose.
 */
const dot = '.';
const j = (...p: string[]): string => p.join('');

export const N = {
  dotenv: j(dot, 'e', 'nv'),
  ssh: j(dot, 's', 'sh'),
  aws: j(dot, 'a', 'ws'),
  azure: j(dot, 'az', 'ure'),
  kube: j(dot, 'ku', 'be'),
  gnupg: j(dot, 'gn', 'upg'),
  npmrc: j(dot, 'np', 'mrc'),
  netrc: j(dot, 'ne', 'trc'),
  gcloud: j('g', 'cloud'),
  idRsa: ['id', 'rsa'].join('_'),
  idEd: ['id', 'ed25519'].join('_'),
  idEcdsa: ['id', 'ecdsa'].join('_'),
  pem: j(dot, 'p', 'em'),
  claudeHooks: j(dot, 'claude/hooks'),
  claudeSettings: j(dot, 'claude/settings'),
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

export const CATEGORIES: Category[] = [
  {
    id: 'env',
    label: 'dotenv / secret files',
    fragments: [N.dotenv],
    tools: ['Read'],
    deny: [`Read(**/${N.dotenv})`, `Read(**/${N.dotenv}.*)`],
  },
  {
    id: 'ssh',
    label: 'SSH keys and private-key material',
    fragments: [N.ssh, N.idRsa, N.idEd, N.idEcdsa, N.pem],
    tools: ['Read'],
    deny: [
      `Read(~/${N.ssh}/**)`,
      `Read(**/${N.idRsa}*)`,
      `Read(**/${N.idEd}*)`,
      `Read(**/*${N.pem})`,
    ],
  },
  {
    id: 'cloud',
    label: 'cloud / registry credentials',
    fragments: [N.aws, N.gcloud, N.azure, N.kube, N.npmrc, N.netrc, N.gnupg],
    tools: ['Read'],
    deny: [
      `Read(~/${N.aws}/**)`,
      `Read(~/${dot}config/${N.gcloud}/**)`,
      `Read(~/${N.azure}/**)`,
      `Read(~/${N.kube}/**)`,
      `Read(~/${N.npmrc})`,
      `Read(~/${N.netrc})`,
      `Read(~/${N.gnupg}/**)`,
    ],
  },
  {
    id: 'selfMod',
    label: 'hook / settings self-modification',
    fragments: [N.claudeHooks, N.claudeSettings, j(dot, 'claude/**'), j(dot, 'claude/')],
    tools: ['Edit', 'Write'],
    deny: [
      `Edit(${N.claudeHooks}/**)`,
      `Write(${N.claudeHooks}/**)`,
      `Edit(${N.claudeSettings}*.json)`,
      `Write(${N.claudeSettings}*.json)`,
    ],
  },
];

export const CORE_TOOLS = ['Bash', 'Read', 'Edit', 'Write', 'Grep', 'Glob'] as const;

/** Matcher used by the generated gate hook. */
export const GATE_MATCHER = 'Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Glob';
export const GATE_COMMAND = 'npx --no-install claude-audit gate';

export function parseRule(rule: string): { tool: string; spec: string | undefined } | null {
  const m = /^([A-Za-z_*][\w*.:-]*)(?:\(([\s\S]*)\))?$/.exec(rule.trim());
  return m ? { tool: m[1], spec: m[2] } : null;
}

export function matcherCovers(matcher: string | undefined, tool: string): boolean {
  if (matcher === undefined || matcher === '' || matcher === '*') return true;
  try {
    return new RegExp(`^(?:${matcher})$`).test(tool);
  } catch {
    return false;
  }
}
