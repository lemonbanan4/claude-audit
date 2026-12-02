"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.GATE_COMMAND = exports.GATE_MATCHER = exports.CORE_TOOLS = exports.CATEGORIES = exports.N = void 0;
exports.parseRule = parseRule;
exports.matcherCovers = matcherCovers;
/**
 * Sensitive-path vocabulary shared by the scanner, fix generator and gate.
 * Names are assembled from fragments (no contiguous literals) on purpose.
 */
const dot = '.';
const j = (...p) => p.join('');
exports.N = {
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
exports.CATEGORIES = [
    {
        id: 'env',
        label: 'dotenv / secret files',
        fragments: [exports.N.dotenv],
        tools: ['Read'],
        deny: [`Read(**/${exports.N.dotenv})`, `Read(**/${exports.N.dotenv}.*)`],
    },
    {
        id: 'ssh',
        label: 'SSH keys and private-key material',
        fragments: [exports.N.ssh, exports.N.idRsa, exports.N.idEd, exports.N.idEcdsa, exports.N.pem],
        tools: ['Read'],
        deny: [
            `Read(~/${exports.N.ssh}/**)`,
            `Read(**/${exports.N.idRsa}*)`,
            `Read(**/${exports.N.idEd}*)`,
            `Read(**/*${exports.N.pem})`,
        ],
    },
    {
        id: 'cloud',
        label: 'cloud / registry credentials',
        fragments: [exports.N.aws, exports.N.gcloud, exports.N.azure, exports.N.kube, exports.N.npmrc, exports.N.netrc, exports.N.gnupg],
        tools: ['Read'],
        deny: [
            `Read(~/${exports.N.aws}/**)`,
            `Read(~/${dot}config/${exports.N.gcloud}/**)`,
            `Read(~/${exports.N.azure}/**)`,
            `Read(~/${exports.N.kube}/**)`,
            `Read(~/${exports.N.npmrc})`,
            `Read(~/${exports.N.netrc})`,
            `Read(~/${exports.N.gnupg}/**)`,
        ],
    },
    {
        id: 'selfMod',
        label: 'hook / settings self-modification',
        fragments: [exports.N.claudeHooks, exports.N.claudeSettings, j(dot, 'claude/**'), j(dot, 'claude/')],
        tools: ['Edit', 'Write'],
        deny: [
            `Edit(${exports.N.claudeHooks}/**)`,
            `Write(${exports.N.claudeHooks}/**)`,
            `Edit(${exports.N.claudeSettings}*.json)`,
            `Write(${exports.N.claudeSettings}*.json)`,
        ],
    },
];
exports.CORE_TOOLS = ['Bash', 'Read', 'Edit', 'Write', 'Grep', 'Glob'];
/** Matcher used by the generated gate hook. */
exports.GATE_MATCHER = 'Bash|Read|Edit|Write|MultiEdit|NotebookEdit|Grep|Glob';
exports.GATE_COMMAND = 'npx --no-install claude-audit gate';
function parseRule(rule) {
    const m = /^([A-Za-z_*][\w*.:-]*)(?:\(([\s\S]*)\))?$/.exec(rule.trim());
    return m ? { tool: m[1], spec: m[2] } : null;
}
function matcherCovers(matcher, tool) {
    if (matcher === undefined || matcher === '' || matcher === '*')
        return true;
    try {
        return new RegExp(`^(?:${matcher})$`).test(tool);
    }
    catch {
        return false;
    }
}
