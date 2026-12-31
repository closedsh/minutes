import { z } from 'zod';

export const Severity = z.enum(['critical', 'high', 'medium', 'low']);
export const STRIDE = ['Spoofing', 'Tampering', 'Repudiation', 'Information disclosure', 'Denial of service', 'Elevation of privilege'];

const threat = {
  id: z.string(),
  stride: z.enum(STRIDE),
  severity: Severity,
  title: z.string(),
  description: z.string(),
  files: z.array(z.string()),
};
const actor = z.object({ id: z.string(), name: z.string(), goal: z.string(), access: z.string(), skill: z.string(), why: z.string().optional() });
const asset = z.object({ id: z.string(), name: z.string(), sensitivity: z.string(), location: z.string(), why: z.string().optional() });

// What the model is asked to produce.
export const ThreatModel = z.object({
  boundaries: z.array(z.string()),
  actors: z.array(actor),
  assets: z.array(asset),
  threats: z.array(z.object({
    ...threat,
    actors: z.array(z.string()),
    assets: z.array(z.string()),
    likelihood: z.number().int(),
    impact: z.number().int(),
    preconditions: z.array(z.string()),
  })),
});

// What is read back from disk. Models written by earlier versions lack the newer fields.
export const StoredModel = z.object({
  hld: z.any().optional(),
  dfd: z.any().optional(),
  components: z.array(z.object({ id: z.string(), name: z.string(), category: z.string().default('Other'), state: z.enum(['stateless', 'stateful']), description: z.string().default(''), technology: z.string().default(''), data: z.string().default(''), exposure: z.string().default(''), why: z.string().default(''), interfaces: z.array(z.string()).default([]), connects: z.array(z.string()).default([]), files: z.array(z.string()).default([]) })).default([]),
  entries: z.array(z.object({ id: z.string(), name: z.string(), file: z.string(), line: z.number().int(), code: z.string().default(''), data: z.string().default(''), kind: z.string().optional(), route: z.string().optional(), auth: z.string().optional(), checked: z.boolean().optional(), reason: z.string().optional() })).default([]),
  exits: z.array(z.object({ id: z.string(), name: z.string(), file: z.string(), line: z.number().int(), code: z.string().default(''), data: z.string().default(''), kind: z.string().optional(), route: z.string().optional(), auth: z.string().optional(), checked: z.boolean().optional(), reason: z.string().optional() })).default([]),
  redteam: z.object({ at: z.string().default(''), scenarios: z.array(z.object({ title: z.string(), severity: Severity, attacker: z.string(), goal: z.string(), impact: z.string(), stoppedBy: z.string(), safeTest: z.string().optional(), testSteps: z.array(z.string()).default([]), done: z.array(z.string()).optional(), status: z.enum(['todo', 'yes', 'no']).optional(),
    steps: z.array(z.object({ action: z.string(), proven: z.boolean(), refs: z.array(z.object({ id: z.string(), kind: z.string(), label: z.string(), file: z.string().optional(), line: z.number().optional() })) })).min(1) })) }).optional().catch(undefined),
  boundaries: z.array(z.string()),
  actors: z.array(actor).default([]),
  assets: z.array(asset).default([]),
  threats: z.array(z.object({
    ...threat,
    actors: z.array(z.string()).default([]),
    assets: z.array(z.string()).default([]),
    likelihood: z.number().int().default(0),
    impact: z.number().int().default(0),
    preconditions: z.array(z.string()).default([]),
    mitigation: z.string().optional(),
    flow: z.string().optional(), // the data flow the threat was written for
    why: z.string().optional(), // what in the design makes it possible
    rating: z.string().optional(), // why that severity and likelihood
    check: z.object({ verdict: z.enum(['supported', 'unsupported', 'unsure']), evidence: z.string() }).optional(), // against the code
    tree: z.array(z.array(z.string())).optional(), // the ways to carry it out, each a list of steps
    decision: z.string().nullable().optional(), // yours: real or a false alarm
    fixStatus: z.string().optional(), // of its ticket
    ticket: z.record(z.string(), z.string()).optional(), // what you rewrote on its ticket
  })),
});

export const Review = z.object({
  summary: z.string(),
  findings: z.array(z.object({
    title: z.string(),
    severity: Severity,
    file: z.string(),
    startLine: z.number().int(),
    endLine: z.number().int(),
    why: z.string(),
    flow: z.array(z.string()),
    evidence: z.string(),
    fix: z.string(),
    remediation: z.object({
      title: z.string(),
      before: z.string(),
      after: z.string(),
      effort: z.enum(['small', 'medium', 'large']),
      test: z.string(),
    }),
  })),
});
