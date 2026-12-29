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
const actor = z.object({ id: z.string(), name: z.string(), goal: z.string(), access: z.string(), skill: z.string() });
const asset = z.object({ id: z.string(), name: z.string(), sensitivity: z.string(), location: z.string() });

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
  entries: z.array(z.object({ id: z.string(), name: z.string(), file: z.string(), line: z.number().int(), code: z.string().default(''), data: z.string().default('') })).default([]),
  exits: z.array(z.object({ id: z.string(), name: z.string(), file: z.string(), line: z.number().int(), code: z.string().default(''), data: z.string().default('') })).default([]),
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
