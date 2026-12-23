// Evidence links and subjects.
//
// A `finding` evidence names a run, its chain hash, the checkpoint it was read from (the manifest, or the rules-only
// checkpoint written before any model step), the finding's fingerprint and the subjects copied from it. The act holds
// only when that run's checkpoint has that chain hash and holds a finding with that fingerprint, id and rule whose
// subjects include every cited subject; otherwise `bad_evidence`. A `keeper_statement` has nothing to link and makes
// the act critical (class.ts).
//
// A target is one of the finding's subjects only by an identifier AWS or the API server wrote: its ARN and its pins
// (unique id, key id, instance id, bucket, the access entry's principal) for AWS, its uid for Kubernetes. Never by a
// name a caller chose, compared exactly (no case folding).
//
// `RunEvidence` is what the store's minimal manifest parser reads for the cited run; the parser lives with the store.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { DefendTarget } from "../parse.js";

type Obj = { readonly [key: string]: Json };

export interface RunFinding {
  readonly finding_id: string;
  readonly rule_id: string;
  readonly subjects: readonly string[];
}

export interface RunEvidence {
  readonly run_id: string;
  readonly checkpoint: "manifest" | "rules";
  readonly chain_hash: string;
  /** Findings by fingerprint. */
  readonly findings: ReadonlyMap<string, RunFinding>;
}

const AWS_PINS = ["arn", "unique_id", "key_id", "instance_id", "bucket", "principal_arn"] as const;

/** The identifiers a target may be cited by, in a fixed order. */
export function subjectIdsOf(target: DefendTarget): readonly string[] {
  if (target.cloud === "k8s") return [String(target.uid)];
  const ids: string[] = [];
  for (const k of AWS_PINS) {
    const v = target[k];
    if (typeof v === "string" && !ids.includes(v)) ids.push(v);
  }
  return ids;
}

/** Whether a parsed evidence cites the target among its subjects. A keeper statement cites nothing. */
export function targetIsSubject(target: DefendTarget, evidence: Obj): boolean {
  if (evidence.kind !== "finding" || !Array.isArray(evidence.subjects)) return false;
  const subjects = evidence.subjects as readonly Json[];
  return subjectIdsOf(target).some((id) => subjects.includes(id));
}

/** Check 11: the cited run holds the cited finding. `run` is null when the cited run or checkpoint is absent. */
export function evidenceHolds(evidence: Obj, run: RunEvidence | null): "bad_evidence" | null {
  if (evidence.kind === "keeper_statement") return null;
  if (evidence.kind !== "finding" || run === null) return "bad_evidence";
  if (run.run_id !== evidence.run_id || run.checkpoint !== evidence.checkpoint) return "bad_evidence";
  if (run.chain_hash !== evidence.chain_hash || typeof evidence.fingerprint !== "string") return "bad_evidence";
  const f = run.findings.get(evidence.fingerprint);
  if (f === undefined || f.finding_id !== evidence.finding_id || f.rule_id !== evidence.rule_id) return "bad_evidence";
  const cited = Array.isArray(evidence.subjects) ? (evidence.subjects as readonly Json[]) : [];
  return cited.every((s) => typeof s === "string" && f.subjects.includes(s)) ? null : "bad_evidence";
}
