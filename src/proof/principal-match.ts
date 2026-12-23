import { checkPartition, checkRun, flagPrefix, PROOF_PATH } from "./anchor-names.js";

// What makes a CloudTrail record the work of a proof principal. The sentinel's EventBridge pattern, the Lake canonical
// query and the referee's join all render from this one value, so the three can never disagree about whose call a row
// is. Source identity alone is not enough: an IRSA or Pod Identity session and an IAM user's key carry none, so the
// issuer's IAM path is matched too. The path match covers every proof principal of the install; the source identity
// clause is the run's own.

export interface PrincipalMatch {
  /** `userIdentity.arn` of an IAM user under the proof path; `*` is the only wildcard. */
  readonly userArn: string;
  /** `userIdentity.sessionContext.sessionIssuer.arn` of a role under the proof path: every role session. */
  readonly issuerArn: string;
  /** `userIdentity.sessionContext.sourceIdentity` begins with this. */
  readonly sourceIdentityPrefix: string;
}

export function principalMatch(run: string, partition = "aws"): PrincipalMatch {
  const p = checkPartition(partition);
  return {
    userArn: `arn:${p}:iam::*:user${PROOF_PATH}*`,
    issuerArn: `arn:${p}:iam::*:role${PROOF_PATH}*`,
    sourceIdentityPrefix: flagPrefix(checkRun(run)),
  };
}

type Obj = Readonly<Record<string, unknown>>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

/** `*` matches any run of characters, `/` included; everything else is literal. */
export function globMatches(pattern: string, value: string): boolean {
  const parts = pattern.split("*");
  if (parts.length === 1) return pattern === value;
  const head = parts[0] ?? "";
  const tail = parts[parts.length - 1] ?? "";
  if (!value.startsWith(head) || value.length < head.length + tail.length || !value.endsWith(tail)) return false;
  let at = head.length;
  const end = value.length - tail.length;
  for (const mid of parts.slice(1, -1)) {
    const i = value.indexOf(mid, at);
    if (i < 0 || i + mid.length > end) return false;
    at = i + mid.length;
  }
  return true;
}

/** Whether one CloudTrail record (the record itself, not its EventBridge envelope) was made by a proof principal. */
export function isProofPrincipal(record: unknown, m: PrincipalMatch): boolean {
  const ui = obj(obj(record).userIdentity);
  const ctx = obj(ui.sessionContext);
  const arn = str(ui.arn);
  const issuer = str(obj(ctx.sessionIssuer).arn);
  const source = str(ctx.sourceIdentity);
  return (
    (arn !== null && globMatches(m.userArn, arn)) ||
    (issuer !== null && globMatches(m.issuerArn, issuer)) ||
    source?.startsWith(m.sourceIdentityPrefix) === true
  );
}
