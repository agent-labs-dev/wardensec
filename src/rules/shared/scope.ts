// When a resource-policy condition narrows who may use a grant (V-011, V-037): a positive operator on the key, with
// fixed values.

export interface ScopeCondition {
  readonly op: string;
  readonly key: string;
  readonly arn_scope?: string | undefined;
  readonly values?: readonly unknown[] | undefined;
}

export function openValues(c: ScopeCondition): boolean {
  const vs = c.values ?? [];
  return vs.length === 0 || vs.some((v) => v === "*" || (typeof v === "string" && v.startsWith("wild:")));
}

export function scopesBy(c: ScopeCondition, keys: ReadonlySet<string>): boolean {
  if (!keys.has(c.key.toLowerCase()) || c.op.startsWith("ForAllValues:")) return false;
  const op = c.op.replace(/^ForAnyValue:/, "");
  if (/IfExists$/.test(op) || /Not/.test(op) || op === "Null" || op === "Bool") return false;
  return !openValues(c);
}

// Only a service grant can rely on this source binding. An encryption context never identifies an AWS principal.
export function scopesService(c: ScopeCondition, account: string, kms: boolean, cloudTrail = false): boolean {
  const key = c.key.toLowerCase();
  const context = kms && /^kms:encryptioncontext:.+/.test(key);
  if (!context && key !== "aws:sourcearn") return false;
  const op = c.op.replace(/^ForAnyValue:/, "");
  if (!/^(?:Arn|String)(?:Equals|Like)$/.test(op)) return false;
  if (!openValues(c)) return true;
  // CloudTrail sets this context and trail names cannot contain a colon. Require the exact trail pattern.
  if (cloudTrail && key === "kms:encryptioncontext:aws:cloudtrail:arn" && c.op === "StringLike") {
    return c.arn_scope === `trail:${account}`;
  }
  // A StringLike wildcard can cross colons, so the apparent account need not be the ARN's account.
  if (c.arn_scope === account) return op === "ArnEquals" || op === "ArnLike";
  return key === "aws:sourcearn" && c.arn_scope === "bucket";
}
