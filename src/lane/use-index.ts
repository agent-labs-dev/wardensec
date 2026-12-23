// The live use index ("Targets"): whether anything used an identity night watch would freeze, read from the lane's
// events at the firing, never from the hourly inventory. Values are compared, never returned or printed.

export type UseQuery =
  | { readonly kind: "access_key"; readonly key_id: string }
  | { readonly kind: "user"; readonly arn: string }
  | { readonly kind: "role"; readonly arn: string }
  | { readonly kind: "login_profile"; readonly account: string; readonly user_name: string };

const ASSUMES: ReadonlySet<string> = new Set(["AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML"]);
const USER_ARN = /^arn:aws(?:-[a-z]+)*:iam::(\d{12}):user\/(?:[\x21-\x7e]*\/)?([\w+=,.@-]{1,64})$/;

// IAM role names are unique within an account. Session issuers can omit the role path.
const roleKey = (arn: string): string =>
  arn.replace(/^(arn:aws(?:-[a-z]+)*:iam::\d{12}:role\/)(?:[\x21-\x7e]*\/)?([\w+=,.@-]{1,64})$/, "$1$2");

function own(o: unknown, k: string): unknown {
  return typeof o === "object" && o !== null && !Array.isArray(o) && Object.hasOwn(o, k)
    ? (o as Record<string, unknown>)[k]
    : undefined;
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

type Call = { readonly at: number; readonly key: string | null };

function push<K, V>(m: Map<K, V[]>, k: K, v: V): void {
  const l = m.get(k);
  if (l === undefined) m.set(k, [v]);
  else l.push(v);
}

export class UseIndex {
  private readonly byKey = new Map<string, number[]>();
  private readonly byUser = new Map<string, number[]>();
  private readonly signIns = new Map<string, number[]>();
  /** Role ARN → each successful assume: when, by which principal, and the session key AWS returned. */
  private readonly assumes = new Map<string, (Call & { by: string | null })[]>();
  /** Role ARN → each successful call by one of its sessions. */
  private readonly sessions = new Map<string, Call[]>();

  /** Add one CloudTrail record (the `detail` AWS wrote). Records without a time, or failed calls, add nothing. */
  add(detail: unknown): void {
    const at = Date.parse(str(own(detail, "eventTime")) ?? "");
    if (Number.isNaN(at)) return;
    const err = own(detail, "errorCode");
    if (err !== undefined && err !== null) return;
    const name = str(own(detail, "eventName"));
    const u = own(detail, "userIdentity");
    const type = str(own(u, "type"));
    const arn = str(own(u, "arn"));
    const key = str(own(u, "accessKeyId"));
    const issuer = str(own(own(own(u, "sessionContext"), "sessionIssuer"), "arn"));
    if (name === "ConsoleLogin") {
      if (own(own(detail, "responseElements"), "ConsoleLogin") !== "Success") return;
      if (type === "IAMUser" && arn !== null) {
        const m = USER_ARN.exec(arn);
        if (m !== null) push(this.signIns, `${m[1]}:${m[2]}`, at);
      }
    }
    if (key !== null) push(this.byKey, key, at);
    if (type === "IAMUser" && arn !== null) push(this.byUser, arn, at);
    if (type === "AssumedRole" && issuer !== null) push(this.sessions, roleKey(issuer), { at, key });
    if (str(own(detail, "eventSource")) === "sts.amazonaws.com" && name !== null && ASSUMES.has(name)) {
      const role = str(own(own(detail, "requestParameters"), "roleArn"));
      if (role !== null) {
        const by = type === "AssumedRole" ? issuer : arn;
        const sk = str(own(own(own(detail, "responseElements"), "credentials"), "accessKeyId"));
        push(this.assumes, roleKey(role), { at, by, key: sk });
      }
    }
  }

  /** Whether anything used `q` at or after `sinceMs`; for a role, anyone but `creator` (the creating principal's ARN). */
  used(q: UseQuery, sinceMs: number, creator: string | null): boolean {
    const after = (ts: readonly number[] | undefined) => (ts ?? []).some((t) => t >= sinceMs);
    switch (q.kind) {
      case "access_key":
        return after(this.byKey.get(q.key_id));
      case "user":
        return after(this.byUser.get(q.arn));
      case "login_profile":
        return after(this.signIns.get(`${q.account}:${q.user_name}`));
      case "role": {
        const role = roleKey(q.arn);
        const assumes = (this.assumes.get(role) ?? []).filter((a) => a.at >= sinceMs);
        if (assumes.some((a) => creator === null || a.by !== creator)) return true;
        const own = new Set(assumes.flatMap((a) => (a.key === null ? [] : [a.key])));
        return (this.sessions.get(role) ?? []).some((c) => c.at >= sinceMs && (c.key === null || !own.has(c.key)));
      }
    }
  }
}
