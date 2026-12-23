import { describe, expect, it } from "vitest";
import { type EventRecord, EventRecord as EventRecordSchema } from "../model/index.js";
import { ACCOUNT, event } from "../rules/__fixtures__/estate.js";
import { linkEvents } from "./events.js";
import { inheritOrigins, ORIGIN_WINDOW_MS, originClass } from "./ipclass.js";

// Intelligence `from_outside`: a call with invokedBy inherits the class of the originating call when the trail carries
// it; a stack's writes inherit the CreateStack caller's class.
const ROLE_H = "aa".repeat(16);
const OTHER_ROLE_H = "bb".repeat(16);
const CAROL_H = "cc".repeat(16);
const T = "2026-09-08T03:00:00Z";
const plus = (min: number) => new Date(Date.parse(T) + min * 60_000).toISOString();
let n = 0;
const tid = () => `t/${(n++).toString(16).padStart(8, "0")}-1234-4abc-8def-0123456789ab`;

function stackCall(o: {
  name?: string;
  at?: number;
  role_h?: string;
  ip?: EventRecord["src"]["ip_class"];
  account?: string;
  principal_h?: string;
  error?: string;
}) {
  return event({
    tid: tid(),
    source: "cloudformation.amazonaws.com",
    name: o.name ?? "CreateStack",
    time: plus(o.at ?? 0),
    ip_class: o.ip ?? "tor_exit",
    principal_h: o.principal_h ?? CAROL_H,
    ...(o.account === undefined ? {} : { account: o.account }),
    ...(o.error === undefined ? {} : { error_code: o.error }),
    request: o.role_h === undefined ? {} : { roleARN_h: o.role_h },
  });
}

function stackWrite(o: {
  at?: number;
  issuer_h?: string;
  principal_h?: string;
  invoked_by?: string;
  account?: string;
}) {
  return event({
    tid: tid(),
    source: "iam.amazonaws.com",
    name: "CreateRole",
    time: plus(o.at ?? 5),
    type: "AssumedRole",
    ip_class: "aws_service",
    principal_h: o.principal_h ?? "dd".repeat(16),
    ...(o.issuer_h === undefined ? {} : { session_issuer_h: o.issuer_h }),
    invoked_by: o.invoked_by ?? "cloudformation.amazonaws.com",
    ...(o.account === undefined ? {} : { account: o.account }),
  });
}

describe("origin inheritance", () => {
  it("gives a stack's write, through the passed service role, the class and tid of the CreateStack call", () => {
    const call = stackCall({ role_h: ROLE_H });
    const out = inheritOrigins([call, stackWrite({ issuer_h: ROLE_H })]);
    expect(out[1]?.src).toMatchObject({ ip_class: "aws_service", origin_class: "tor_exit", origin_tid: call.tid });
    expect(originClass(out[1] as EventRecord)).toBe("tor_exit");
    expect(EventRecordSchema.safeParse(out[1]).success).toBe(true);
    // The originating call keeps its own class and gains nothing.
    expect(out[0]?.src.origin_class).toBeUndefined();
    expect(originClass(out[0] as EventRecord)).toBe("tor_exit");
  });

  it("links a stack run on the caller's own credentials by the caller", () => {
    const call = stackCall({ principal_h: CAROL_H, ip: "org_egress" });
    const out = inheritOrigins([call, stackWrite({ principal_h: CAROL_H })]);
    expect(out[1]?.src.origin_class).toBe("org_egress");
  });

  it("takes the latest originating call before the write, within the window, in the same account", () => {
    const early = stackCall({ at: 0, role_h: ROLE_H, ip: "org_egress" });
    const late = stackCall({ name: "UpdateStack", at: 3, role_h: ROLE_H, ip: "known_bad" });
    const after = stackCall({ at: 10, role_h: ROLE_H, ip: "unknown" });
    expect(inheritOrigins([after, late, early, stackWrite({ at: 5, issuer_h: ROLE_H })]).at(-1)?.src.origin_tid).toBe(
      late.tid,
    );
    const stale = stackCall({ at: -(ORIGIN_WINDOW_MS / 60_000) - 1, role_h: ROLE_H });
    expect(inheritOrigins([stale, stackWrite({ issuer_h: ROLE_H })]).at(-1)?.src.origin_class).toBeUndefined();
    const elsewhere = stackCall({ role_h: ROLE_H, account: "210987654321" });
    expect(inheritOrigins([elsewhere, stackWrite({ issuer_h: ROLE_H })]).at(-1)?.src.origin_class).toBeUndefined();
  });

  it("inherits nothing when the trail does not carry the originating call", () => {
    const unrelated = stackCall({ role_h: OTHER_ROLE_H });
    const failed = stackCall({ role_h: ROLE_H, error: "AccessDenied" });
    const out = inheritOrigins([unrelated, failed, stackWrite({ issuer_h: ROLE_H })]);
    expect(out.at(-1)?.src.origin_class).toBeUndefined();
    expect(originClass(out.at(-1) as EventRecord)).toBe("aws_service");
  });

  it("never touches a call some other service invoked, or one nothing invoked", () => {
    const call = stackCall({ role_h: ROLE_H });
    const other = stackWrite({ issuer_h: ROLE_H, invoked_by: "lambda.amazonaws.com" });
    const plain = { ...stackWrite({ issuer_h: ROLE_H }) };
    delete plain.invoked_by;
    const out = inheritOrigins([call, other, plain]);
    expect(out[1]?.src.origin_class).toBeUndefined();
    expect(out[2]?.src.origin_class).toBeUndefined();
  });

  it("is applied by linkEvents", () => {
    const call = stackCall({ role_h: ROLE_H });
    expect(linkEvents([call, stackWrite({ issuer_h: ROLE_H })]).at(-1)?.src.origin_tid).toBe(call.tid);
    expect(ACCOUNT).toMatch(/^[0-9]{12}$/);
  });
});
