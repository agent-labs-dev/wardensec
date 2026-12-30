import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { EID, event, evidence, finding } from "../model/__fixtures__/samples.js";
import type { EventRecord } from "../model/event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import type { KeyedHash } from "../model/primitives.js";
import { HandleTable } from "../normalise/handles.js";
import { seededRng } from "../testing/rng.js";
import { arnIndexOf, findingContainOf, runContainOf } from "./case-targets.js";

// A change check files on the full run's held record, whose handle is that run's side table, not this one's.

const keyed = (v: string) => createHash("sha256").update(`k${v}`).digest("hex").slice(0, 32) as KeyedHash;
const ROLE = "arn:aws:iam::123456789012:role/bench-b01";
const USER = "arn:aws:iam::123456789012:user/bench-b03";
const OTHER = "arn:aws:iam::123456789012:role/unrelated";

function setup(kind: EvidenceRecord["kind"] = "iam.role", type = "AWS::IAM::Role", target = ROLE, carried = target) {
  const handles = new HandleTable({ rng: seededRng(1) });
  const other = handles.resource(OTHER);
  const own = handles.resource(target);
  const base = event();
  const mk = (arn: string, t: string, handle: string): EventRecord => ({
    ...base,
    event_name: "CreateRole",
    resources: [{ type: t, arn_h: keyed(arn), handle }],
  });
  const events = [mk(OTHER, "AWS::IAM::Role", other), mk(target, type, own)];
  const index = arnIndexOf({ evidence: [], events, handles, keyed });
  const held: EvidenceRecord = {
    ...evidence(),
    kind,
    resource: { type, stable_id_h: keyed(carried), handle: other },
    material: { Arn_h: keyed(carried) },
  };
  const finding = {
    finding_id: "f/0123456789abcdef0123456789abcdef",
    resources: [{ handle: held.resource.handle as never, type, asset_class: "identity" as const }],
    evidence: [{ ref: EID, fields: [], ahash_at_eval: held.ahash }],
  };
  return { index, held, finding };
}

describe("findingContainOf on a held record", () => {
  it("names the target by the record's ARN hash, not by its handle in another run's table", () => {
    const { index, held, finding } = setup();
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets.map((t) => t.arn)).toEqual([ROLE]);
  });

  it("names a held user by its ARN hash the same way", () => {
    const { index, held, finding } = setup("iam.user", "AWS::IAM::User", USER);
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets.map((t) => t.arn)).toEqual([USER]);
  });

  it("names no target from a held record that is not a principal", () => {
    const { index, held, finding } = setup("iam.policy", "AWS::IAM::Role", ROLE);
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets ?? []).toEqual([]);
  });

  it("reads the handle as this run's own when the record is this run's", () => {
    const { index, finding } = setup();
    const out = findingContainOf(finding, index, { get: () => undefined });
    expect(out?.targets.map((t) => t.arn)).toEqual([OTHER]);
  });

  it("names no target from a held record whose ARN this run's own text does not verify", () => {
    const { index, held, finding } = setup("iam.role", "AWS::IAM::Role", ROLE, "arn:aws:iam::123456789012:role/gone");
    const out = findingContainOf(finding, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets ?? []).toEqual([]);
  });

  it("never lets a held record and this run's record that share a handle number name each other's ARN", () => {
    const { index, held, finding } = setup();
    const both = { ...finding, resources: [...finding.resources, ...finding.resources] };
    const out = findingContainOf(both, index, { get: () => undefined }, new Map([[EID, held]]));
    expect(out?.targets.map((t) => t.arn)).toEqual([ROLE]);
  });
});

describe("the targets a finding's Contain list offers", () => {
  const RUN = "01K4M0000000000000000000AA";
  const ACCOUNT = "123456789012";
  const role = (name: string) => `arn:aws:iam::${ACCOUNT}:role/${name}`;
  const session = (name: string) => `arn:aws:sts::${ACCOUNT}:assumed-role/${name}/alex`;
  const ADMIN = "corp-admin";
  const IAM_ROLE = "AWS::IAM::Role";

  // One IAM call by `caller` that names `made`, and a finding that lists the caller first, then what the call named.
  function called(o: {
    made: string[];
    caller?: string;
    rule?: string;
    title?: string;
    facts?: Finding["facts"];
    from?: EventRecord["src"]["ip_class"];
  }) {
    const handles = new HandleTable({ rng: seededRng(4) });
    const text = session(o.caller ?? ADMIN);
    const by = handles.principal(text);
    const base = event();
    const e: EventRecord = {
      ...base,
      event_name: "CreateRole",
      src: { ...base.src, ip_class: o.from ?? "org_egress" },
      principal: {
        ...base.principal,
        type: "AssumedRole",
        account: ACCOUNT as never,
        handle: by,
        arn_h: keyed(text),
        session_issuer_h: keyed(role(o.caller ?? ADMIN)),
        is_deployer: false,
      },
      resources: o.made.map((arn) => ({ type: IAM_ROLE, arn_h: keyed(arn), handle: handles.resource(arn) })),
    };
    const f: Finding = {
      ...finding(),
      rule_id: o.rule ?? "V-003",
      title: o.title ?? "IAM role created",
      facts: o.facts ?? { code: "NEW_ROLE_BY_NON_DEPLOYER" },
      resources: [
        { handle: by, type: "AssumedRole", asset_class: "identity" },
        ...e.resources.map((r) => ({ handle: r.handle, type: r.type, asset_class: "identity" as const })),
      ],
      evidence: [{ ref: e.tid, fields: [], ahash_at_eval: "a".repeat(64) }],
    } as Finding;
    return { index: arnIndexOf({ evidence: [], events: [e], handles, keyed }), f, e, by, handles };
  }
  const offered = (
    w: Pick<ReturnType<typeof called>, "index" | "f" | "e">,
    more?: Parameters<typeof runContainOf>[6],
  ) =>
    runContainOf(
      RUN,
      "b".repeat(64),
      [w.f],
      w.index,
      { get: (t) => (t === w.e.tid ? w.e : undefined) },
      undefined,
      more,
    ).findings[0];
  const arns = (x: ReturnType<typeof offered>) => x?.targets.map((t) => (t.cloud === "aws" ? t.arn : t.cloud));

  it("leaves out Warden's own roles and the administrator who made the role", () => {
    const w = called({ made: [role("backdoor"), role("Wardensec-Hub-ReadOnly"), role("path/wardensec-act")] });
    // Every one of them is a verified ARN the finding names.
    expect(findingContainOf(w.f, w.index, { get: () => w.e })?.targets.map((t) => t.arn)).toEqual([
      role(ADMIN),
      role("backdoor"),
      role("Wardensec-Hub-ReadOnly"),
      role("path/wardensec-act"),
    ]);
    expect(arns(offered(w))).toEqual([role("backdoor")]);
  });

  it("offers no target, and keeps the trail events, when only Warden's role and the caller are named", () => {
    const x = offered(called({ made: [role("Wardensec-Hub-ReadOnly")] }));
    expect(x?.targets).toEqual([]);
    expect(x?.trail_events).toHaveLength(1);
  });

  it("still offers a principal that is the suspect itself", () => {
    const suspect = called({
      made: [],
      caller: "stolen-role",
      rule: "V-017a",
      title: "Principal active from a network it has never used",
      facts: { code: "SESSION_OFF_NETWORK" },
    });
    const w = findingContainOf(suspect.f, suspect.index, { get: () => suspect.e });
    expect(w?.targets.map((t) => t.arn)).toEqual([role("stolen-role")]);
    expect(arns(offered(suspect))).toEqual([role("stolen-role")]);
    // A caller that changed itself is what the finding is about.
    expect(arns(offered(called({ made: [role(ADMIN)] })))).toEqual([role(ADMIN)]);
  });

  it.each(["unknown", "aws_cloud", "tor_exit", "known_bad"] as const)(
    "still offers the caller of a call from outside the estate's own network (%s)",
    (from) => {
      const w = called({ made: [role("backdoor"), role("Wardensec-Hub-ReadOnly")], from });
      expect(arns(offered(w))).toEqual([role(ADMIN), role("backdoor")]);
    },
  );

  it("still offers the caller when this run did not read the cited call", () => {
    const w = called({ made: [role("backdoor"), role("Wardensec-Hub-ReadOnly")] });
    const x = runContainOf(RUN, "b".repeat(64), [w.f], w.index, { get: () => undefined }).findings[0];
    expect(arns(x)).toEqual([role(ADMIN), role("backdoor")]);
  });

  it("filters a row carried from an older board the same way", () => {
    const w = called({ made: [role("backdoor")] });
    const target = (arn: string) => ({
      cloud: "aws" as const,
      account: ACCOUNT as never,
      region: "global" as const,
      type: "iam.role" as const,
      arn: arn as never,
    });
    const before = {
      finding_id: w.f.finding_id as never,
      targets: [target(role(`team/${ADMIN}`)), target(role("backdoor")), target(role("Wardensec-Witness"))],
      trail_events: [],
    };
    const carried = { made: new Set<string>(), contain: new Map([[w.f.finding_id as string, before]]) };
    const named = new Map([
      [`${w.by}|AssumedRole`, session(ADMIN)],
      [`${w.e.resources[0]?.handle}|${IAM_ROLE}`, role("backdoor")],
    ]);
    const names = new Map([[w.f.finding_id as string, named]]);
    expect(arns(offered(w, { carried: { ...carried, names } }))).toEqual([role("backdoor")]);
    // With no name for the caller, only Warden's own role can be told.
    expect(arns(offered(w, { carried }))).toEqual([role(`team/${ADMIN}`), role("backdoor")]);
  });

  it.each(["org_egress", "unknown"] as const)("never offers a role the deploy path used (%s)", (from) => {
    const w = called({ made: [role("backdoor")], caller: "customer-ci-deploy", from });
    const e = { ...w.e, principal: { ...w.e.principal, is_deployer: true } };
    const index = arnIndexOf({ evidence: [], events: [e], handles: w.handles, keyed });
    // The role's ARN is verified by its session's issuer, and only that hash names it.
    expect(index.byHash.get(keyed(role("customer-ci-deploy")))?.arn).toBe(role("customer-ci-deploy"));
    expect(arns(offered({ ...w, e, index }))).toEqual([role("backdoor")]);
  });

  describe("on a key minted for another user", () => {
    const user = (name: string) => `arn:aws:iam::${ACCOUNT}:user/${name}`;
    const IAM_USER = "AWS::IAM::User";
    const TITLE = "Access key minted on another user";

    // The caller mints a key on `owner`. The finding names the caller first, by its principal's resource type.
    function minted(o: {
      caller: string;
      type: "IAMUser" | "AssumedRole";
      owner?: string;
      from?: EventRecord["src"]["ip_class"];
      code?: "mint" | "burst";
      own?: number;
    }) {
      const handles = new HandleTable({ rng: seededRng(6) });
      const text = o.type === "IAMUser" ? user(o.caller) : session(o.caller);
      const by = handles.principal(text);
      const owner = handles.resource(user(o.owner ?? "victim"));
      const base = event();
      const { session_issuer_h: _, ...principal } = base.principal;
      const e: EventRecord = {
        ...base,
        src: { ...base.src, ip_class: o.from ?? "org_egress" },
        principal: {
          ...principal,
          type: o.type,
          account: ACCOUNT as never,
          handle: by,
          arn_h: keyed(text),
          ...(o.type === "AssumedRole" ? { session_issuer_h: keyed(role(o.caller)) } : {}),
        },
        resources: [{ type: IAM_USER, arn_h: keyed(user(o.owner ?? "victim")), handle: owner }],
      };
      const callerType = o.type === "IAMUser" ? IAM_USER : "AWS::STS::AssumedRole";
      const f = {
        ...finding(),
        rule_id: "V-004",
        title: TITLE,
        facts: {
          code: o.code ?? "mint",
          principal_type: o.type,
          ...(o.code === "burst"
            ? { keys_created: 3, cross_user_mints: 3 - (o.own ?? 0) }
            : { cross_user: o.owner !== o.caller }),
        },
        resources: [
          { handle: by, type: callerType, asset_class: "identity" },
          { handle: owner, type: IAM_USER, asset_class: "identity" },
        ],
        evidence: [{ ref: e.tid, fields: [], ahash_at_eval: "a".repeat(64) }],
      } as Finding;
      return { index: arnIndexOf({ evidence: [], events: [e], handles, keyed }), f, e, by, owner, handles, callerType };
    }

    it.each([
      ["an administrator user", "IAMUser", "mint"],
      ["an administrator's session", "AssumedRole", "mint"],
      ["an administrator user", "IAMUser", "burst"],
    ] as const)("leaves out %s at work and offers the key's owner (%s, %s)", (_, type, code) => {
      expect(arns(offered(minted({ caller: ADMIN, type, code })))).toEqual([user("victim")]);
    });

    it.each(["unknown", "aws_cloud", "tor_exit", "known_bad"] as const)(
      "still offers the caller from outside the estate's own network (%s)",
      (from) => {
        expect(arns(offered(minted({ caller: ADMIN, type: "IAMUser", from })))).toEqual([user(ADMIN), user("victim")]);
        expect(arns(offered(minted({ caller: ADMIN, type: "AssumedRole", from })))).toEqual([
          role(ADMIN),
          user("victim"),
        ]);
      },
    );

    it("still offers the caller when the mint was not read, or when the key is the caller's own", () => {
      const w = minted({ caller: ADMIN, type: "IAMUser" });
      const x = runContainOf(RUN, "b".repeat(64), [w.f], w.index, { get: () => undefined }).findings[0];
      expect(arns(x)).toEqual([user(ADMIN), user("victim")]);
      expect(arns(offered(minted({ caller: ADMIN, type: "IAMUser", owner: ADMIN })))).toEqual([user(ADMIN)]);
    });

    it("still offers a caller who minted one key of a burst on itself, by another run's handle", () => {
      const w = minted({ caller: ADMIN, type: "IAMUser", code: "burst", own: 1 });
      const [by, owner] = w.f.resources;
      const f = { ...w.f, resources: [by, { ...owner, handle: "res-900" }] } as Finding;
      expect(arns(offered({ ...w, f }))).toEqual([user(ADMIN)]);
    });

    it("tells the caller from the owner on a carried row by the names its board gave them", () => {
      const w = minted({ caller: ADMIN, type: "IAMUser" });
      const before = findingContainOf(w.f, w.index, { get: () => w.e });
      const names = new Map([
        [
          w.f.finding_id as string,
          new Map([
            [`${w.by}|${w.callerType}`, user(ADMIN)],
            [`${w.owner}|${IAM_USER}`, user("victim")],
          ]),
        ],
      ]);
      const contain = new Map([[w.f.finding_id as string, before as never]]);
      expect(arns(offered(w, { carried: { made: new Set<string>(), contain, names } }))).toEqual([user("victim")]);
    });
  });
});
