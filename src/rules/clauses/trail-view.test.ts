import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { assumeRoleEvent, spokeSideAssumeRoleEvent } from "../../collectors/aws/__fixtures__/assume-role-event.js";
import { PrincipalType, SessionIssuerType } from "../../model/event.js";
import type { EventRecord, IpClass } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type EventContext, normaliseCloudTrailRecord } from "../../normalise/events.js";
import { HandleTable } from "../../normalise/handles.js";
import { IpClassifier, isPrivateAddress, parseIp } from "../../normalise/ipclass.js";
import { TITLES as V003_TITLES } from "../core/V-003.js";
import { TITLES as V004_TITLES } from "../core/V-004.js";
import { TITLES as V017A_TITLES } from "../core/V-017a.js";
import {
  ACCT,
  AWS_IP,
  at,
  BAD_IP,
  corpus,
  createAccessKey,
  EGRESS,
  EGRESS_IP,
  ESTATE_VPCE,
  event,
  INSTANCE,
  instanceCall,
  OTHER_ACCT,
  PUBLIC_IP,
  type Raw,
  role,
  TOR_IP,
  user,
} from "./__fixtures__/trail.js";
import { addressKind } from "./ip.js";
import {
  type Inventory,
  ISSUER_TYPES,
  type Keyer,
  PRINCIPAL_TYPES,
  runInventory,
  type TrailView,
  trailViewOfRaw,
  trailViewOfRecord,
} from "./trail-view.js";
import { CHAIN_WINDOW_S, chainClause, chainStep, V003_CHAIN_TITLE } from "./V-003.js";
import { mintedOnAnother, mintRelation, V004_CROSS_USER_TITLE } from "./V-004.js";
import { hostileClause, offHostClause, V017A_HOSTILE_TITLE, V017A_OFF_HOST_TITLE } from "./V-017a.js";

// (`REWITNESS`): each order-eligible rule's defining clause is a pure function over `TrailView` and an `Inventory`. The
// scanner calls it with the view of its normalised record and its run's classes; the verifier with the view of the
// AWS-delivered record and its conservative inventory. The two views are held equal here over every CloudTrail fixture,
// so a clause cannot answer differently for the scanner and the verifier on one event.

const keyed = keyedHasher();
const classifier = (): IpClassifier => {
  const c = IpClassifier.from([EGRESS], [], [], [ESTATE_VPCE], ["198.18.0.0/15"], ["192.0.2.64/28"], [`${BAD_IP}/32`]);
  return c;
};

function scanner(): { ctx: EventContext; handles: HandleTable } {
  const handles = new HandleTable({ rng: seededRng(7) });
  return {
    handles,
    ctx: { keyed, handles, ipClass: classifier(), orgAccounts: new Set([ACCT]), deployerPrincipals: [] },
  };
}

/** The scanner's keyer: the same keyed hash and handle table its normaliser used. */
function keyerOf(handles: HandleTable): Keyer {
  return { id: keyed, name: (v) => handles.principal(v) };
}

const IDENTITY: Keyer = { id: (v) => v, name: (v) => v };

/** A test-time stand-in for the verifier's inventory: the same classifier over the raw address and endpoint. */
function rawInventory(raw: Raw, owner: Inventory["keyOwner"] = () => null, fresh = true): Inventory {
  const c = classifier();
  const identity = (raw.userIdentity ?? {}) as Raw;
  return {
    ipClass: () =>
      c.classify(
        String(raw.sourceIPAddress ?? ""),
        typeof identity.invokedBy === "string" && identity.invokedBy !== "" ? identity.invokedBy : undefined,
        typeof raw.vpcEndpointId === "string" ? raw.vpcEndpointId : undefined,
      ),
    keyOwner: owner,
    tor_list_fresh: fresh,
  };
}

function normalised(raw: Raw): { record: EventRecord; handles: HandleTable } {
  const { ctx, handles } = scanner();
  const r = normaliseCloudTrailRecord(raw, ctx);
  if (!r.ok) throw new Error(`fixture did not normalise: ${r.detail}`);
  return { record: r.record, handles };
}

function fixtures(): Raw[] {
  return [
    ...corpus(),
    assumeRoleEvent() as unknown as Raw,
    spokeSideAssumeRoleEvent() as unknown as Raw,
    assumeRoleEvent({ sourceIPAddress: "10.0.0.8", vpcEndpointId: ESTATE_VPCE } as never) as unknown as Raw,
  ];
}

function rawView(raw: Raw): TrailView {
  const v = trailViewOfRaw(raw, IDENTITY);
  if (v === null) throw new Error("fixture has no view");
  return v;
}

describe("TrailView: the scanner's view and the verifier's view of one record", () => {
  it("are equal over every CloudTrail fixture", () => {
    const all = fixtures();
    expect(all.length).toBeGreaterThanOrEqual(40);
    for (const raw of all) {
      const { record, handles } = normalised(raw);
      expect(trailViewOfRaw(raw, keyerOf(handles)), String(raw.eventID)).toEqual(trailViewOfRecord(record));
    }
  });

  it("carry the endpoint and the invoker", () => {
    const vpce = trailViewOfRecord(normalised(instanceCall("10.1.2.3", { vpcEndpointId: ESTATE_VPCE })).record);
    expect(vpce.vpc_endpoint).toBe(true);
    expect(vpce.source.address).toBe("ipv4_private");
    const plain = trailViewOfRecord(normalised(instanceCall(PUBLIC_IP)).record);
    expect(plain.vpc_endpoint).toBe(false);
    expect(plain.invoked_by).toBeNull();
    expect(plain.source.address).toBe("ipv4_public");
    const invoked = trailViewOfRaw(
      instanceCall("ec2.amazonaws.com", {
        userIdentity: { ...role("web-node", INSTANCE), invokedBy: "ec2.amazonaws.com" },
      }),
      IDENTITY,
    );
    expect(invoked?.invoked_by).toBe("ec2.amazonaws.com");
    expect(invoked?.source.address).toBe("none");
    expect(trailViewOfRaw(instanceCall("2001:db8::7"), IDENTITY)?.source.address).toBe("ipv6");
  });

  it("refuse a record a clause cannot read, and never throw", () => {
    for (const bad of [
      null,
      7,
      "x",
      [],
      {},
      event({ eventID: "not-a-uuid" }),
      event({ eventTime: "yesterday" }),
      event({ recipientAccountId: undefined }),
      event({ awsRegion: "" }),
      event({ eventSource: "evil.example" }),
      event({ eventName: 3 }),
    ]) {
      expect(trailViewOfRaw(bad, IDENTITY)).toBeNull();
    }
    const odd = event({ userIdentity: { type: { toString: 1 }, sessionContext: [1] }, responseElements: "x" });
    expect(trailViewOfRaw(odd, IDENTITY)?.caller.type).toBe("Unknown");
  });

  it("reads own fields only: an inherited property is not a field", () => {
    const proto = { userName: "planted" };
    const params = Object.create(proto) as Raw;
    expect(trailViewOfRaw(event({ requestParameters: params }), IDENTITY)?.target_user).toBeNull();
  });

  it("keeps the model's closed enums", () => {
    expect([...PRINCIPAL_TYPES]).toEqual(PrincipalType.options);
    expect([...ISSUER_TYPES]).toEqual(SessionIssuerType.options);
  });

  it("names address kinds exactly as the normaliser parses them", () => {
    const samples = [
      PUBLIC_IP,
      " 203.0.113.9 ",
      "10.0.0.1",
      "172.15.0.1",
      "172.16.0.1",
      "172.31.255.255",
      "172.32.0.1",
      "192.168.1.1",
      "100.63.0.1",
      "100.64.0.1",
      "100.127.0.1",
      "100.128.0.1",
      "169.254.169.254",
      "127.0.0.1",
      "256.1.1.1",
      "1.2.3",
      "01.2.3.4",
      "::1",
      "fe80::1",
      "2001:db8::",
      "2001:db8:0:0:0:0:0:1",
      "1:2:3:4:5:6:7:8:9",
      "::ffff:10.0.0.1",
      "::ffff:999.0.0.1",
      "1::2::3",
      "12345::",
      "AWS Internal",
      "s3.amazonaws.com",
      "",
    ];
    for (const s of samples) {
      const ip = parseIp(s.trim());
      const expected =
        ip === null ? "none" : ip.v === 6 ? "ipv6" : isPrivateAddress(s) ? "ipv4_private" : "ipv4_public";
      expect(addressKind(s), s).toBe(expected);
    }
  });
});

describe("the clauses are the rules' definitions", () => {
  it("each clause's title is its rule's title", () => {
    expect(V004_CROSS_USER_TITLE).toBe(V004_TITLES.cross_user);
    expect(V003_CHAIN_TITLE).toBe(V003_TITLES.chain);
    expect(Object.values(V017A_TITLES)).toContain(V017A_OFF_HOST_TITLE);
    expect(Object.values(V017A_TITLES)).toContain(V017A_HOSTILE_TITLE);
  });

  it("the rule modules call their clauses", () => {
    const src = (f: string) => readFileSync(join(__dirname, "..", "core", f), "utf8");
    expect(src("V-003.ts")).toMatch(/chainStep\(createView, trailViewOfRecord\(s\)\)/);
    expect(src("V-004.ts")).toMatch(/mintRelation\(\s*trailViewOfRecord\(e\)/);
    expect(src("V-017a.ts")).toMatch(/hostileClause\(trailViewOfRecord\(e\), inv\)/);
    expect(src("V-017a.ts")).toMatch(/offHostClause\(trailViewOfRecord\(e\), inv\)/);
  });

  it("are package-free: only relative clause imports and type-only model imports", () => {
    for (const f of ["trail-view.ts", "ip.ts", "V-003.ts", "V-004.ts", "V-017a.ts"]) {
      const text = readFileSync(join(__dirname, f), "utf8");
      for (const m of text.matchAll(/^import\s+(type\s+)?[^;]*?from\s+"([^"]+)";/gms)) {
        const isType = m[1] !== undefined;
        const spec = m[2] as string;
        expect(spec.startsWith("./") || (isType && spec.startsWith("../../model/")), `${f}: ${spec}`).toBe(true);
      }
    }
  });

  it("answer the same for the scanner's inventory and a raw one over every fixture", () => {
    for (const raw of fixtures()) {
      const { record } = normalised(raw);
      const scan = trailViewOfRecord(record);
      const run = runInventory([record]);
      const ver = rawView(raw);
      const inv = rawInventory(raw);
      expect(offHostClause(ver, inv), String(raw.eventID)).toEqual(offHostClause(scan, run));
      expect(hostileClause(ver, inv), String(raw.eventID)).toEqual(hostileClause(scan, run));
    }
  });
});

describe("V-004: access key minted on another user", () => {
  const owner =
    (name: string): Inventory["keyOwner"] =>
    () => ({ arn: `arn:aws:iam::${ACCT}:user/${name}` });

  it("holds when the key's user is not the caller, or the caller is not an IAM user", () => {
    const other = createAccessKey(user("alice"), "bob");
    expect(mintedOnAnother(rawView(other), rawInventory(other, owner("bob")))).toEqual({ holds: true });
    const byRole = createAccessKey(role("deployer"), "bob");
    expect(mintedOnAnother(rawView(byRole), rawInventory(byRole))).toEqual({ holds: true });
  });

  it("does not hold for one's own key, an unresolved owner, a failed call or another call", () => {
    const self = createAccessKey(user("alice"), null);
    expect(mintedOnAnother(rawView(self), rawInventory(self, owner("alice")))).toEqual({
      holds: false,
      why: "own_key",
    });
    expect(mintedOnAnother(rawView(self), rawInventory(self))).toEqual({ holds: false, why: "owner_unknown" });
    const failed = createAccessKey(user("alice"), "bob", { errorCode: "AccessDenied" });
    expect(mintedOnAnother(rawView(failed), rawInventory(failed, owner("bob")))).toEqual({
      holds: false,
      why: "not_a_mint",
    });
    const list = event({});
    expect(mintedOnAnother(rawView(list), rawInventory(list, owner("bob")))).toEqual({
      holds: false,
      why: "not_a_mint",
    });
  });

  it("names the relation as the rule did: an owner whose ARN is unknown is another's", () => {
    const v = rawView(createAccessKey(user("alice"), "bob"));
    expect(mintRelation(v, { ...rawInventory({}), keyOwner: () => ({ arn: null }) })).toBe("other");
    expect(mintRelation(v, { ...rawInventory({}), keyOwner: () => null })).toBe("unknown");
    expect(mintRelation(rawView(event({})), rawInventory({}))).toBeNull();
  });
});

describe("V-017a: instance-role credentials used away from their instance", () => {
  const verdict = (raw: Raw, inv?: Inventory) => offHostClause(rawView(raw), inv ?? rawInventory(raw));

  it("fires from a public IPv4 literal outside the estate and AWS", () => {
    expect(verdict(instanceCall(PUBLIC_IP))).toEqual({ holds: true, bars: [] });
    expect(verdict(instanceCall(TOR_IP))).toEqual({ holds: true, bars: [] });
  });

  it("does not hold from the estate's egress, its endpoint, AWS's ranges, a service, or for a non-instance session", () => {
    expect(verdict(instanceCall(EGRESS_IP)).holds).toBe(false);
    expect(verdict(instanceCall("10.1.2.3", { vpcEndpointId: ESTATE_VPCE })).holds).toBe(false);
    expect(verdict(instanceCall(AWS_IP)).holds).toBe(false);
    expect(verdict(instanceCall("AWS Internal")).holds).toBe(false);
    expect(
      verdict(
        instanceCall(PUBLIC_IP, { userIdentity: { ...role("web-node", INSTANCE), invokedBy: "ec2.amazonaws.com" } }),
      ).holds,
    ).toBe(false);
    expect(verdict(event({ userIdentity: role("web-node") })).holds).toBe(false);
  });

  it("holds but never fires autonomously from an endpoint, a private or IPv6 source, a known-bad hit or a failed lookup", () => {
    expect(verdict(instanceCall(PUBLIC_IP, { vpcEndpointId: "vpce-0bbbbbbbbbbbbbbbb" }))).toEqual({
      holds: true,
      bars: ["vpc_endpoint"],
    });
    expect(verdict(instanceCall("10.1.2.3"))).toEqual({ holds: true, bars: ["private_source"] });
    expect(verdict(instanceCall("2001:db8::7"))).toEqual({ holds: true, bars: ["ipv6_source"] });
    expect(verdict(instanceCall(BAD_IP))).toEqual({ holds: true, bars: ["known_bad_not_reproved"] });
    const down: Inventory = { ...rawInventory({}), ipClass: () => "unavailable" };
    expect(verdict(instanceCall(PUBLIC_IP), down)).toEqual({ holds: true, bars: ["inventory_unavailable"] });
    expect(verdict(event({ userIdentity: role("web-node") }), down)).toEqual({ holds: false, bars: [] });
  });

  it("bars a session whose issuer is not a role", () => {
    const fed = instanceCall(PUBLIC_IP, {
      userIdentity: { ...role("web-node", INSTANCE), type: "FederatedUser" },
    });
    expect(verdict(fed)).toEqual({ holds: true, bars: ["not_a_role_session"] });
  });
});

describe("V-017a: calls answered from a Tor exit or a known-bad address", () => {
  const verdict = (raw: Raw, fresh = true) => hostileClause(rawView(raw), rawInventory(raw, undefined, fresh));
  const login = (outcome: string) =>
    event({
      sourceIPAddress: TOR_IP,
      eventSource: "signin.amazonaws.com",
      eventName: "ConsoleLogin",
      responseElements: { ConsoleLogin: outcome },
    });

  it("fires on an answered call or a successful sign-in from a Tor exit", () => {
    expect(verdict(event({ sourceIPAddress: TOR_IP }))).toEqual({ holds: true, bars: [] });
    expect(verdict(login("Success"))).toEqual({ holds: true, bars: [] });
  });

  it("does not hold for a refused call, a failed sign-in, a service's call or an ordinary address", () => {
    expect(verdict(event({ sourceIPAddress: TOR_IP, errorCode: "AccessDenied" })).holds).toBe(false);
    expect(verdict(login("Failure")).holds).toBe(false);
    expect(verdict(event({ sourceIPAddress: PUBLIC_IP })).holds).toBe(false);
    expect(
      verdict(event({ sourceIPAddress: TOR_IP, userIdentity: { ...user("alice"), invokedBy: "s3.amazonaws.com" } }))
        .holds,
    ).toBe(false);
  });

  it("holds a known-bad hit for a keeper, and only rehearses on a stale Tor list", () => {
    expect(verdict(event({ sourceIPAddress: BAD_IP }))).toEqual({ holds: true, bars: ["known_bad_not_reproved"] });
    expect(verdict(event({ sourceIPAddress: TOR_IP }), false)).toEqual({ holds: true, bars: ["tor_list_stale"] });
  });

  it("re-proves nothing when the inventory cannot rule out the estate's own egress", () => {
    const v = rawView(event({ sourceIPAddress: TOR_IP }));
    expect(hostileClause(v, { ...rawInventory({}), ipClass: () => "unavailable" })).toEqual({ holds: false, bars: [] });
  });
});

describe("V-003: IAM user privileged or credentialed within 15 minutes of creation", () => {
  const create = rawView(event({ eventName: "CreateUser", readOnly: false, requestParameters: { userName: "eve" } }));
  const step = (name: string, seconds: number, over: Raw = {}) =>
    rawView(
      event({
        eventName: name,
        readOnly: false,
        requestParameters: { userName: "eve" },
        eventTime: at(seconds),
        ...over,
      }),
    );

  it("holds for each privileging or credentialing call on the same user up to 900 s after", () => {
    expect(CHAIN_WINDOW_S).toBe(900);
    for (const name of [
      "AttachUserPolicy",
      "PutUserPolicy",
      "AddUserToGroup",
      "CreateAccessKey",
      "CreateLoginProfile",
    ]) {
      expect(chainClause(create, step(name, 1)), name).toBe(true);
      expect(chainClause(create, step(name, 900)), name).toBe(true);
    }
  });

  it("does not hold at the creation instant, after 900 s, before it, or for another user, account or call", () => {
    expect(chainClause(create, step("CreateLoginProfile", 0))).toBe(false);
    expect(chainClause(create, step("CreateLoginProfile", 901))).toBe(false);
    expect(chainClause(create, step("CreateLoginProfile", -5))).toBe(false);
    expect(chainClause(create, step("CreateLoginProfile", 10, { requestParameters: { userName: "frank" } }))).toBe(
      false,
    );
    expect(chainClause(create, step("CreateLoginProfile", 10, { recipientAccountId: OTHER_ACCT }))).toBe(false);
    expect(chainClause(create, step("CreateLoginProfile", 10, { errorCode: "EntityAlreadyExists" }))).toBe(false);
    expect(chainClause(create, step("UpdateUser", 10))).toBe(false);
    expect(chainStep(create, step("UpdateUser", 10))).toBe(true);
  });

  it("needs a successful creation that names its user", () => {
    const nameless = rawView(event({ eventName: "CreateUser", readOnly: false }));
    expect(chainClause(nameless, step("CreateLoginProfile", 10))).toBe(false);
    const failed = rawView(
      event({ eventName: "CreateUser", readOnly: false, requestParameters: { userName: "eve" }, errorCode: "x" }),
    );
    expect(chainClause(failed, step("CreateLoginProfile", 10))).toBe(false);
  });

  it("agrees between the scanner's handles and the verifier's raw names", () => {
    const rawCreate = event({ eventName: "CreateUser", readOnly: false, requestParameters: { userName: "eve" } });
    const rawStep = event({
      eventName: "CreateLoginProfile",
      readOnly: false,
      requestParameters: { userName: "eve" },
      eventTime: at(60),
    });
    const { ctx } = scanner();
    const a = normaliseCloudTrailRecord(rawCreate, ctx);
    const b = normaliseCloudTrailRecord(rawStep, ctx);
    if (!a.ok || !b.ok) throw new Error("did not normalise");
    expect(chainClause(trailViewOfRecord(a.record), trailViewOfRecord(b.record))).toBe(true);
    expect(chainClause(rawView(rawCreate), rawView(rawStep))).toBe(true);
  });
});

describe("runInventory", () => {
  it("answers the class the normaliser gave each event and unavailable for an event it was not given", () => {
    const { record } = normalised(instanceCall(TOR_IP));
    const inv = runInventory([record]);
    expect(inv.ipClass(trailViewOfRecord(record))).toBe<IpClass>("tor_exit");
    expect(inv.ipClass({ ...trailViewOfRecord(record), event_id: "t/other" })).toBe("unavailable");
    expect(inv.keyOwner(trailViewOfRecord(record))).toBeNull();
    expect(inv.tor_list_fresh).toBe(true);
  });
});
