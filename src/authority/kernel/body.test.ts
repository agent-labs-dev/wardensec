import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import {
  AUTHORITY_CLASSES,
  AUTHORITY_CTX,
  AUTHORITY_KINDS,
  type AuthorityClass,
  type AuthorityKind,
  type BodyHeader,
  type ChainView,
  checkLink,
  checkPlacement,
  checkWindow,
  FLOATING_CLASSES,
  HEADER_FIELDS,
  isBase64Url,
  KIND_CLASSES,
  type KindClass,
  type LinkKind,
  linkKindFor,
  linkKindForClass,
  linkKindOf,
  linkKindsOf,
  MAX_SIGN_SPAN_MS,
  type Placement,
  readBody,
  WINDOW_BEFORE_CREATED_MS,
} from "./body.js";
import { canon } from "./canon.js";
import { type AwsInstant, formatUtcSeconds } from "./clock.js";

// The body header and its link kinds. Every signed body opens with the same header: the domain tag, the kind, where it
// belongs (instance, hub account, generation, epoch), how it links to the accepted chain, when it was drafted and by
// whom. The header is attacker-controlled text until it passes these checks; a refusal names a reason word and, for a
// schema fault, which header field (a name from our own list).

const S = 1000;
const T0 = Date.UTC(2026, 9, 3, 12, 0, 0);
const H = (c: string) => c.repeat(64);

const HEADER: Readonly<Record<string, unknown>> = {
  ctx: AUTHORITY_CTX,
  kind: "suppress",
  instance_id: "prod-1",
  hub_account_id: "111122223333",
  generation: 1,
  epoch: 1,
  epoch_root: H("a"),
  link: { prev: { seq: 7, hash: H("b") } },
  created: formatUtcSeconds(T0),
  sign_by: formatUtcSeconds(T0 + 900 * S),
  actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3",
  nonce: "AAAAAAAAAAAAAAAAAAAAAA",
  note: "False positive on the build runner.",
};

function body(over: Record<string, unknown> = {}, drop: string[] = []): string {
  const b: Record<string, unknown> = { ...HEADER, ...over };
  for (const k of drop) delete b[k];
  return canon(b);
}

function header(over: Record<string, unknown> = {}): BodyHeader {
  const r = readBody(body(over));
  if (!r.ok) throw new Error(`header refused: ${r.reason} ${r.field ?? ""}`);
  return r.header;
}

function refusal(text: string): string {
  const r = readBody(text);
  return r.ok ? "ok" : `${r.reason}${r.field === undefined ? "" : `:${r.field}`}`;
}

// The design's kind table, written out again: which classes each kind can take, so which link it must carry. A kind
// whose class depends on its fields or its target lists every class it can take.
const DESIGN_LINKS: Record<AuthorityKind, readonly LinkKind[]> = {
  genesis: ["none"],
  "keeper.invite": ["prev"],
  "keeper.accept": ["prev"],
  "keeper.confirm": ["prev"],
  "keeper.remove": ["prev"],
  "credential.add": ["prev"],
  "credential.revoke": ["anchor", "prev"],
  "credential.freeze": ["anchor"],
  "quorum.set": ["prev"],
  "trust.restrict": ["prev"],
  "recovery.set": ["prev"],
  "witness.bind": ["prev"],
  // prev, and anchor for the restraining adoption that only adds fold rules: restraint floats.
  "release.adopt": ["anchor", "prev"],
  "people.set": ["anchor", "prev"],
  "policy.change": ["anchor", "prev"],
  suppress: ["prev"],
  accept_class: ["prev"],
  "pass.extend": ["prev"],
  "secret.stage": ["prev"],
  "defend.enable": ["prev"],
  "defend.disable": ["prev"],
  "defend.pause": ["anchor"],
  "defend.resume": ["prev"],
  // Always class defend, so always an exact link.
  "defend.settings": ["prev"],
  "defend.order": ["prev"],
  "defend.order_end": ["anchor"],
  // Class loud, so an exact link.
  "defend.order_review": ["prev"],
  "license.install": ["anchor"],
  approve: ["prev"],
  withdraw: ["anchor"],
  veto: ["anchor"],
  countermand: ["anchor"],
  revoke: ["anchor", "prev"],
  regenesis: ["prev"],
  // The resilience kinds; the unenrol stand-down floats like every stand-down.
  "witness.change": ["prev"],
  "witness.channels": ["prev"],
  "witness.ack": ["prev"],
  "witness.test": ["prev"],
  "ember.drill": ["prev"],
  "ember.except": ["prev"],
  "cluster.enrol": ["prev"],
  "cluster.rekey": ["prev"],
  "cluster.unenrol": ["anchor"],
  "chain.acknowledge": ["prev"],
  // A narrowing install.params is restraint and floats.
  "install.params": ["anchor", "prev"],
  "install.decommission": ["prev"],
  // A quiet release of one learning exclusion.
  "baseline.accept": ["prev"],
  // The case kinds are quiet.
  "case.close": ["prev"],
  "case.downgrade": ["prev"],
  // Proof: an order, a seal and a publication add power and name the head; ending a run or
  // withdrawing a Proof is restraint and floats.
  "proof.order": ["prev"],
  "proof.seal": ["prev"],
  "proof.publish": ["prev"],
  "proof.end": ["anchor"],
  "proof.withdraw": ["anchor"],
};

describe("kinds and classes", () => {
  it("the kind list is closed and is exactly the design's", () => {
    expect([...AUTHORITY_KINDS].sort()).toEqual(Object.keys(DESIGN_LINKS).sort());
    expect(new Set(AUTHORITY_KINDS).size).toBe(AUTHORITY_KINDS.length);
    expect(Object.isFrozen(AUTHORITY_KINDS)).toBe(true);
  });

  it("the classes are the design's nine", () => {
    expect([...AUTHORITY_CLASSES].sort()).toEqual(
      ["access", "countermand", "defend", "loud", "quiet", "quiet.narrow", "restraint", "root", "standdown"].sort(),
    );
  });

  it("only restraint, stand-down and countermand float (D30)", () => {
    expect([...FLOATING_CLASSES].sort()).toEqual(["countermand", "restraint", "standdown"]);
    for (const c of AUTHORITY_CLASSES) expect(linkKindForClass(c), c).toBe(FLOATING_CLASSES.has(c) ? "anchor" : "prev");
    // And every kind, for every class it can take, carries that class's link (genesis aside, which has none).
    for (const kind of AUTHORITY_KINDS) {
      for (const c of KIND_CLASSES[kind]) {
        const want = kind === "genesis" ? "none" : c === "special" ? "prev" : linkKindForClass(c);
        expect(linkKindFor(kind, c), `${kind} as ${c}`).toBe(want);
      }
    }
  });

  it("every kind carries the link the design's table gives it", () => {
    for (const kind of AUTHORITY_KINDS) {
      expect([...linkKindsOf(kind)].sort(), kind).toEqual([...DESIGN_LINKS[kind]].sort());
    }
  });

  it("the classes a kind can take are the design's", () => {
    const expected: Partial<Record<AuthorityKind, readonly KindClass[]>> = {
      genesis: ["special"],
      "keeper.accept": ["special"],
      regenesis: ["special"],
      "keeper.confirm": ["root"],
      "credential.revoke": ["restraint", "root"],
      "credential.freeze": ["restraint", "standdown"],
      "trust.restrict": ["root"],
      // Restraint only where an adoption of the adopted release's sole change is added fold rules.
      "release.adopt": ["root", "restraint"],
      "people.set": ["access", "restraint"],
      suppress: ["quiet.narrow", "quiet"],
      "pass.extend": ["quiet.narrow", "quiet"],
      accept_class: ["quiet"],
      "secret.stage": ["access"],
      "defend.pause": ["standdown"],
      "defend.order_end": ["standdown"],
      "defend.order_review": ["loud"],
      // defend.settings is always class defend.
      "defend.settings": ["defend"],
      "license.install": ["restraint"],
      withdraw: ["restraint"],
      veto: ["standdown", "restraint"],
      countermand: ["countermand"],
      // Loud for a superset adding alarm or report channels, else root.
      "witness.channels": ["loud", "root"],
      "witness.ack": ["loud"],
      "witness.test": ["loud"],
      "ember.drill": ["quiet"],
      "ember.except": ["quiet"],
      "cluster.unenrol": ["standdown"],
      "chain.acknowledge": ["quiet"],
      // install.params by its strongest change's effect; install.decommission root.
      "install.params": ["restraint", "loud", "quiet", "root"],
      "install.decommission": ["root"],
      "baseline.accept": ["quiet"],
      "case.close": ["quiet"],
      "case.downgrade": ["quiet"],
      "proof.order": ["defend"],
      "proof.seal": ["loud"],
      "proof.publish": ["access"],
      "proof.end": ["restraint"],
      "proof.withdraw": ["restraint"],
      approve: ["quiet", "access", "root", "defend"],
    };
    for (const [kind, classes] of Object.entries(expected) as [AuthorityKind, readonly KindClass[]][]) {
      expect([...KIND_CLASSES[kind]].sort(), kind).toEqual([...classes].sort());
    }
  });

  it("linkKindFor refuses a class the kind cannot take", () => {
    expect(linkKindFor("suppress", "restraint")).toBeNull();
    expect(linkKindFor("genesis", "root")).toBeNull();
    expect(linkKindFor("veto", "quiet")).toBeNull();
    expect(linkKindFor("genesis", "special")).toBe("none");
    expect(linkKindFor("keeper.accept", "special")).toBe("prev");
    expect(linkKindFor("regenesis", "special")).toBe("prev");
    expect(linkKindFor("credential.revoke", "restraint")).toBe("anchor");
    expect(linkKindFor("credential.revoke", "root")).toBe("prev");
    // @ts-expect-error not a kind
    expect(linkKindFor("toString", "root")).toBeNull();
  });
});

describe("readBody: strict body, then ctx, then the header schema", () => {
  it("reads a well-formed header and hands back the whole body", () => {
    const r = readBody(body({ target: { rule_id: "R-1" } }));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.header.kind).toBe("suppress");
    expect(r.header.link).toEqual({ prev: { seq: 7, hash: H("b") } });
    expect(r.body.target).toEqual({ rule_id: "R-1" });
    expect(Object.isFrozen(r.header)).toBe(true);
    expect(Object.keys(r.header).sort()).toEqual([...HEADER_FIELDS].sort());
  });

  it("refuses text that is not the canonical form of an object", () => {
    expect(refusal(`${body()} `)).toBe("bad_body");
    expect(refusal(JSON.stringify({ ...HEADER }, null, 1))).toBe("bad_body");
    expect(refusal("[]")).toBe("bad_body");
    expect(refusal('"x"')).toBe("bad_body");
    expect(refusal("")).toBe("bad_body");
    expect(refusal(body().replace("{", '{"a":1,"a":1,'))).toBe("bad_body");
    expect(refusal(body().replace('"generation":1', '"generation":1.0'))).toBe("bad_body");
    expect(refusal(body().replace('"generation":1', '"generation":1e0'))).toBe("bad_body");
  });

  it("names a wrong ctx after the body is strict, and before the rest of the header", () => {
    expect(refusal(body({ ctx: "wardensec.run.v2" }))).toBe("wrong_ctx");
    expect(refusal(body({ ctx: "wardensec.defend.v1" }))).toBe("wrong_ctx");
    expect(refusal(body({}, ["ctx"]))).toBe("wrong_ctx");
    expect(refusal(body({ ctx: "wardensec.run.v2", kind: "nope" }))).toBe("wrong_ctx");
  });

  it("refuses each header field out of shape, naming the field", () => {
    const cases: [Record<string, unknown>, string][] = [
      [{ kind: "suppress.all" }, "kind"],
      [{ kind: "Suppress" }, "kind"],
      [{ kind: "__proto__" }, "kind"],
      [{ instance_id: "" }, "instance_id"],
      [{ instance_id: "a".repeat(17) }, "instance_id"],
      [{ instance_id: "Prod" }, "instance_id"],
      [{ instance_id: "prod_1" }, "instance_id"],
      [{ hub_account_id: "11112222333" }, "hub_account_id"],
      [{ hub_account_id: 111122223333 }, "hub_account_id"],
      [{ hub_account_id: "1111222233334" }, "hub_account_id"],
      [{ generation: 0 }, "generation"],
      [{ generation: 100 }, "generation"],
      [{ generation: "1" }, "generation"],
      [{ epoch: 0 }, "epoch"],
      [{ epoch: -1 }, "epoch"],
      [{ epoch_root: H("A") }, "epoch_root"],
      [{ epoch_root: H("a").slice(1) }, "epoch_root"],
      [{ epoch_root: "" }, "epoch_root"],
      [{ link: {} }, "link"],
      [{ link: "prev" }, "link"],
      [{ link: [] }, "link"],
      [{ link: { prev: { seq: 7, hash: H("b") }, anchor: { seq: 7, hash: H("b") } } }, "link"],
      [{ link: { next: { seq: 7, hash: H("b") } } }, "link"],
      [{ link: { prev: { seq: 7, hash: H("b"), x: 1 } } }, "link"],
      [{ link: { prev: { seq: -1, hash: H("b") } } }, "link"],
      [{ link: { prev: { seq: 1_000_000_000_000, hash: H("b") } } }, "link"],
      [{ link: { prev: { seq: "7", hash: H("b") } } }, "link"],
      [{ link: { prev: { seq: 7, hash: H("B") } } }, "link"],
      [{ link: { prev: { seq: 7 } } }, "link"],
      [{ link: { prev: null } }, "link"],
      [{ created: "2026-10-03T12:00:00.000Z" }, "created"],
      [{ created: "2026-10-03T12:00:00+00:00" }, "created"],
      [{ created: T0 }, "created"],
      [{ sign_by: "2026-02-30T00:00:00Z" }, "sign_by"],
      [{ actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2V" }, "actor"],
      [{ actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2VI" }, "actor"],
      [{ actor: "k_01hzx3j8k9m2n4p6q8r0s1t2v3" }, "actor"],
      [{ actor: "K_01HZX3J8K9M2N4P6Q8R0S1T2V3" }, "actor"],
      [{ actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2VU" }, "actor"],
      [{ nonce: "AAAAAAAAAAAAAAAAAAAAA" }, "nonce"],
      [{ nonce: "AAAAAAAAAAAAAAAAAAAAAAA" }, "nonce"],
      [{ nonce: "AAAAAAAAAAAAAAAAAAAAAB" }, "nonce"],
      [{ nonce: "AAAAAAAAAAAAAAAAAAAA==" }, "nonce"],
      [{ nonce: "AAAAAAAAAAAAAAAAAAAA+A" }, "nonce"],
      [{ note: "" }, "note"],
      [{ note: "x".repeat(201) }, "note"],
      [{ note: "ok‮evil" }, "note"],
      [{ note: "zero​width" }, "note"],
      [{ note: "line\nbreak" }, "note"],
      [{ note: "soft­hyphen" }, "note"],
      [{ note: 5 }, "note"],
    ];
    for (const [over, field] of cases) expect(refusal(body(over)), JSON.stringify(over)).toBe(`bad_body:${field}`);
    for (const field of HEADER_FIELDS) {
      if (field !== "ctx") expect(refusal(body({}, [field])), field).toBe(`bad_body:${field}`);
    }
  });

  it("accepts the edges of each field", () => {
    const good: Record<string, unknown>[] = [
      { instance_id: "a" },
      { instance_id: "a".repeat(16) },
      { instance_id: "0-z" },
      { generation: 99 },
      { epoch: 2 ** 53 - 1 },
      { epoch_root: null },
      { link: null },
      { link: { anchor: { seq: 0, hash: H("0") } } },
      { link: { prev: { seq: 999_999_999_999, hash: H("f") } } },
      { nonce: "_-_-_-_-_-_-_-_-_-_-_w" },
      { note: "x" },
      { note: "x".repeat(200) },
      // 200 code points, 400 UTF-16 units: the cap is on what a person reads.
      { note: "\u{1F525}".repeat(200) },
      { note: "Café, naïve, 日本語" },
      { actor: "k_0123456789ABCDEFGHJKMNPQRS" },
      { actor: "k_TVWXYZ00000000000000000000" },
    ];
    for (const over of good) expect(refusal(body(over)), JSON.stringify(over)).toBe("ok");
  });

  it("never throws and never echoes the input, whatever the text", () => {
    const base = body();
    property({ seed: 3, runs: 3000 }, (rand) => {
      const chars = [...base];
      const n = rand.int(1, 4);
      for (let i = 0; i < n; i += 1) {
        const at = rand.int(0, chars.length - 1);
        chars[at] = String.fromCharCode(rand.pick([0x22, 0x5c, 0x7b, 0x7d, 0x30, 0x41, 0x7a, 0x20, 0x2028, 0xd800]));
      }
      const r = readBody(chars.join(""));
      if (!r.ok) {
        expect(["bad_body", "wrong_ctx"]).toContain(r.reason);
        expect(Object.keys(r).sort()).toEqual(r.field === undefined ? ["ok", "reason"] : ["field", "ok", "reason"]);
        if (r.field !== undefined) expect(HEADER_FIELDS).toContain(r.field);
      }
    });
  });
});

describe("checkPlacement: instance, account, generation, epoch, in that order", () => {
  const here: Placement = {
    instance_id: "prod-1",
    hub_account_id: "111122223333",
    generation: 1,
    epoch: 1,
    epoch_root: H("a"),
  };

  it("passes a header that belongs here", () => {
    expect(checkPlacement(header(), here)).toBeNull();
  });

  it("names the first difference", () => {
    expect(checkPlacement(header({ instance_id: "other", hub_account_id: "999999999999" }), here)).toBe(
      "foreign_instance",
    );
    expect(checkPlacement(header({ hub_account_id: "999999999999", generation: 2 }), here)).toBe("foreign_account");
    expect(checkPlacement(header({ generation: 2, epoch: 2 }), here)).toBe("wrong_generation");
    expect(checkPlacement(header({ epoch: 2 }), here)).toBe("wrong_epoch");
    expect(checkPlacement(header({ epoch_root: H("c") }), here)).toBe("wrong_epoch");
    expect(checkPlacement(header({ epoch_root: null }), here)).toBe("wrong_epoch");
  });

  it("holds genesis to epoch 1 with no epoch root", () => {
    const genesis = { ...here, epoch: 1, epoch_root: null };
    expect(checkPlacement(header({ kind: "genesis", epoch_root: null, link: null }), genesis)).toBeNull();
    expect(checkPlacement(header({ kind: "genesis", link: null }), genesis)).toBe("wrong_epoch");
  });
});

describe("checkLink: exact and floating links name accepted records only", () => {
  // Accepted chain: 0, 1, 2, 5 (3 and 4 are strays or refused). The record being checked sits after 5.
  const accepted = new Map<number, string>([
    [0, H("0")],
    [1, H("1")],
    [2, H("2")],
    [5, H("5")],
  ]);
  const chain: ChainView = { last: { seq: 5, hash: H("5") }, accepted: (seq) => accepted.get(seq) };
  const exact = (seq: number, hash: string) => header({ link: { prev: { seq, hash } } });
  const floating = (seq: number, hash: string, kind: AuthorityKind = "veto") =>
    header({ kind, link: { anchor: { seq, hash } } });

  it("an exact link must name the last accepted record", () => {
    expect(checkLink(exact(5, H("5")), "quiet.narrow", chain)).toBeNull();
    expect(checkLink(exact(2, H("2")), "quiet.narrow", chain)).toBe("bad_prev");
    expect(checkLink(exact(4, H("4")), "quiet.narrow", chain)).toBe("bad_prev");
    expect(checkLink(exact(5, H("6")), "quiet.narrow", chain)).toBe("bad_prev");
    expect(checkLink(exact(6, H("5")), "quiet.narrow", chain)).toBe("bad_prev");
    expect(checkLink(exact(5, H("5")), "quiet.narrow", { ...chain, last: null })).toBe("bad_prev");
  });

  it("a floating link may name any accepted record at or before the last", () => {
    for (const seq of [0, 1, 2, 5]) expect(checkLink(floating(seq, H(String(seq))), "standdown", chain)).toBeNull();
    expect(checkLink(floating(3, H("3")), "standdown", chain)).toBe("bad_anchor");
    expect(checkLink(floating(2, H("5")), "standdown", chain)).toBe("bad_anchor");
    expect(checkLink(floating(6, H("6")), "standdown", chain)).toBe("bad_anchor");
    expect(
      checkLink(floating(5, H("5")), "standdown", { last: { seq: 2, hash: H("2") }, accepted: chain.accepted }),
    ).toBe("bad_anchor");
    expect(checkLink(floating(0, H("0")), "standdown", { last: null, accepted: () => undefined })).toBe("bad_anchor");
  });

  it("the link kind must be the one the record's class asks for", () => {
    // A quieting record cannot float: it must name what it was computed against.
    expect(checkLink(floating(5, H("5"), "suppress"), "quiet.narrow", chain)).toBe("link_kind_mismatch");
    // A veto floats; an exact veto is refused even when its prev is right.
    expect(checkLink(header({ kind: "veto", link: { prev: { seq: 5, hash: H("5") } } }), "standdown", chain)).toBe(
      "link_kind_mismatch",
    );
    // Own-key revoke floats; revoking another keeper's key is root and exact.
    const revokeFloating = floating(1, H("1"), "credential.revoke");
    expect(checkLink(revokeFloating, "restraint", chain)).toBeNull();
    expect(checkLink(revokeFloating, "root", chain)).toBe("link_kind_mismatch");
    // Only genesis has no link.
    expect(checkLink(header({ link: null }), "quiet.narrow", chain)).toBe("link_kind_mismatch");
    expect(
      checkLink(header({ kind: "genesis", link: null }), "special", { last: null, accepted: () => undefined }),
    ).toBe(null);
    expect(checkLink(header({ kind: "genesis", link: { anchor: { seq: 0, hash: H("0") } } }), "special", chain)).toBe(
      "link_kind_mismatch",
    );
  });

  it("a class the kind cannot take is a mismatch, never a pass", () => {
    expect(checkLink(exact(5, H("5")), "root", chain)).toBe("link_kind_mismatch");
    expect(checkLink(floating(5, H("5"), "suppress"), "restraint", chain)).toBe("link_kind_mismatch");
    expect(checkLink(exact(5, H("5")), "nonsense" as AuthorityClass, chain)).toBe("link_kind_mismatch");
  });

  it("names a broken link before a link of the wrong kind", () => {
    expect(checkLink(header({ kind: "veto", link: { prev: { seq: 2, hash: H("2") } } }), "standdown", chain)).toBe(
      "bad_prev",
    );
    expect(checkLink(floating(3, H("3"), "suppress"), "quiet.narrow", chain)).toBe("bad_anchor");
  });

  it("linkKindOf reads the header's link", () => {
    expect(linkKindOf(exact(5, H("5")))).toBe("prev");
    expect(linkKindOf(floating(5, H("5")))).toBe("anchor");
    expect(linkKindOf(header({ link: null }))).toBe("none");
  });
});

describe("checkWindow: freshness from AWS (S3 LastModified)", () => {
  const h = header();
  const created = T0;
  const signBy = T0 + 900 * S;
  // The test states the instants itself; a reader takes them from S3 through fromLastModified.
  const aws = (ms: number): AwsInstant => ms as AwsInstant;

  it("accepts LastModified from created - 300 s to sign_by, both ends included", () => {
    expect(WINDOW_BEFORE_CREATED_MS).toBe(300 * S);
    expect(MAX_SIGN_SPAN_MS).toBe(900 * S);
    expect(checkWindow(h, aws(created - 300 * S))).toBeNull();
    expect(checkWindow(h, aws(created))).toBeNull();
    expect(checkWindow(h, aws(signBy))).toBeNull();
    expect(checkWindow(h, aws(created - 300 * S - 1))).toBe("outside_window");
    expect(checkWindow(h, aws(signBy + 1))).toBe("outside_window");
  });

  it("refuses a sign_by more than 900 s after created, wherever LastModified falls", () => {
    const wide = header({ sign_by: formatUtcSeconds(T0 + 901 * S) });
    expect(checkWindow(wide, aws(T0 + 10 * S))).toBe("outside_window");
    expect(checkWindow(header({ sign_by: formatUtcSeconds(T0) }), aws(T0))).toBeNull();
    const backwards = header({ sign_by: formatUtcSeconds(T0 - S) });
    expect(checkWindow(backwards, aws(T0 - S))).toBe("outside_window");
  });

  it("refuses a captured signature appended later (F6)", () => {
    // A console held a keeper's signed body and appends it two hours later.
    expect(checkWindow(h, aws(T0 + 2 * 3600 * S))).toBe("outside_window");
  });

  it("refuses a LastModified that is not a time", () => {
    for (const lm of [Number.NaN, Number.POSITIVE_INFINITY, -1, 1.5, T0 + 0.5]) {
      expect(checkWindow(h, aws(lm)), String(lm)).toBe("outside_window");
    }
  });

  it("agrees with the rule on generated times", () => {
    property({ seed: 74, runs: 5000 }, (rand) => {
      const c = rand.int(1_600_000_000, 4_000_000_000) * S;
      const span = rand.int(-60, 1000) * S;
      const lm = c + rand.int(-1_200_000, 2_000_000);
      const hh = header({ created: formatUtcSeconds(c), sign_by: formatUtcSeconds(c + span) });
      const inside = c - 300 * S <= lm && lm <= c + span && span >= 0 && span <= 900 * S;
      expect(checkWindow(hh, aws(lm))).toBe(inside ? null : "outside_window");
    });
  });
});

describe("isBase64Url", () => {
  it("accepts only unpadded base64url in its one canonical spelling", () => {
    expect(isBase64Url("AA")).toBe(true);
    expect(isBase64Url("AAA")).toBe(true);
    expect(isBase64Url("AAAA")).toBe(true);
    expect(isBase64Url("_-8")).toBe(true);
    for (const s of ["", "A", "AAAAA", "AB", "AAB", "AA==", "A+A=", "A/AA", "AA AA", "AA\n"]) {
      expect(isBase64Url(s), JSON.stringify(s)).toBe(false);
    }
  });

  it("agrees with the platform on generated bytes", () => {
    property({ seed: 64, runs: 3000 }, (rand) => {
      const bytes = Buffer.from(Array.from({ length: rand.int(1, 40) }, () => rand.int(0, 255)));
      const text = bytes.toString("base64url");
      expect(isBase64Url(text)).toBe(true);
      // Any other spelling Node would decode to the same bytes is refused.
      const last = text.at(-1) ?? "";
      const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
      const other = alphabet[(alphabet.indexOf(last) + 1) % 64] ?? "";
      const respelled = text.slice(0, -1) + other;
      if (Buffer.from(respelled, "base64url").equals(bytes)) expect(isBase64Url(respelled)).toBe(false);
    });
  });
});
