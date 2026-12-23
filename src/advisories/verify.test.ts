import { describe, expect, it } from "vitest";
import { curator, feedKey, type RootSpec, rootText } from "../release/__fixtures__/roots.js";
import { signer } from "../release/__fixtures__/sshsig/sign.js";
import vectors from "../release/__fixtures__/witness-transition.v1.json" with { type: "json" };
import type { Json } from "../release/canon.js";
import {
  countSignatures,
  feedKeyId,
  parseRoot,
  RELEASE_APPLICATION,
  ROOT_APPLICATION,
  type RootRecord,
} from "../release/root.js";
import { RELEASE_NAMESPACE } from "../release/verify.js";
import {
  advisory,
  curated,
  delegationBody,
  feedSigned,
  feedTrust,
  head,
  manifestBody,
  sha,
  sshSigned,
} from "./__fixtures__/feed.js";
import { DELEGATION_NAMESPACE, verifyDelegation } from "./delegation.js";
import { BOUNDS, type FeedSig, parseHead, parseManifest } from "./format.js";
import {
  CURATED_NAMESPACE,
  countFeedSignatures,
  curatedLinesOk,
  curatedSignatureOk,
  FEED_NAMESPACE,
  feedSignedData,
  feedThresholdMet,
  fileMatches,
  headNamesManifest,
  type TrustContext,
  verifyHead,
  verifyManifest,
} from "./verify.js";

const at = <T>(xs: readonly T[], i: number) => xs[i] as T;
const g = {
  root: [0, 1, 2].map((i) => signer(`adv root ${i}`, undefined, ROOT_APPLICATION)),
  release: [0, 1, 2].map((i) => signer(`adv rel ${i}`, undefined, RELEASE_APPLICATION)),
};
const fa = feedKey("va");
const fb = feedKey("vb", "p256");
const fc = feedKey("vc");
const cu = curator("v");
function rootWith(o: Partial<RootSpec> = {}): RootRecord {
  const r = parseRoot(
    rootText({
      serial: 2,
      ...g,
      feed: [fa, fb, fc],
      curators: [cu],
      custody: { [fa.kid]: "builder", [fb.kid]: "checker", [fc.kid]: "builder" },
      ...o,
    }),
  );
  if (!r.ok) throw new Error(r.code);
  return r.root;
}
const root = rootWith();
const none = new Set<string>();

function headSigs(keys: Parameters<typeof feedSigned>[1]) {
  const p = parseHead(feedSigned(head(), keys));
  if (!p.ok) throw new Error(p.check);
  return p.file;
}
const count = (sigs: readonly FeedSig[], message: Buffer, o: Partial<Parameters<typeof countFeedSignatures>[0]> = {}) =>
  feedThresholdMet(countFeedSignatures({ message, sigs, record: root, distrusted: none, seq: 100, ...o }));

describe("feed signatures on a head", () => {
  it("meets the threshold with two keys in distinct custody, Ed25519 or P-256", () => {
    const f = headSigs([fa, fb]);
    expect(count(f.sigs, f.canonical)).toBe("met");
  });

  it("parses full hybrid files but rejects companion signatures made over a different message", () => {
    const companions = vectors.signatures.transition.map(({ kid, sig }) => {
      const line = vectors.keyLines.find((s) => s.split(" ")[2] === kid);
      const der = Buffer.from(line?.split(" ").at(-1) ?? "", "base64");
      const key = { kid: feedKeyId(der), der, alg: "ml-dsa-87" as const, custody: kid };
      return { key, signature: { kid: key.kid, sig: Buffer.from(sig, "base64url").toString("base64") } };
    });
    const record: RootRecord = { ...root, pqFeed: companions.map((c) => c.key) };
    const signatures = companions.map((c) => c.signature);
    const hybrid = (body: unknown) => {
      const file = JSON.parse(feedSigned(body, [fa, fb]).toString());
      return Buffer.from(JSON.stringify({ body, sigs: [...file.sigs, ...signatures] }));
    };
    const shards = Array.from({ length: BOUNDS.shards }, (_, i) => ({
      name: `osv-package-${String(i).padStart(2, "0")}`,
      sha256: sha(String(i)),
      bytes: 1000,
      records: 10,
    }));
    const manifest = hybrid(manifestBody({ shards }));
    expect(manifest.length).toBeGreaterThan(16 * 1024);
    const m = parseManifest(manifest);
    if (!m.ok) throw new Error(m.check);
    expect(m.file.body.shards).toEqual(shards);
    const bytes = hybrid(head({ snapshot: { serial: 3, manifest_sha256: sha(m.file.canonical) } }));
    expect(bytes.length).toBeGreaterThan(4 * 1024);
    const h = parseHead(bytes);
    if (!h.ok) throw new Error(h.check);
    for (const file of [h.file, m.file]) {
      expect(file.sigs.slice(2)).toEqual(signatures);
      expect(count(file.sigs, file.canonical)).toBe("met");
      expect(count(file.sigs.slice(0, 2), file.canonical, { record })).toBe("short");
      expect(count(file.sigs, file.canonical, { record })).toBe("short");
    }
  });

  it("refuses one feed key alone, and one key's signature counted twice", () => {
    const f = headSigs([fa, fa]);
    expect(count(f.sigs, f.canonical)).toBe("short");
  });

  it("refuses two feed keys of one custody", () => {
    const f = headSigs([fa, fc]);
    expect(count(f.sigs, f.canonical)).toBe("custody_duplicate");
  });

  it("refuses a signature over other bytes, under another namespace, or by an unlisted key", () => {
    const f = headSigs([fa, fb]);
    const other = Buffer.from(f.canonical.toString().replace('"seq":100', '"seq":101'));
    expect(count(f.sigs, other)).toBe("short");
    const wrongNs = [fa, fb].map((k) => ({
      kid: k.kid,
      sig: k.sign(feedSignedData(f.canonical, CURATED_NAMESPACE)).toString("base64"),
    }));
    expect(count(wrongNs, f.canonical)).toBe("short");
    const stranger = feedKey("stranger");
    const g2 = headSigs([fa, stranger]);
    expect(count(g2.sigs, g2.canonical)).toBe("short");
    // A kid relabelled onto another key's signature verifies under nothing.
    const swapped = [{ kid: fb.kid, sig: at(f.sigs, 0).sig }, at(f.sigs, 0)];
    expect(count(swapped, f.canonical)).toBe("short");
  });

  it("never lets a release key sign a head", () => {
    const f = headSigs([fa, fb]);
    // A release key's SSH signature in a feed slot, under the feed namespace, counts for nothing.
    const rel = at(g.release, 0);
    const asSlot = {
      kid: `wdf-${rel.kid.slice(4)}`,
      sig: Buffer.from(rel.sign(f.canonical, FEED_NAMESPACE)).toString("base64"),
    };
    expect(count([at(f.sigs, 0), asSlot], f.canonical)).toBe("short");
    // And a root cannot list the release key's own Ed25519 key as a feed key (root.test.ts: one key, one role).
  });

  it("never lets a feed key sign a release", () => {
    const message = Buffer.from("release.txt");
    const ssh = signer("feed va", undefined, RELEASE_APPLICATION);
    const counted = countSignatures({
      message,
      sigs: [ssh.sign(message, RELEASE_NAMESPACE), fa.sign(feedSignedData(message)).toString("base64")],
      record: root,
      role: "release",
      namespace: RELEASE_NAMESPACE,
      distrusted: none,
    });
    expect(counted).toEqual([]);
  });

  it("never counts a distrusted key, a key outside the active list, or a retired key past its feed seq", () => {
    const f = headSigs([fa, fb]);
    expect(count(f.sigs, f.canonical, { distrusted: new Set([fb.kid]) })).toBe("short");
    expect(count(f.sigs, f.canonical, { active: new Set([fa.kid, fc.kid]) })).toBe("short");
    expect(count(f.sigs, f.canonical, { retiredFeed: new Map([[fb.kid, 100]]) })).toBe("met");
    expect(count(f.sigs, f.canonical, { retiredFeed: new Map([[fb.kid, 99]]) })).toBe("short");
  });
});

describe("curator signatures", () => {
  const wd = advisory({ id: "WD-2026-0007", source: "curated", licence: "vendor" });

  it("verifies a curated record over its canonical bytes", () => {
    expect(curatedSignatureOk(curated(wd, cu), root, none)).toBe(true);
  });

  it("refuses an edited record, an unlisted or distrusted curator, and a release or feed key", () => {
    const signed = curated(wd, cu);
    expect(curatedSignatureOk({ ...signed, title: "edited" }, root, none)).toBe(false);
    expect(curatedSignatureOk(signed, root, new Set([cu.ckid]))).toBe(false);
    expect(curatedSignatureOk(curated(wd, curator("unlisted")), root, none)).toBe(false);
    const rel = at(g.release, 0);
    expect(curatedSignatureOk(curated(wd, { ...rel, ckid: cu.ckid }), root, none)).toBe(false);
    expect(curatedSignatureOk(curated(wd, { ...rel, ckid: `wdc-${rel.kid.slice(4)}` }), root, none)).toBe(false);
    expect(curatedSignatureOk(wd, root, none)).toBe(false);
    // The same curator signing under another namespace.
    const wrongNs = { ...wd, curated: { kid: cu.ckid, sig: cu.sign(Buffer.from("x"), FEED_NAMESPACE) } };
    expect(curatedSignatureOk(wrongNs, root, none)).toBe(false);
  });

  it("never counts a curator signature as a release signature", () => {
    const message = Buffer.from("release.txt");
    const counted = countSignatures({
      message,
      sigs: [cu.sign(message, RELEASE_NAMESPACE)],
      record: root,
      role: "release",
      namespace: RELEASE_NAMESPACE,
      distrusted: none,
    });
    expect(counted).toEqual([]);
  });
});

describe("heads and manifests against the delegation", () => {
  const t = feedTrust();
  const dele = (active: string[], o: Record<string, Json> = {}) => {
    const r = verifyDelegation(
      sshSigned(delegationBody(active, o), t.release.slice(0, 2), DELEGATION_NAMESPACE),
      t.state,
      null,
    );
    if (!r.ok) throw new Error(r.check);
    return r.delegation;
  };
  const d = dele([t.feed.a.kid, t.feed.b.kid]);
  const now = new Date("2026-10-22T12:05:00Z");
  const ctx = { root: t.state, delegation: d, now };
  const hcheck = (b: Buffer, c: TrustContext = ctx) => {
    const r = verifyHead(b, c);
    return r.ok ? "ok" : r.check;
  };

  it("accepts two active keys in distinct custody, and says when a head is past its expiry", () => {
    const r = verifyHead(feedSigned(head(), [t.feed.a, t.feed.b]), ctx);
    expect(r.ok && r.verified.signers).toEqual([t.feed.a.kid, t.feed.b.kid]);
    expect(r.ok && r.verified.stale).toBe(false);
    const late = verifyHead(feedSigned(head(), [t.feed.a, t.feed.b]), {
      ...ctx,
      now: new Date("2026-10-22T18:00:01Z"),
    });
    expect(late.ok && late.verified.stale).toBe(true);
  });

  it("refuses with each code", () => {
    expect(hcheck(feedSigned(head(), [t.feed.a]))).toBe("schema");
    expect(hcheck(feedSigned(head(), [t.feed.a, t.feed.a]))).toBe("signatures_short");
    expect(hcheck(feedSigned(head(), [t.feed.a, t.feed.stranger]))).toBe("signatures_short");
    // c is listed and shares a's custody; a delegation naming all three still needs two custodies on the head.
    const wide = { ...ctx, delegation: dele([t.feed.a.kid, t.feed.b.kid, t.feed.c.kid]) };
    expect(hcheck(feedSigned(head(), [t.feed.a, t.feed.c]), wide)).toBe("signatures_custody");
    expect(hcheck(feedSigned(head({ delegation_serial: 2 }), [t.feed.a, t.feed.b]))).toBe("delegation_unknown");
    expect(
      hcheck(feedSigned(head({ issued: "2026-11-19T00:00:01Z" }), [t.feed.a, t.feed.b]), {
        ...ctx,
        now: new Date("2026-11-19T00:01:00Z"),
      }),
    ).toBe("delegation_lapsed");
    expect(hcheck(feedSigned(head({ issued: "2026-10-22T12:10:01Z" }), [t.feed.a, t.feed.b]))).toBe("issued_future");
    expect(hcheck(feedSigned(head({ issued: "2026-10-22T12:10:00Z" }), [t.feed.a, t.feed.b]))).toBe("ok");
  });

  it("ends the feed keys' reach at the delegation's not_after on the install's clock, whatever issued says", () => {
    // Backdated: issued at the not_after, so the head's own times look fine, but the install's clock is past it.
    const backdated = feedSigned(head({ issued: "2026-11-19T00:00:00Z", seq: 101 }), [t.feed.a, t.feed.b]);
    const inGrace = { ...ctx, now: new Date("2026-11-19T05:59:00Z") };
    expect(hcheck(backdated, inGrace)).toBe("ok");
    const lapsed = { ...ctx, now: new Date("2026-11-19T06:00:01Z") };
    expect(hcheck(backdated, lapsed)).toBe("delegation_lapsed");
    const months = { ...ctx, now: new Date("2027-03-01T00:00:00Z") };
    expect(hcheck(feedSigned(head({ issued: "2026-10-30T00:00:00Z" }), [t.feed.a, t.feed.b]), months)).toBe(
      "delegation_lapsed",
    );
    // The head already accepted stays in use (stale) after the lapse; only new heads and manifests are refused.
    const ok = verifyHead(backdated, inGrace);
    if (!ok.ok) throw new Error(ok.check);
    expect(hcheck(backdated, { ...lapsed, accepted: new Set([ok.verified.sha256]) })).toBe("ok");
    const mb = feedSigned(manifestBody(), [t.feed.a, t.feed.b]);
    const m = verifyManifest(mb, ctx);
    if (!m.ok) throw new Error(m.check);
    const ml = verifyManifest(mb, lapsed);
    expect(ml.ok ? "ok" : ml.check).toBe("delegation_lapsed");
    expect(verifyManifest(mb, { ...lapsed, accepted: new Set([m.verified.sha256]) }).ok).toBe(true);
  });

  it("refuses a delegation issued more than five minutes past the install's clock", () => {
    const signed = (issued: string, notAfter: string) =>
      sshSigned(
        delegationBody([t.feed.a.kid, t.feed.b.kid], { issued, not_after: notAfter }),
        t.release.slice(0, 2),
        DELEGATION_NAMESPACE,
      );
    const future = verifyDelegation(signed("2026-10-22T12:10:01Z", "2026-11-20T00:00:00Z"), t.state, now);
    expect(future.ok ? "ok" : future.check).toBe("issued_future");
    expect(verifyDelegation(signed("2026-10-22T12:10:00Z", "2026-11-20T00:00:00Z"), t.state, now).ok).toBe(true);
  });

  it("refuses a head once the delegation narrows away one of its signers", () => {
    const narrowed = { ...ctx, delegation: dele([t.feed.b.kid, t.feed.c.kid], { serial: 2 }) };
    expect(hcheck(feedSigned(head(), [t.feed.a, t.feed.b]), narrowed)).toBe("signatures_short");
    expect(hcheck(feedSigned(head(), [t.feed.c, t.feed.b]), narrowed)).toBe("ok");
  });

  it("verifies a snapshot manifest the same way, and binds it to the head that names it", () => {
    const mb = feedSigned(manifestBody(), [t.feed.a, t.feed.b]);
    const m = verifyManifest(mb, ctx);
    if (!m.ok) throw new Error(m.check);
    const named = head({ snapshot: { serial: 3, manifest_sha256: m.verified.sha256 } });
    expect(headNamesManifest(named, m.verified)).toBe(true);
    expect(headNamesManifest(head(), m.verified)).toBe(false);
    const one = verifyManifest(feedSigned(manifestBody(), [t.feed.b, t.feed.b]), ctx);
    expect(one.ok ? "ok" : one.check).toBe("signatures_short");
  });

  it("checks each named file's size, then its digest", () => {
    const bytes = Buffer.from("delta bytes");
    expect(fileMatches("delta", bytes, { sha256: sha(bytes), bytes: bytes.length }).ok).toBe(true);
    const size = fileMatches("delta", bytes, { sha256: sha(bytes), bytes: bytes.length + 1 });
    expect(size.ok ? "ok" : size.check).toBe("size");
    const dig = fileMatches("delta", bytes, { sha256: sha("other"), bytes: bytes.length });
    expect(dig.ok ? "ok" : dig.check).toBe("digest");
  });

  it("refuses a file whole when one curated record's signature fails", () => {
    const wd = advisory({ id: "WD-2026-0009", source: "curated", licence: "vendor" });
    const good = curated(wd, t.curator);
    const line = (a: typeof wd) => ({ identity: "purl:pkg:npm/left-pad", advisory: a });
    expect(curatedLinesOk("delta", [line(advisory()), line(good)], t.state).ok).toBe(true);
    const forged = curated(wd, curator("forger"));
    const r = curatedLinesOk("delta", [line(good), line(forged)], t.state);
    expect(r.ok ? "ok" : r.check).toBe("curated");
  });
});
