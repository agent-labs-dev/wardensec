import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { valueSha256 } from "../authority/kernel/policykeys.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { ReleaseObjects } from "../authority/trust-facts.js";
import { A, BUILT_IN, Bucket, enc, hex, indexText, type Rel, release, stock } from "../gate/__fixtures__/stocked.js";
import { RELEASE_DRAFT_CASES } from "../signer/__fixtures__/draft-form-cases.js";
import { checkDraft, fillDraftForm } from "../signer/__fixtures__/draft-roundtrip.js";
import { RP_ID } from "../testing/authority-ledger.js";
import { ALICE, consoleHarness, VIEWER } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { DAY, K1, Ledger, MIN, newKey } from "./pages/__fixtures__/authority.js";
import { versionHtml } from "./pages/release.js";
import {
  adoptionDropsRules,
  foldRulesTurnOn,
  offeredAdoptFields,
  releaseOfScanner,
  runningSourceCommit,
  type StockedRead,
  stockedOffer,
  stockedReader,
} from "./stocked-releases.js";

// a hub past genesis on release N, with N+1 loaded and stocked by setup at A03, is offered N+1 for adoption on
// Install › Version, verified as the install service verifies it; nothing unverified or older is offered.

const kernelOf = (r: Rel) => r.m.files["authority-kernel.js"]?.sha256 ?? "";
// N is v1.4.2 at sequence 15 (the ledger names it 1.4.2); N+1 is v1.4.3 at 16 with a new kernel.
const N = release({ seq: 15 });
const NEXT = release({
  seq: 16,
  name: "v1.4.3",
  edit: (files) => {
    const k = files["authority-kernel.js"];
    if (k !== undefined) files["authority-kernel.js"] = { ...k, sha256: hex("kernel 1.4.3") };
  },
});
// N+1 as assembly now writes it: its signed text and manifest declare the kernel's fold rules.
const DECLARED = release({
  seq: 16,
  name: "v1.4.3",
  foldRules: ["cap_unattested", "last_credential"],
  edit: (files) => {
    const k = files["authority-kernel.js"];
    if (k !== undefined) files["authority-kernel.js"] = { ...k, sha256: hex("kernel 1.4.3") };
  },
});

/** The bucket as the console reads it: every key listed with when it was put, in put order. */
function objectsOf(bucket: Bucket): ReleaseObjects {
  return {
    get: (key) => bucket.get(key),
    list: async (prefix) => (await bucket.list(prefix)).map((key, i) => ({ key, lm: i })),
  };
}

/** Genesis on N, with N and N+1 stocked under one index (and, when asked, a third whose release.json was swapped). */
function world(
  o: {
    tampered?: boolean;
    newer?: boolean;
    declared?: boolean;
    listed?: Rel[];
    index?: { revokes?: string[]; minimum?: number };
  } = {},
) {
  const bucket = new Bucket();
  const bad = release({ seq: 17, name: "v1.4.4" });
  const next = o.declared === true ? DECLARED : NEXT;
  const listed = o.listed ?? [N, ...(o.newer === false ? [] : [next]), ...(o.tampered === true ? [bad] : [])];
  const idx = [indexText({ serial: 1, releases: listed, ...o.index })];
  for (const r of listed) stock(bucket, r, idx);
  if (o.tampered === true) bucket.objects.set(`sha256/${hex(bad.json)}`, enc("{}"));
  const L = new Ledger();
  const running = { release_sha256: N.sha, kernel_sha256: kernelOf(N) };
  const base = new Ledger().genesis([newKey(K1)]).body.install as Record<string, Json>;
  const keeper = newKey(K1);
  L.genesis([keeper], undefined, {
    install: { ...base, release: { version: "1.4.2", ...running, seq: 15 } },
  });
  const state = (): FoldState => fold(L.input({ trust: { models: [], release: running } }), L.now());
  const read = stockedReader({
    objects: () => objectsOf(bucket),
    builtInRoot: BUILT_IN,
    allowTestRoots: true,
    running,
    nowMs: () => 0,
    ttlMs: 1,
  });
  return { bucket, L, keeper, state, read, bad };
}

describe("the stocked releases, as Install › Version reads them", () => {
  it("shows the verified running source instead of the latest available release", async () => {
    const w = world();
    const stock = (await w.read(N.sha)) as StockedRead;
    const commit = N.m.commit.slice(0, 12);
    expect(runningSourceCommit(stock)).toBe(commit);
    expect(versionHtml({ state: w.state(), running: stock.running, signing: null, stocked: stock })).toContain(
      `Release source <code>${commit}</code>`,
    );
    expect(runningSourceCommit({ ...stock, running: null })).toBeNull();
  });

  it("verifies each loaded release as the install service does, writes nothing, and names the console's own", async () => {
    const w = world({ tampered: true });
    const got = (await w.read(N.sha)) as StockedRead;
    expect(got.releases.map((r) => [r.version, r.seq])).toEqual([
      ["1.4.3", 16],
      ["1.4.2", 15],
    ]);
    expect(got.releases[0]).toMatchObject({ release_sha256: NEXT.sha, kernel_sha256: kernelOf(NEXT) });
    expect(got.releases[0]?.guards).toEqual(NEXT.m.guards);
    expect(got.refused).toEqual([{ release_sha256: w.bad.sha, code: "GATE_RELEASE_UNSIGNED" }]);
    expect(got.running).toMatchObject({ version: "1.4.2", release_sha256: N.sha, kernel_sha256: kernelOf(N) });
    expect(w.bucket.puts).toEqual([]);
  });

  it("associates a scanner digest with a single verified release", async () => {
    const w = world({ newer: false });
    const got = await w.read(N.sha);
    const [digest] = got?.releases[0]?.scannerDigests ?? [];
    if (digest === undefined) throw new Error("release did not record a scanner digest");
    expect(releaseOfScanner(got, digest)).toBe("1.4.2");
    expect(releaseOfScanner(got, `sha256:${"c".repeat(64)}`)).toBeNull();
    expect(releaseOfScanner(await world().read(N.sha), digest)).toBeNull();
  });

  it("does not take the chart's word for the running release when its kernel line differs", async () => {
    const bucket = new Bucket();
    stock(bucket, N, [indexText({ serial: 1, releases: [N] })]);
    const read = stockedReader({
      objects: () => objectsOf(bucket),
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
      running: { release_sha256: N.sha, kernel_sha256: "f".repeat(64) },
      nowMs: () => 0,
      ttlMs: 1,
    });
    expect((await read(N.sha))?.running).toBeNull();
  });

  it("refuses a release signed below the threshold, by the install service's own code", async () => {
    const bucket = new Bucket();
    const idx = [indexText({ serial: 1, releases: [N, NEXT] })];
    stock(bucket, N, idx);
    stock(bucket, NEXT, idx, { releaseSigners: [A] });
    const read = stockedReader({
      objects: () => objectsOf(bucket),
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
      nowMs: () => 0,
      ttlMs: 1,
    });
    const got = (await read(N.sha)) as StockedRead;
    expect(got.releases.map((r) => r.version)).toEqual(["1.4.2"]);
    expect(got.refused).toEqual([{ release_sha256: NEXT.sha, code: "GATE_RELEASE_UNSIGNED" }]);
  });

  it("offers the newest release above the adopted one with its fields, kernel delta and the adopted trust", async () => {
    const w = world();
    const s = w.state();
    expect(s.trust.adopted?.release_sha256).toBe(N.sha);
    const o = stockedOffer(s, (await w.read(N.sha)) as StockedRead);
    expect(o.offer?.release.version).toBe("1.4.3");
    const fields = JSON.parse(o.offer?.fields ?? "{}");
    expect(fields).toEqual({
      version: "1.4.3",
      release_sha256: NEXT.sha,
      kernel_sha256: kernelOf(NEXT),
      guards: NEXT.m.guards,
      trust: s.trust.adopted?.trust ?? s.trust.own,
    });
    expect(o.offer?.delta.map((d) => d.change)).toContain("kernel_changed");
  });

  it("offers nothing when no newer release is loaded, and says so", async () => {
    const w = world({ newer: false });
    const s = w.state();
    const read = (await w.read(N.sha)) as StockedRead;
    expect(stockedOffer(s, read).offer).toBeNull();
    const html = versionHtml({ state: s, running: read.running, signing: { intent: "i" } as never, stocked: read });
    expect(html).toContain("No release newer than the adopted one is loaded.");
    // No adoption is offered; the only form is the ledger-rules turn-on for the adopted release itself.
    expect(html).not.toContain("Adopt this release");
  });
});

describe("what Install › Version never offers, and what it still offers", () => {
  // a candidate N+1 above N, and a stable N+2 above it with a changed detection list and gate code.
  const CAND = release({ seq: 16, name: "v1.4.3-rc.1", channel: "candidate" });
  const STABLE2 = release({
    seq: 17,
    name: "v1.4.4",
    edit: (files) => {
      for (const f of ["detection.json", "wardensec-notary.zip"]) {
        const x = files[f];
        if (x !== undefined) files[f] = { ...x, sha256: hex(`${f} 1.4.4`) };
      }
    },
  });

  it("offers no candidate release: alone it is named and refused by the server check", async () => {
    const w = world({ listed: [N, CAND] });
    const s = w.state();
    const read = (await w.read(N.sha)) as StockedRead;
    expect(read.releases.map((r) => r.channel)).toEqual(["candidate", "stable"]);
    const o = stockedOffer(s, read);
    expect(o.offer).toBeNull();
    expect(o.candidates.map((r) => r.release_sha256)).toEqual([CAND.sha]);
    // The only fields on offer turn the ledger rules on for the adopted release; the candidate is in none of them.
    const allowed = offeredAdoptFields(s, null, read);
    expect(allowed).toEqual([foldRulesTurnOn(s)?.fields]);
    expect(allowed.some((f) => f.includes(CAND.sha))).toBe(false);
    const html = versionHtml({ state: s, running: read.running, signing: { intent: "i" } as never, stocked: read });
    expect(html).toContain("A candidate release is never offered here");
    expect(html).not.toContain("Adopt this release");
  });

  it("offers the newest stable release above a newer candidate, with what its files change", async () => {
    const w = world({ listed: [N, CAND, STABLE2] });
    const s = w.state();
    const read = (await w.read(N.sha)) as StockedRead;
    expect(read.refused).toEqual([]);
    const o = stockedOffer(s, read);
    expect(o.offer?.release.release_sha256).toBe(STABLE2.sha);
    expect(o.candidates.map((r) => r.release_sha256)).toEqual([CAND.sha]);
    const allowed = offeredAdoptFields(s, null, read);
    expect(allowed).toEqual([o.offer?.fields, foldRulesTurnOn(s)?.fields]);
    expect(allowed.some((f) => f.includes(CAND.sha))).toBe(false);
    expect(o.offer?.changes).toEqual(
      expect.arrayContaining([
        { kind: "catalogue", file: "detection.json" },
        { kind: "trust_path", file: "wardensec-notary.zip" },
      ]),
    );
    const html = versionHtml({ state: s, running: read.running, signing: { intent: "i" } as never, stocked: read });
    expect(html).toContain("What it detects changed (detection.json).");
    expect(html).toContain("A file the install service trusts changed: wardensec-notary.zip.");
  });

  for (const [what, index] of [
    ["revokes", { revokes: ["v1.4.2"] }],
    ["sets its minimum above", { minimum: 16 }],
  ] as [string, { revokes?: string[]; minimum?: number }][]) {
    it(`offers N+1 when the newest index ${what} the adopted release`, async () => {
      const w = world({ index });
      const s = w.state();
      const read = (await w.read(N.sha)) as StockedRead;
      expect(read.releases.map((r) => r.release_sha256)).toEqual([NEXT.sha]);
      expect(read.adoptedRefused?.release.seq).toBe(15);
      const o = stockedOffer(s, read);
      expect(o.blocked).toBeNull();
      expect(o.offer?.release.release_sha256).toBe(NEXT.sha);
      expect(offeredAdoptFields(s, null, read)).toEqual([o.offer?.fields, foldRulesTurnOn(s)?.fields]);
      const html = versionHtml({ state: s, running: read.running, signing: { intent: "i" } as never, stocked: read });
      expect(html).toContain("Adopt the newer release below to move off it.");
      expect(html).toContain("release.adopt/draft");
    });
  }

  it("does not keep an unread bucket for the whole ttl", async () => {
    let calls = 0;
    const read = stockedReader({
      objects: () => {
        calls++;
        return { get: () => Promise.reject(new Error("slow")), list: () => Promise.reject(new Error("slow")) };
      },
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
      nowMs: () => 0,
      ttlMs: 60_000,
    });
    expect(await read(N.sha)).toBeNull();
    await Promise.resolve();
    expect(await read(N.sha)).toBeNull();
    expect(calls).toBe(2);
  });
});

describe("Install › Version offers Adopt for a stocked newer release", () => {
  async function harness(w: ReturnType<typeof world>, bindPasskey = false) {
    const h = await consoleHarness(
      undefined,
      bindPasskey ? { hosts: { signer: RP_ID, console: "console.wd.example.test" } } : {},
    );
    h.clock.now = new Date(w.L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(w.state()),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      stocked: (adopted) => w.read(adopted),
    };
    return h;
  }
  const formOf = (body: string) => {
    const forms = [
      ...body.matchAll(/<form method="post" action="\/authority\/release\.adopt\/draft">([\s\S]*?)<\/form>/g),
    ];
    return forms.map((m) => {
      const fields: Record<string, string> = { note: "Upgrade reviewed." };
      for (const i of (m[1] ?? "").matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g)) {
        fields[i[1] ?? ""] = (i[2] ?? "").replace(/&quot;/g, '"').replace(/&amp;/g, "&");
      }
      return fields;
    });
  };

  it("offers and adopts only the declared rules the running kernel knows", async () => {
    const future = release({
      seq: 16,
      name: "v1.4.3",
      foldRules: ["cap_unattested", "future_rule", "last_credential"],
      edit: (files) => {
        const kernel = files["authority-kernel.js"];
        if (kernel) files["authority-kernel.js"] = { ...kernel, sha256: hex("future kernel") };
      },
    });
    const w = world({ listed: [N, future] });
    const read = (await w.read(N.sha)) as StockedRead;
    const offer = stockedOffer(w.state(), read).offer;
    if (!offer) throw new Error("missing upgrade offer");
    expect(offer.release.fold_rules).toEqual(["cap_unattested", "future_rule", "last_credential"]);
    expect(JSON.parse(offer.fields).fold_rules).toEqual(["cap_unattested", "last_credential"]);
    expect(offeredAdoptFields(w.state(), read.running, read)).toContain(offer.fields);
    const h = await harness(w, true);
    const page = await h.get(ALICE, "/install/reference/version");
    const form = [
      ...page.body.matchAll(/<form method="post" action="\/authority\/release\.adopt\/draft">[\s\S]*?<\/form>/g),
    ]
      .map(([text]) => text)
      .find((text) => text.includes(future.sha));
    if (!form) throw new Error("missing upgrade form");
    const body = await checkDraft(
      { L: w.L, a: w.keeper, h },
      "release.adopt",
      fillDraftForm(form, "release.adopt", { note: "Upgrade reviewed." }),
    );
    expect(body.fold_rules).toEqual(["cap_unattested", "last_credential"]);
    w.L.wait(4 * DAY);
    expect(w.state().trust.adopted).toMatchObject({
      release_sha256: future.sha,
      fold_rules: ["cap_unattested", "last_credential"],
    });
  });

  it("omits future names even when the new release declares no known rules", async () => {
    const future = release({ seq: 16, name: "v1.4.3", foldRules: ["future_rule"] });
    const w = world({ listed: [N, future] });
    const read = (await w.read(N.sha)) as StockedRead;
    const offer = stockedOffer(w.state(), read).offer;
    expect(offer?.release.fold_rules).toEqual(["future_rule"]);
    expect(JSON.parse(offer?.fields ?? "{}").fold_rules).toEqual([]);
  });

  it("shows Rules' source commit only when it can verify the running release", async () => {
    const w = world();
    const h = await harness(w);
    const verified = await h.get(ALICE, "/rules");
    expect(verified.status).toBe(200);
    expect(verified.body).toContain(`Release source <code>${N.m.commit.slice(0, 12)}</code>`);
    if (h.deps.authority === undefined) throw new Error("missing authority");
    h.deps.authority.stocked = async () => null;
    const unread = await h.get(ALICE, "/rules");
    expect(unread.status).toBe(200);
    expect(unread.body).not.toContain("Release source <code>");
  });

  it.each(RELEASE_DRAFT_CASES)("submits the Install form for %s through the signer and fold", async (variant) => {
    const repair = variant === "repair";
    const deploy = variant !== "ordinary adoption";
    const w = world({ newer: !repair });
    const h = await harness(w, true);
    const authority = h.deps.authority;
    if (!authority) throw new Error("missing release fixture");
    const commitment = "3".repeat(64);
    if (deploy) {
      authority.reviewReleaseDeployment = async (sha) =>
        sha === (repair ? N.sha : NEXT.sha)
          ? { commitment, intents: [], ...(repair ? { repair: true as const } : {}) }
          : null;
    }
    const page = await h.get(ALICE, "/install/reference/version");
    expect(page.status).toBe(200);
    const form = [
      ...page.body.matchAll(/<form method="post" action="\/authority\/release\.adopt\/draft">[\s\S]*?<\/form>/g),
    ]
      .map(([form]) => form)
      .find((form) => form.includes('name="repair_commitment"') === repair && form.includes('value="root"'));
    if (form === undefined) throw new Error(`missing ${variant} form`);
    const values = fillDraftForm(form, "release.adopt", { note: "Upgrade reviewed." });
    const body = await checkDraft({ L: w.L, a: w.keeper, h }, "release.adopt", values);
    expect(body.release_sha256).toBe(repair ? N.sha : NEXT.sha);
    expect(body.deployment_intents_sha256).toBe(deploy ? commitment : undefined);
  });

  it("carries a stocked release's declared rules through signing into the fold", async () => {
    const fingerprint = (k: ReturnType<typeof newKey>) => hex(Buffer.from(k.spki, "base64url"));
    const revoke = (
      w: ReturnType<typeof world>,
      of: ReturnType<typeof newKey>,
      by: ReturnType<typeof newKey>,
      refused = false,
    ) =>
      w.L.put(
        "credential.revoke",
        K1,
        { credential_id: of.credential_id, spki_sha256: fingerprint(of), reason: "Stolen." },
        { key: by, link: "anchor", refused },
      );
    const live = (s: FoldState) =>
      s.roster.keepers
        .flatMap((k) => k.credentials)
        .filter((c) => c.state === "live")
        .map((c) => c.credential_id);

    // Before any adoption the same last-credential revoke folds as it always has.
    const before = world({ newer: false });
    const spareBefore = newKey(K1);
    before.L.enrolling("credential.add", K1, {}, [spareBefore], { key: before.keeper });
    before.L.wait(4 * DAY);
    revoke(before, before.keeper, spareBefore);
    before.L.wait(4 * DAY);
    const lastBefore = revoke(before, spareBefore, spareBefore);
    const beforeState = before.state();
    expect(beforeState.decisions.find((d) => d.body_sha256 === lastBefore.body_sha256)?.status).toBe("applied");
    expect(live(beforeState)).toEqual([]);

    // The stocked release's verified manifest declares the rules; the offered fields carry them verbatim.
    const w = world({ declared: true });
    const spare = newKey(K1);
    w.L.enrolling("credential.add", K1, {}, [spare], { key: w.keeper });
    w.L.wait(4 * DAY);
    const read = (await w.read(N.sha)) as StockedRead;
    expect(read.releases.find((r) => r.release_sha256 === DECLARED.sha)?.fold_rules).toEqual(DECLARED.m.fold_rules);
    const offer = stockedOffer(w.state(), read);
    expect(offer.offer?.release.release_sha256).toBe(DECLARED.sha);
    expect(JSON.parse(offer.offer?.fields ?? "{}").fold_rules).toEqual(["cap_unattested", "last_credential"]);

    const h = await harness(w, true);
    const page = await h.get(ALICE, "/install/reference/version");
    expect(page.status).toBe(200);
    const form = [
      ...page.body.matchAll(/<form method="post" action="\/authority\/release\.adopt\/draft">[\s\S]*?<\/form>/g),
    ]
      .map(([f]) => f)
      .find((f) => f.includes('value="root"') && f.includes(DECLARED.sha));
    if (form === undefined) throw new Error("missing adoption form");
    const values = fillDraftForm(form, "release.adopt", { note: "Upgrade reviewed." });
    const body = await checkDraft({ L: w.L, a: w.keeper, h }, "release.adopt", values);
    expect(body.release_sha256).toBe(DECLARED.sha);
    expect(body.fold_rules).toEqual(["cap_unattested", "last_credential"]);

    // From the adoption's position the last live credential cannot be revoked.
    w.L.wait(4 * DAY);
    revoke(w, w.keeper, spare);
    w.L.wait(4 * DAY);
    const lastAfter = revoke(w, spare, spare, true);
    const afterState = w.state();
    expect(afterState.trust.adopted?.fold_rules).toEqual(["cap_unattested", "last_credential"]);
    expect(afterState.refused.find((r) => r.body_sha256 === lastAfter.body_sha256)?.reason).toBe("last_credential");
    expect(live(afterState)).toEqual([spare.credential_id]);
  });

  it("turns the rules on after an upgrade whose release declared nothing, by one signed record", async () => {
    const fingerprint = (k: ReturnType<typeof newKey>) => hex(Buffer.from(k.spki, "base64url"));
    const w = world();
    const spare = newKey(K1);
    w.L.enrolling("credential.add", K1, {}, [spare], { key: w.keeper });
    w.L.wait(4 * DAY);
    const h = await harness(w, true);
    const formsOf = (body: string) =>
      [...body.matchAll(/<form method="post" action="\/authority\/release\.adopt\/draft">[\s\S]*?<\/form>/g)].map(
        ([f]) => f,
      );
    // The upgrade itself: N+1 adopted in the old shape, its manifest declaring nothing.
    const page1 = await h.get(ALICE, "/install/reference/version");
    const upgradeForm = formsOf(page1.body).find((f) => f.includes('value="root"') && f.includes(NEXT.sha));
    if (upgradeForm === undefined) throw new Error("missing upgrade adoption form");
    const upgradeBody = await checkDraft(
      { L: w.L, a: w.keeper, h },
      "release.adopt",
      fillDraftForm(upgradeForm, "release.adopt", { note: "Upgrade reviewed." }),
    );
    expect(upgradeBody.release_sha256).toBe(NEXT.sha);
    expect(upgradeBody.fold_rules).toBeUndefined();
    w.L.wait(4 * DAY);
    // The console now runs the adopted release: its kernel is the running one, and the rules are still off.
    const runningNext = { release_sha256: NEXT.sha, kernel_sha256: kernelOf(NEXT), guards: NEXT.m.guards };
    const stateNext = (): FoldState => fold(w.L.input({ trust: { models: [], release: runningNext } }), w.L.now());
    if (!h.deps.authority) throw new Error("missing authority");
    h.deps.authority.fold = () => Promise.resolve(stateNext());
    const before = stateNext();
    expect(before.trust.adopted?.fold_rules).toEqual([]);
    expect(foldRulesTurnOn(before)?.missing).toEqual(["cap_unattested", "last_credential", "model_target_v1"]);
    h.clock.now = new Date(w.L.t);
    const page2 = await h.get(ALICE, "/install/reference/version");
    expect(page2.body).toContain("Turn on 3 ledger rules that came with this release");
    expect(page2.body).toContain("last passkey that can still approve is refused");
    const turnOnForm = formsOf(page2.body).find((f) => f.includes('value="root"'));
    if (turnOnForm === undefined) throw new Error("missing turn-on form");
    const body = await checkDraft(
      { L: w.L, a: w.keeper, h },
      "release.adopt",
      fillDraftForm(turnOnForm, "release.adopt", { note: "Turn them on." }),
    );
    expect(body.release_sha256).toBe(NEXT.sha);
    expect(body.kernel_sha256).toBe(kernelOf(NEXT));
    expect(body.fold_rules).toEqual(["cap_unattested", "last_credential", "model_target_v1"]);
    expect(stateNext().trust.adopted?.fold_rules).toEqual([]);
    w.L.wait(4 * DAY);
    const after = stateNext();
    expect(after.trust.adopted?.fold_rules).toEqual(["cap_unattested", "last_credential", "model_target_v1"]);
    expect(foldRulesTurnOn(after)).toBeNull();
    // From that record's position the last live credential cannot be revoked.
    w.L.put(
      "credential.revoke",
      K1,
      { credential_id: w.keeper.credential_id, spki_sha256: fingerprint(w.keeper), reason: "Stolen." },
      { key: spare, link: "anchor" },
    );
    w.L.wait(4 * DAY);
    const last = w.L.put(
      "credential.revoke",
      K1,
      { credential_id: spare.credential_id, spki_sha256: fingerprint(spare), reason: "Stolen." },
      { key: spare, link: "anchor", refused: true },
    );
    const end = stateNext();
    expect(end.refused.find((r) => r.body_sha256 === last.body_sha256)?.reason).toBe("last_credential");
    // The done state names when they came into force, and the item is gone.
    const page3 = await h.get(ALICE, "/install/reference/version");
    expect(page3.body).not.toContain("Turn on 2 ledger rules");
    expect(page3.body).toContain("are in force since");
  });

  it("never offers an adoption that would turn a ledger rule off, and says so in plain words", async () => {
    const w = world({ declared: true });
    const own = w.state().trust.own;
    if (own === null) throw new Error("no own trust");
    // The declaring release is adopted, so its rules are in force; this console still runs the older one.
    w.L.put(
      "release.adopt",
      K1,
      {
        version: "1.4.3",
        release_sha256: DECLARED.sha,
        kernel_sha256: kernelOf(DECLARED),
        trust: { ...own },
        guards: DECLARED.m.guards,
        fold_rules: ["cap_unattested", "last_credential"],
      },
      { key: w.keeper },
    );
    w.L.wait(4 * DAY);
    const s = w.state();
    const read = (await w.read(DECLARED.sha)) as StockedRead;
    expect(s.trust.adopted?.fold_rules).toEqual(["cap_unattested", "last_credential"]);
    expect(read.running).not.toBeNull();
    expect(adoptionDropsRules(s, read.running as never)).toBe(true);
    expect(offeredAdoptFields(s, read.running, read)).toEqual([]);
    const html = versionHtml({ state: s, running: read.running, signing: { intent: "i" } as never, stocked: read });
    expect(html).toContain("would turn off a ledger rule in force, so the ledger would refuse it");
    expect(html).not.toContain('id="adopt-note"');
  });

  it("shows the signed solo lock in the offer and its signing review", async () => {
    const w = world();
    const seconds = 48 * 3600;
    w.L.put(
      "policy.change",
      K1,
      {
        change: { key: "assurance.solo_locks", op: "set", subject: "root.long", value: seconds },
        effect: {
          class: "restraint",
          before_sha256: valueSha256({}),
          after_sha256: valueSha256({ "root.long": seconds }),
        },
        reason: "Allow more time to review release changes.",
      },
      { key: w.keeper, link: "anchor" },
    );
    w.L.wait(MIN);
    const h = await harness(w);
    const page = await h.get(ALICE, "/install/reference/version");
    expect(page.body).toContain("Adoption waits 48 hours after approval.");
    const [form] = formOf(page.body);
    if (form === undefined) throw new Error("missing adoption form");
    const review = await h.post(ALICE, "/authority/release.adopt/draft", form);
    expect(review.status).toBe(200);
    expect(review.body).toContain("It waits 48 hours after the last approval");
  });

  it("offers a same-release repair only for the latest marked review and binds its exact digest to the draft", async () => {
    const w = world({ newer: false });
    const h = await harness(w);
    if (!h.deps.authority) throw new Error("missing authority service");
    const commitment = "3".repeat(64);
    let review = { commitment, intents: [], repair: true as const };
    h.deps.authority.reviewReleaseDeployment = (sha) => Promise.resolve(sha === N.sha ? review : null);
    const page = await h.get(ALICE, "/install/reference/version");
    expect(page.body).toContain("Review repair");
    const form = formOf(page.body).find((item) => item.repair_commitment === commitment);
    if (form === undefined) throw new Error("missing repair form");
    expect(JSON.parse(form.fields ?? "{}")).toMatchObject({ release_sha256: N.sha });
    const altered = await h.post(ALICE, "/authority/release.adopt/draft", {
      ...form,
      repair_commitment: "4".repeat(64),
    });
    expect(altered.status).toBe(422);
    const draft = await h.post(ALICE, "/authority/release.adopt/draft", form);
    expect(draft.status).toBe(200);
    expect(draft.body).toContain(`&quot;deployment_intents_sha256&quot;:&quot;${commitment}&quot;`);
    review = { ...review, commitment: "5".repeat(64) };
    expect((await h.post(ALICE, "/authority/release.adopt/draft", form)).status).toBe(422);
    expect((await h.get(VIEWER, "/install/reference/version")).body).not.toContain("Review repair");
  });

  it("does not diagnose a lookup failure when a release has no matching deployment review", async () => {
    const h = await harness(world({ tampered: true }));
    if (!h.deps.authority) throw new Error("missing authority");
    const page = await h.get(ALICE, "/install/reference/version");
    const form = formOf(page.body).find((f) => (f.fields ?? "").includes(NEXT.sha));
    if (!form) throw new Error("missing offer");
    h.deps.authority.reviewReleaseDeployment = async () => null;
    const result = await h.post(ALICE, "/authority/release.adopt/draft", form);
    expect(result.status).toBe(409);
    expect(result.body).toContain("No deployment plan matches this release and request.");
    expect(result.body).not.toContain("The plan lookup failed");
  });

  it("shows N+1 with the 24-hour wait, drafts its release.adopt, and refuses fields it did not offer", async () => {
    const w = world({ tampered: true });
    const h = await harness(w);
    const page = await h.get(ALICE, "/install/reference/version");
    expect(page.body).toContain("Loaded and verified: v1.4.3 (sequence 16)");
    expect(page.body).toContain("waits 24 hours");
    expect(page.body).toContain("did not verify (GATE_RELEASE_UNSIGNED)");
    expect(page.body).not.toMatch(/automatic/i);
    const forms = formOf(page.body);
    // The stocked offer's form and the ledger-rules turn-on for the adopted release; this test drafts the offer.
    expect(forms).toHaveLength(2);
    const form = forms.find((f) => (f.fields ?? "").includes(NEXT.sha)) as Record<string, string>;
    expect(JSON.parse(form.fields ?? "{}")).toMatchObject({ version: "1.4.3", release_sha256: NEXT.sha });
    expect((await h.post(ALICE, "/authority/release.adopt/draft", form)).status).toBe(200);
    // the release whose json was swapped, or N+1 under another kernel, is refused before the draft.
    const forged = (over: Record<string, string>) => ({
      ...form,
      fields: JSON.stringify({ ...JSON.parse(form.fields ?? "{}"), ...over }),
    });
    for (const f of [
      forged({ release_sha256: w.bad.sha, version: "1.4.4" }),
      forged({ kernel_sha256: "f".repeat(64) }),
    ]) {
      const r = await h.post(ALICE, "/authority/release.adopt/draft", f);
      expect(r.status).toBe(422);
      expect(r.body).toContain("drafted from its own page");
    }
    // A viewer sees the release and no form.
    const viewer = await h.get(VIEWER, "/install/reference/version");
    expect(viewer.body).toContain("Loaded and verified: v1.4.3");
    expect(viewer.body).not.toContain("release.adopt/draft");
  });
});
