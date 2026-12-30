// What the console offers during and after an upgrade. The console is part of the last stack, so during an
// upgrade it still runs the old release, while the ledger already names the new one as adopted.
import { createHash } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { ReleaseObjects } from "../authority/trust-facts.js";
import {
  BUILT_IN,
  Bucket,
  hex,
  T0 as INDEX_START,
  indexText,
  type Rel,
  release,
  stock,
} from "../gate/__fixtures__/stocked.js";
import { checkDraft, fillDraftForm } from "../signer/__fixtures__/draft-roundtrip.js";
import { RP_ID } from "../testing/authority-ledger.js";
import { ALICE, consoleHarness } from "./__fixtures__/signing.js";
import { SignOutcomes } from "./authority/decide.js";
import { DAY, K1, Ledger, newKey } from "./pages/__fixtures__/authority.js";
import { type StockedRead, stockedReader } from "./stocked-releases.js";

/** The trust files of earlier releases that a release carries. `tools/trust-delta.ts archive` writes them. */
const archive = vi.hoisted(() => ({ files: {} as Record<string, unknown> }));
vi.mock("../authority/kernel/data/history/index.js", () => ({ HISTORY_FILES: archive.files, HISTORY_RELEASES: {} }));
afterEach(() => {
  for (const name of Object.keys(archive.files)) delete archive.files[name];
});

const HOUR = DAY / 24;
const kernelOf = (r: Rel) => r.m.files["authority-kernel.js"]?.sha256 ?? "";
const OLD = release({ seq: 15 });
/** A later release. Only the named files differ from the old release. `rules` are the ledger rules it declares. */
function changed(names: readonly string[], seq = 16, version = "v1.4.3", rules?: readonly string[]): Rel {
  const next = release({
    seq,
    name: version,
    ...(rules === undefined ? {} : { foldRules: [...rules] }),
    edit: (files) => {
      for (const name of names) {
        const file = files[name];
        if (file !== undefined) files[name] = { ...file, sha256: hex(`${name} ${version}`) };
      }
    },
  });
  // release.json also names the guarded code by its hash.
  next.m.guards = {
    ...next.m.guards,
    verifier: next.m.files["wardensec-verifier.zip"]?.sha256 as string,
    fence_writer: next.m.files["wardensec-fence-writer.zip"]?.sha256 as string,
  };
  return { ...next, json: Buffer.from(JSON.stringify(next.m)) };
}

const KEYS = ["k1", "k2"].map((kid) => ({ kid, role: "release", class: "security_key", custody: "yubikey" }));
/** Both release signatures verified, as the console's launcher reports it. */
const SIGNED_BY_TWO = {
  root_version: 1,
  thresholds: { release: 2, root: 2 },
  keys: KEYS,
  signers: KEYS,
  pending: [],
} as never;

/** The list of passkey models is one of the trust files inside a release. The old release has none, a new one adds one. */
const OLD_MODELS = { models: [] };
const DENIED_MODEL = [
  { aaguid: "00000000-0000-0000-0000-000000000001", status: "denied", aaguid_ext: "optional", roots: [] },
] as const;

/** An install founded on the old release. The old console runs. Later releases are loaded. */
async function install(...later: Rel[]) {
  const bucket = new Bucket();
  const index = [indexText({ serial: 1, releases: [OLD, ...later] })];
  const load = (r: Rel) => stock(bucket, r, index);
  load(OLD);
  const objects: ReleaseObjects = {
    get: (key) => bucket.get(key),
    list: async (prefix) => (await bucket.list(prefix)).map((key, i) => ({ key, lm: i })),
  };
  const L = new Ledger();
  let running = OLD;
  let readAt = 0;
  let models: readonly (typeof DENIED_MODEL)[number][] = [];
  const base = new Ledger().genesis([newKey(K1)]).body.install as Record<string, Json>;
  const keeper = newKey(K1);
  L.genesis([keeper], undefined, {
    install: {
      ...base,
      release: {
        version: "1.4.2",
        release_sha256: OLD.sha,
        kernel_sha256: kernelOf(OLD),
        seq: 15,
        // The rules in force before the upgrade are those that the next release declares: an adoption drops none.
        ...(later[0]?.m.fold_rules === undefined ? {} : { fold_rules: later[0].m.fold_rules }),
      },
    },
  });
  const reader = (ttlMs = 1) =>
    stockedReader({
      objects: () => objects,
      builtInRoot: BUILT_IN,
      allowTestRoots: true,
      running: { release_sha256: running.sha, kernel_sha256: kernelOf(running) },
      nowMs: () => readAt,
      ttlMs,
    });
  /** How the console reads the bucket. By default nothing is kept between two reads. */
  let stocked: ReturnType<typeof reader> = (...asked) => reader()(...asked);
  const state = (): FoldState => {
    const own = { release_sha256: running.sha, kernel_sha256: kernelOf(running), guards: running.m.guards };
    return fold(L.input({ trust: { models, release: own } } as never), L.now());
  };
  const h = await consoleHarness(undefined, { hosts: { signer: RP_ID, console: "console.wd.example.test" } });
  h.clock.now = new Date(L.t);
  const plans = new Map<string, { commitment: string; intents: []; repair?: true }>();
  h.deps.authority = {
    fold: () => Promise.resolve(state()),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    stocked: (...asked) => stocked(...asked),
    reviewReleaseDeployment: (sha) => Promise.resolve(plans.get(sha) ?? null),
    releaseTrust: () => Promise.resolve(SIGNED_BY_TWO),
  };
  const forms = async () => {
    const page = await h.get(ALICE, "/install/reference/version");
    expect(page.status).toBe(200);
    return {
      page: page.body,
      forms: [
        ...page.body.matchAll(/<form method="post" action="\/authority\/release\.adopt\/draft">[\s\S]*?<\/form>/g),
      ].map(([form]) => form),
    };
  };
  const sign = async (form: string | undefined, wait = 4 * DAY) => {
    if (form === undefined) throw new Error("the page has no such form");
    const body = await checkDraft(
      { L, a: keeper, h },
      "release.adopt",
      fillDraftForm(form, "release.adopt", { note: "Upgrade reviewed." }),
    );
    L.wait(wait);
    h.clock.now = new Date(L.t);
    return body;
  };
  /** The last stack moved: the console now runs this release, with the passkey models inside it. */
  const consoleRuns = (r: Rel, its: typeof models = []) => {
    running = r;
    models = its;
  };
  /** The server's clock, for the console and its read of the release bucket. */
  const serverTime = (ms: number) => {
    readAt = ms;
    h.clock.now = new Date(ms);
  };
  /** One reader with the five minutes of the deployed console. */
  const keepReads = () => {
    stocked = reader(5 * 60_000);
  };
  /** The answers of the bucket, in order. The last one repeats. Returns how each was asked for. */
  const answers = (...reads: (StockedRead | null)[]) => {
    const asked: ("fresh" | undefined)[] = [];
    stocked = (_adopted, use) => {
      asked.push(use);
      return Promise.resolve(reads[Math.min(asked.length, reads.length) - 1] ?? null);
    };
    return asked;
  };
  const readNow = () => reader()(state().trust.adopted?.release_sha256 ?? null);
  /** A newer signed index, loaded with the old release, takes these releases back. */
  const withdraw = (...taken: Rel[]) => {
    index.push(
      indexText({
        serial: 2,
        prev: hex(index[0] as Buffer),
        releases: [OLD, ...later],
        withdraws: taken.map((r) => r.m.seq),
      }),
    );
    load(OLD);
  };
  return {
    h,
    L,
    keeper,
    state,
    plans,
    load,
    forms,
    sign,
    consoleRuns,
    serverTime,
    keepReads,
    answers,
    readNow,
    withdraw,
  };
}

/** `warden upgrade` loaded the release and its plan, an approver signed, the lock passed. A stack then rolled back. */
async function halfDone(next: Rel, ...later: Rel[]) {
  const w = await install(next, ...later);
  w.load(next);
  w.plans.set(next.sha, { commitment: "3".repeat(64), intents: [] });
  await w.sign((await w.forms()).forms.find((form) => form.includes(next.sha)));
  expect(w.state().trust.adopted?.release_sha256).toBe(next.sha);
  // The customer reran `warden upgrade`. Setup published the repair review and said:
  // "The repair plan is ready. In Install, Version, choose Review repair."
  w.plans.set(next.sha, { commitment: "4".repeat(64), intents: [], repair: true });
  return w;
}

describe("the repair of an upgrade that stopped before the console moved", () => {
  it.each([
    ["the ledger kernel", "authority-kernel.js"],
    ["the Defend verifier", "wardensec-verifier.zip"],
    ["the fence writer", "wardensec-fence-writer.zip"],
  ])("is offered when the new release changes %s", async (_what, file) => {
    const next = changed([file]);
    const w = await halfDone(next);
    const { page, forms } = await w.forms();
    expect(forms.some((form) => form.includes('name="repair_commitment"'))).toBe(true);
    expect(page).toContain("Review repair");
  });

  it("control: is offered when the new release changes only other files", async () => {
    const next = changed(["wardensec-gate.zip"]);
    const w = await halfDone(next);
    const { page, forms } = await w.forms();
    expect(page).toContain("Review repair");
    const body = await w.sign(forms.find((form) => form.includes('name="repair_commitment"')));
    expect(body).toMatchObject({ release_sha256: next.sha, deployment_intents_sha256: "4".repeat(64) });
  });

  // The only ways out that the old console leaves when the repair is not offered.
  it("control: a still newer release can be signed instead", async () => {
    const next = changed(["authority-kernel.js"]);
    const later = changed(["authority-kernel.js"], 17, "v1.4.4");
    const w = await halfDone(next, later);
    w.load(later);
    w.plans.set(later.sha, { commitment: "5".repeat(64), intents: [] });
    const { forms } = await w.forms();
    const body = await w.sign(forms.find((form) => form.includes(later.sha)));
    expect(body).toMatchObject({ release_sha256: later.sha, deployment_intents_sha256: "5".repeat(64) });
  });

  it("control: the release that the old console runs can be signed again, with a plan for it", async () => {
    const next = changed(["authority-kernel.js"]);
    const w = await halfDone(next);
    w.plans.set(OLD.sha, { commitment: "6".repeat(64), intents: [] });
    const { forms } = await w.forms();
    const body = await w.sign(forms.find((form) => form.includes(OLD.sha)));
    expect(body).toMatchObject({ release_sha256: OLD.sha, deployment_intents_sha256: "6".repeat(64) });
  });
});

/** The whole upgrade worked: an approver signed, the wait passed, and the console runs the new release too. */
async function finished(next: Rel, ...models: Parameters<Awaited<ReturnType<typeof install>>["consoleRuns"]>[1][]) {
  const w = await install(next);
  w.load(next);
  w.plans.set(next.sha, { commitment: "3".repeat(64), intents: [] });
  await w.sign((await w.forms()).forms.find((form) => form.includes(next.sha)));
  w.consoleRuns(next, ...models);
  return w;
}

// Some releases need a second signature after the console moved. The plan of the finished upgrade must not be in that
// record: src/gate/upgrade-after.test.ts shows what the gate and the applier do with it.
describe("the second signature after a finished upgrade", () => {
  it("does not carry the finished plan when the release has new ledger rules", async () => {
    const w = await finished(changed(["wardensec-gate.zip"]));
    const { forms } = await w.forms();
    const body = await w.sign(forms.find((form) => form.includes("Turn on these rules")));
    expect(body.deployment_intents_sha256).toBeUndefined();
  });

  // The kernel lets such a record take effect at once, but only when it names no deployment plan: see "gives the
  // restraining lock only to an adoption whose sole change is added rules" in src/authority/kernel/rules-epoch.test.ts.
  it("turns on rules that only restrict, without a wait", async () => {
    const w = await finished(changed(["wardensec-gate.zip"], 16, "v1.4.3", ["model_target_v1"]));
    const { forms } = await w.forms();
    const form = forms.find((text) => text.includes("Turn on these rules"));
    expect(form).toContain('name="class" value="restraint"');
    await w.sign(form, HOUR);
    const { trust, refused } = w.state();
    expect({ rules: trust.adopted?.fold_rules, refused: refused.map(({ reason }) => reason) }).toEqual({
      rules: ["cap_unattested", "last_credential", "model_target_v1"],
      refused: [],
    });
  });

  it("does not carry the finished plan when the release has a changed trust file", async () => {
    archive.files[createHash("sha256").update(JSON.stringify(OLD_MODELS)).digest("hex")] = OLD_MODELS;
    const next = changed(["wardensec-gate.zip"]);
    const w = await finished(next, DENIED_MODEL);
    // The old console signed the trust files that it knows. So the new console does not count as adopted yet.
    expect(w.state().trust).toMatchObject({ current: false, adopted: { release_sha256: next.sha } });
    expect(w.state().alarms.map(({ code }) => code)).toContain("RELEASE_NOT_ADOPTED");
    const { forms } = await w.forms();
    const body = await w.sign(forms.find((form) => form.includes(next.sha)));
    expect(w.state().trust).toMatchObject({ current: true, adopted: { release_sha256: next.sha } });
    expect(body.deployment_intents_sha256).toBeUndefined();
  });

  it("control: such a release refuses its own adoption when it does not carry the old trust file", async () => {
    const w = await finished(changed(["wardensec-gate.zip"]), DENIED_MODEL);
    expect(w.state().refused.map(({ reason }) => reason)).toEqual(["trust_unknown"]);
    expect(w.state().trust.adopted?.release_sha256).toBe(OLD.sha);
  });
});

// The applier moves no stack after the end of the signed release index. An adoption signed then would name a release in
// the ledger that cannot arrive.
describe("an adoption after the end of the signed release index", () => {
  /** The index of this file's releases ends 30 days after its issue. */
  const END = INDEX_START + 30 * DAY;
  const loaded = async () => {
    const next = changed(["wardensec-gate.zip"]);
    const w = await install(next);
    w.load(next);
    w.plans.set(next.sha, { commitment: "3".repeat(64), intents: [] });
    return { w, next };
  };

  it("is offered until the last moment", async () => {
    const { w, next } = await loaded();
    w.serverTime(END - 1);
    const { page, forms } = await w.forms();
    expect(page).not.toContain("data-adopt-closed");
    const form = forms.find((text) => text.includes(next.sha));
    expect((await post(w, form)).status).toBe(200);
  });

  it("is neither offered nor drafted from the end date on", async () => {
    const { w, next } = await loaded();
    w.serverTime(END - 1);
    const form = (await w.forms()).forms.find((text) => text.includes(next.sha));
    w.serverTime(END);
    const { page, forms } = await w.forms();
    expect(forms.filter((text) => text.includes(next.sha))).toEqual([]);
    expect(page).toContain("data-adopt-closed");
    expect(page).toContain("The signed release index ended on");
    expect(page).toContain("so no release can be adopted now");
    // A form from before the end date, or fields posted by hand.
    const refused = await post(w, form);
    expect(refused.status).toBe(409);
    expect(refused.body).toContain("so no release can be adopted now");
    expect(refused.body).toContain("warden refresh");
    expect(refused.body).not.toContain("/warrant#");
  });

  it("is refused for the repair of a stopped upgrade too, which moves the same stacks", async () => {
    const w = await halfDone(changed(["wardensec-gate.zip"]));
    w.serverTime(END - 1);
    const form = (await w.forms()).forms.find((text) => text.includes('name="repair_commitment"'));
    w.serverTime(END);
    const { page, forms } = await w.forms();
    expect(page).toContain("data-adopt-closed");
    expect(forms.filter((text) => text.includes("repair_commitment"))).toEqual([]);
    const refused = await post(w, form);
    expect(refused.status).toBe(409);
    expect(refused.body).toContain("so no release can be adopted now");
  });

  it("closes the return to an older release too, and gives no command for its plan", async () => {
    const w = await finished(changed(["wardensec-gate.zip"]));
    w.plans.set(OLD.sha, { commitment: "6".repeat(64), intents: [] });
    w.serverTime(END - 1);
    const before = await w.forms();
    expect(before.page).toContain("Return to v1.4.2</h3>");
    const form = before.forms.find((text) => text.includes('id="adopt-return-note"'));
    w.serverTime(END);
    const { page } = await w.forms();
    expect(page).toContain("No return to v1.4.2</h3>");
    expect(page).toContain("data-adopt-closed");
    expect(page).not.toMatch(/adopt-return-note|upgrade --to v1\.4\.2/);
    await refuses(w, form, "so no release can be adopted now");
  });

  it("stops the ledger rules of the release that already runs too", async () => {
    const w = await finished(changed(["wardensec-gate.zip"], 16, "v1.4.3", ["model_target_v1"]));
    w.serverTime(END - 1);
    const form = (await w.forms()).forms.find((text) => text.includes("Turn on these rules"));
    w.serverTime(END);
    const { page, forms } = await w.forms();
    expect(page).toContain("Settings of the running release keep working.");
    expect(page).toContain("data-adopt-closed");
    expect(forms).toEqual([]);
    await refuses(w, form, "so no release can be adopted now");
  });

  it("is not offered from a read that was made before the end", async () => {
    const { w, next } = await loaded();
    w.keepReads();
    w.serverTime(END - 1);
    expect((await w.forms()).forms.some((text) => text.includes(next.sha))).toBe(true);
    w.serverTime(END + 1000);
    const { page, forms } = await w.forms();
    expect(forms).toEqual([]);
    expect(page).toContain("data-adopt-closed");
    expect(page).toContain("The signed release index ended on");
  });
});

type Installed = Awaited<ReturnType<typeof install>>;
const post = (w: Installed, form: string | undefined) => {
  if (form === undefined) throw new Error("the page has no such form");
  return w.h.post(ALICE, "/authority/release.adopt/draft", fillDraftForm(form, "release.adopt", { note: "Move." }));
};
/** The form was offered earlier. Now it gives no signing link, and the answer says why. */
const refuses = async (w: Installed, form: string | undefined, why: string) => {
  const refused = await post(w, form);
  expect(refused.status).toBe(409);
  expect(refused.body).toContain(why);
  expect(refused.body).not.toContain("/warrant#");
};
const UNREAD = "could not be read, so no release can be adopted now";
const NOT_LISTED = "does not list this release as one to run";

// The page can show a read that is some minutes old. A signature is prepared only from a read made for that request.
describe("an adoption of a release that the signed index no longer gives", () => {
  /** Each form that Version can offer, and the release that it names. */
  const FORMS: [string, () => Promise<{ w: Installed; target: Rel; text: string }>][] = [
    [
      "a newer release",
      async () => {
        const target = changed(["wardensec-gate.zip"]);
        const w = await install(target);
        w.load(target);
        w.plans.set(target.sha, { commitment: "3".repeat(64), intents: [] });
        return { w, target, text: target.sha };
      },
    ],
    [
      "the repair of a stopped upgrade",
      async () => {
        const target = changed(["wardensec-gate.zip"]);
        return { w: await halfDone(target), target, text: 'name="repair_commitment"' };
      },
    ],
    [
      "the ledger rules of the running release",
      async () => {
        const target = changed(["wardensec-gate.zip"], 16, "v1.4.3", ["model_target_v1"]);
        return { w: await finished(target), target, text: "Turn on these rules" };
      },
    ],
    [
      "the trust files of the running release",
      async () => {
        archive.files[createHash("sha256").update(JSON.stringify(OLD_MODELS)).digest("hex")] = OLD_MODELS;
        const target = changed(["wardensec-gate.zip"]);
        return { w: await finished(target, DENIED_MODEL), target, text: target.sha };
      },
    ],
    [
      "the return to the release adopted before",
      async () => {
        const w = await finished(changed(["wardensec-gate.zip"]));
        w.plans.set(OLD.sha, { commitment: "6".repeat(64), intents: [] });
        return { w, target: OLD, text: 'id="adopt-return-note"' };
      },
    ],
  ];
  const formOf = async (w: Installed, text: string) => (await w.forms()).forms.find((form) => form.includes(text));

  it.each(FORMS)(
    "prepares no signature for %s after its withdrawal, also while the page still shows it",
    async (...c) => {
      const { w, target, text } = await c[1]();
      w.keepReads();
      w.serverTime(INDEX_START + DAY);
      const form = await formOf(w, text);
      w.serverTime(INDEX_START + DAY + 1000);
      w.withdraw(target);
      // Still the kept read.
      expect(await formOf(w, text)).toBeDefined();
      await refuses(w, form, NOT_LISTED);
      // The read made for the draft is what the page shows from then on.
      expect(await formOf(w, text)).toBeUndefined();
    },
  );

  it.each(FORMS)("prepares no signature for %s when the bucket cannot be read", async (...c) => {
    const { w, text } = await c[1]();
    w.serverTime(INDEX_START + DAY);
    const form = await formOf(w, text);
    w.answers(null);
    expect(await formOf(w, text)).toBeUndefined();
    await refuses(w, form, UNREAD);
  });

  it.each(FORMS)("decides on %s from one read made for the draft", async (...c) => {
    const { w, text } = await c[1]();
    w.serverTime(INDEX_START + DAY);
    const form = await formOf(w, text);
    const asked = w.answers(await w.readNow(), null);
    expect((await post(w, form)).status).toBe(200);
    expect(asked).toEqual(["fresh"]);
    await refuses(w, form, UNREAD);
  });

  it.each(FORMS)("prepares no signature for %s without a verified index", async (...c) => {
    const { w, text } = await c[1]();
    w.serverTime(INDEX_START + DAY);
    const form = await formOf(w, text);
    const read = await w.readNow();
    if (read === null) throw new Error("the fixture's bucket could not be read");
    const { index_expires: _, ...rest } = read;
    w.answers(rest);
    expect(await formOf(w, text)).toBeUndefined();
    await refuses(w, form, "No signed release index could be verified");
  });

  // The console knows its own release from its start. That is no proof that the release may still be adopted.
  it.each([
    ["the bucket cannot be read", UNREAD, (w: Installed) => void w.answers(null)],
    ["the index takes that release back", NOT_LISTED, (w: Installed) => w.withdraw(OLD)],
  ])("does not offer the older release that the console still runs when %s", async (_what, why, change) => {
    const w = await halfDone(changed(["authority-kernel.js"]));
    w.plans.set(OLD.sha, { commitment: "6".repeat(64), intents: [] });
    const own = { version: "1.4.2", release_sha256: OLD.sha, kernel_sha256: kernelOf(OLD) };
    if (w.h.deps.authority !== undefined) Object.assign(w.h.deps.authority, { release: own });
    w.serverTime(INDEX_START + DAY);
    const form = await formOf(w, OLD.sha);
    change(w);
    const { page, forms } = await w.forms();
    // The page still names the release that runs.
    expect(page).toContain("v1.4.2");
    expect(page).toContain("data-adopt-closed");
    expect(forms.filter((text) => text.includes(OLD.sha))).toEqual([]);
    await refuses(w, form, why);
  });
});
