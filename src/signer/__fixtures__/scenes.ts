import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import { bodyText, facts, GENESIS, KEEPER_B, warrantCases } from "../../authority/__fixtures__/warrant.js";
import { canon } from "../../authority/kernel/canon.js";
import { SPARE_BUTTON } from "../../authority/words/keyclass.js";
import { ACCOUNT } from "../../testing/authority-ledger.js";
import { handleSignerRequest, type SignerConfig } from "../server.js";
import { draftedAt, fakeRegistrar } from "./browser.js";
import type { Tab } from "./chromium.js";
import { FACTS, HOST, INTENT, intentIssued, keeper } from "./plan-page.js";

// Test-only: the signer's pages as a person meets them, served by the signer's own handler under its own headers, for
// the browser tests and the pictures taken for a review.

export interface Scene {
  readonly name: string;
  readonly path: "/sign" | "/register" | "/warrant" | "/enrol";
  readonly instance: string;
  /** The link the console makes, or a fragment that is not one. */
  readonly link: Record<string, unknown> | string;
  /** What is typed at a response plan's gate, so the bar shows its check words. */
  readonly typed?: string;
  /** Minutes on the device's clock past the record's draft; none when left out. */
  readonly minutes?: number;
}

const sha = (t: string): string => createHash("sha256").update(t).digest("hex");
const credentials = [{ id: keeper.credential.id, key_class: "device_bound" }];

function record(name: string, of: string): Scene {
  const c = warrantCases(sha).find((x) => x.name === of);
  if (c === undefined) throw new Error(`no case ${of}`);
  return { name, path: "/warrant", instance: "acme-prod", link: { body: c.text, facts: c.facts, credentials } };
}

function plan(name: string, unlocked: boolean): Scene {
  const at = new URL("../../verifier/plan/__vectors__/plans/00.json", import.meta.url);
  const v = JSON.parse(readFileSync(at, "utf8")) as { text: string; expect: { seal: string[] } };
  const body = JSON.parse(v.text) as { instance_id: string; plan_id: string };
  return {
    name,
    path: "/warrant",
    instance: body.instance_id,
    link: {
      body: v.text,
      facts: FACTS,
      credentials,
      return: `/defend/plans/${body.plan_id}/sign`,
      intent: INTENT,
    },
    ...(unlocked ? { typed: v.expect.seal.slice(0, 2).join(" ") } : {}),
  };
}

function act(name: string, minutes = 0): Scene {
  const at = new URL("../../verifier/__vectors__/records/00.json", import.meta.url);
  const { text } = JSON.parse(readFileSync(at, "utf8")) as { text: string };
  const { body } = JSON.parse(text) as { body: { instance_id: string } };
  return {
    name,
    path: "/warrant",
    instance: body.instance_id,
    link: { body: canon(body), facts: FACTS, credentials, return: "/defend/decide", intent: INTENT },
    minutes,
  };
}

function orderReview(): Scene {
  const order = warrantCases(sha).find((x) => x.name === "defend.order managed")?.text ?? "";
  const body = bodyText("defend.order_review", {
    ref: { seq: 39, body_sha256: sha(order) },
    report: { would_fire: 2, sha256: "4".repeat(64) },
  });
  return {
    name: "signer-order-review",
    path: "/warrant",
    instance: "acme-prod",
    link: { body, facts: facts("loud"), credentials, order },
  };
}

function enrol(name = "signer-enrol", chosen: Record<string, unknown> = {}): Scene {
  const body = { ...JSON.parse(GENESIS), ...chosen };
  delete body.keeper.credentials;
  return {
    name,
    path: "/enrol",
    instance: "acme-prod",
    link: { body: canon(body), facts: facts("special") },
  };
}

const defend = (accounts: readonly string[], settings: Record<string, unknown> = {}) => ({
  classes: ["identity", "contain"],
  scope: { accounts, clusters: [`arn:aws:eks:us-east-1:${accounts[0]}:cluster/prod`] },
  hold: accounts.map((account_id) => ({ account_id, mode: "account" })),
  release_keyset_sha256: "9".repeat(64),
  settings,
});
/** The first signature with settings changed at setup: a common choice, and one with long values and many settings. */
export const SETUP_CHOICES = {
  ordinary: enrol("enrol-summary", {
    policy: [
      { key: "digest.max_items", op: "set", value: 10 },
      { key: "scan.anchor_utc", op: "set", value: "06:30" },
    ],
    defend: defend([ACCOUNT]),
  }),
  long: enrol("enrol-summary-long", {
    policy: [
      { key: "agent.standing_rules", op: "add", value: "Never-page-on-the-staging-account".repeat(9) },
      { key: "assets.sensitive_buckets", op: "add", value: `customer-records-${"a".repeat(40)}` },
      { key: "digest.max_items", op: "set", value: 10 },
      { key: "scan.anchor_utc", op: "set", value: "06:30" },
      { key: "allowlists.image_registries", op: "add", value: `registry.${"images.".repeat(12)}example.com` },
      { key: "assets.sensitive_buckets", op: "add", value: "payments-archive" },
      { key: "allowlists.intentionally_public_buckets", op: "add", value: "press-kit" },
    ],
    defend: defend(
      Array.from({ length: 24 }, (_, i) => String(Number(ACCOUNT) + i)),
      { protected_add: [`AROA${"P".repeat(16)}`], limits: { live_acts: 12 } },
    ),
  }),
} as const;

/** A second passkey for an approver, with a console token that outlives the record. */
function adding(name: string): Scene {
  return {
    name,
    path: "/enrol",
    instance: "acme-prod",
    link: {
      body: bodyText("credential.add", {}),
      facts: facts("root", { lock_row: "credential.add", keepers: 1, solo: true }),
      credentials,
      return: "/authority/credential.add/decide",
      intent: INTENT,
    },
  };
}

const DRAFTED = "2026-10-03T12:00:00Z";
const V1_ACT = { v: 1, instance_id: "acme-prod", created: DRAFTED, actor: "alice@example.com", nonce: "A".repeat(24) };
const V1_LINK = { v: 1, credentials: [keeper.credential.id], intent: intentIssued(Date.parse(DRAFTED)) };
const PASSKEYS = { ...V1_ACT, intent: V1_LINK.intent, actor_sub: "cognito:7d3b8e2a-1c4f-4a6b-9d8e-2f1a3b4c5d6e" };
const OTHER_KEY = "b3RoZXItcGFzc2tleS1pZA";

/** The version 1 pages: a decision, a test run, a further passkey and a removal, as the console links them. */
function decision(name: string): Scene {
  const body = {
    ...V1_ACT,
    kind: "overlay",
    note: "The audit account reads our logs.",
    expires: "2026-11-01T00:00:00Z",
    overlay: { known_external_accounts: [{ id: "123456789012", reason: "yearly audit", expires: "2026-11-01" }] },
  };
  const context = { title: "Allow one external account" };
  return {
    name,
    path: "/sign",
    instance: "acme-prod",
    link: { ...V1_LINK, return: "/config/decide", body, context },
  };
}
function testRun(name: string): Scene {
  const body = JSON.stringify(["warden.defend.test-run.v1", "acme-prod", "keeper", "a".repeat(32)]);
  return { name, path: "/sign", instance: "acme-prod", link: { ...V1_LINK, kind: "defend_test_run", body } };
}
function registering(name: string): Scene {
  const link = {
    ...PASSKEYS,
    kind: "enroll_credential",
    note: "Registered on the console's Passkeys page.",
    challenge: "A".repeat(43),
    first: false,
    exclude: [keeper.credential.id],
  };
  return { name, path: "/register", instance: "acme-prod", link };
}
function removing(name: string): Scene {
  const link = {
    ...PASSKEYS,
    kind: "revoke_credential",
    note: "Removed on the console's Passkeys page.",
    credential_id: OTHER_KEY,
    spki_fingerprint: "b".repeat(64),
    label: "Old laptop",
    exclude: [OTHER_KEY, keeper.credential.id],
  };
  return { name, path: "/register", instance: "acme-prod", link };
}

function refusedRecord(): Scene {
  const scene = record("signer-refused", "policy.change");
  return { ...scene, link: { ...(scene.link as object), facts: facts("restraint") } };
}

/** The pages that draw a record to sign. */
export const SIGNING: readonly Scene[] = [
  record("signer-genesis", "genesis"),
  record("signer-policy-change", "policy.change"),
  record("signer-approve", "approve"),
  record("signer-release-adopt", "release.adopt"),
  record("signer-order", "defend.order managed"),
  orderReview(),
  enrol(),
  act("signer-act"),
  plan("signer-plan", false),
  plan("signer-plan-unlocked", true),
];

/** The pages that will not sign, of both page scripts. */
export const REFUSED: readonly Scene[] = [
  refusedRecord(),
  act("signer-dated-ahead", -60),
  { name: "signer-refused-v1", path: "/sign", instance: "acme-prod", link: "not*base64" },
];

/** A page part way through asking for a passkey, or stopped before it asks. */
export interface Attempt extends Scene {
  /** Runs before the page's own script: what this browser's passkey calls answer, or what the browser lacks. */
  readonly browser: string;
  /** The buttons pressed, in order. */
  readonly press: readonly string[];
  /** What the page then says, and the buttons a person can press. */
  readonly says: string;
  readonly enabled: readonly string[];
}

const OPEN_PROMPT = "() => new Promise(() => {})";
const failing = (name: string) => `() => Promise.reject(new DOMException("private", ${JSON.stringify(name)}))`;
const passkeys = (get: string, create = OPEN_PROMPT) =>
  `CredentialsContainer.prototype.get = ${get}; CredentialsContainer.prototype.create = ${create};`;

/** A passkey a device makes, as a script's source: the bytes are made here, and the page reads them as a browser's. */
async function madePasskey(): Promise<string> {
  const made = (await fakeRegistrar(-7, HOST).create({ publicKey: { challenge: Buffer.alloc(32) } })) as {
    rawId: ArrayBuffer;
    response: { clientDataJSON: ArrayBuffer; attestationObject: ArrayBuffer; getPublicKey(): ArrayBuffer };
  };
  const bytes = (b: ArrayBuffer) => `Uint8Array.from(${JSON.stringify([...new Uint8Array(b)])}).buffer`;
  return `({ type: "public-key", rawId: ${bytes(made.rawId)}, response: {
    clientDataJSON: ${bytes(made.response.clientDataJSON)}, attestationObject: ${bytes(made.response.attestationObject)},
    getPublicKeyAlgorithm: () => -7, getPublicKey: () => ${bytes(made.response.getPublicKey())} } })`;
}

const SIGN_BUTTON = "Sign with your passkey";
const CLOSED = "The passkey prompt was closed or timed out. Try again.";
const NO_PASSKEYS = "This browser cannot use passkeys. Try another browser or device.";
const tried = (scene: Scene, browser: string, says: string, press = SIGN_BUTTON): Attempt => ({
  ...scene,
  browser,
  press: [press],
  says,
  enabled: [press],
});
const LACKING = "delete CredentialsContainer.prototype.get; delete CredentialsContainer.prototype.create;";
const canceled = passkeys(failing("NotAllowedError"), failing("NotAllowedError"));
/** A prompt a person closed, and a browser with no passkeys, on each page that asks for one. */
export const CANCELED: readonly Attempt[] = [
  tried(plan("signer-cancel", true), canceled, `Nothing was signed. ${CLOSED} If this device has no Warden passkey,`),
  tried(record("signer-cancel-change", "policy.change"), canceled, `Nothing was signed. ${CLOSED}`),
  tried(act("signer-cancel-act"), canceled, `Nothing was signed. ${CLOSED}`),
  tried(enrol("signer-cancel-enrol"), canceled, `No passkey was made. ${CLOSED}`, "Make a passkey and sign"),
  tried(plan("signer-no-passkeys", true), LACKING, NO_PASSKEYS),
  tried(enrol("signer-no-passkeys-enrol"), LACKING, NO_PASSKEYS, "Make a passkey and sign"),
];

export async function attempts(): Promise<readonly Attempt[]> {
  const made = await madePasskey();
  const ended = record("signer-ended", "policy.change");
  const wide = record("signer-old-browser", "policy.change");
  const text = String((wide.link as { body: string }).body);
  const regenesis = bodyText("regenesis", {
    recovery: { code: "RC-7Q2M-XK4P-9T3W" },
    keeper: { keeper_id: KEEPER_B, email_hmac: "b".repeat(64), display: "Bea Example" },
    reason: "Every key lost in a fire",
    carry: "policy",
  });
  return [
    {
      ...plan("signer-waiting", true),
      browser: passkeys(OPEN_PROMPT),
      press: ["Sign with your passkey"],
      says: "Waiting for your passkey…",
      enabled: [],
    },
    ...CANCELED,
    {
      ...record("signer-unknown-error", "policy.change"),
      browser: passkeys(failing("SecurityError")),
      press: ["Sign with your passkey"],
      says: "(SecurityError)",
      enabled: ["Sign with your passkey"],
    },
    {
      // The record's quarter of an hour is over; the console's token has as long again to run.
      ...ended,
      link: { ...(ended.link as object), return: "/authority/policy.change/decide", intent: INTENT },
      minutes: 16,
      browser: passkeys(OPEN_PROMPT),
      press: [],
      says: "The time to sign this ended.",
      enabled: [],
    },
    {
      ...adding("signer-enrol-ended"),
      minutes: 16,
      browser: passkeys(OPEN_PROMPT),
      press: [],
      says: "The time to make this passkey ended.",
      enabled: [],
    },
    {
      ...wide,
      link: {
        v: 3,
        kind: "policy.change",
        bodyz: deflateRawSync(Buffer.from(text)).toString("base64url"),
        body_sha256: sha(text),
        facts: (wide.link as { facts: unknown }).facts,
        credentials,
      },
      browser: "delete window.DecompressionStream;",
      press: [],
      says: "This browser cannot open this link. Update it or use another browser.",
      enabled: [],
    },
    {
      name: "signer-spare",
      path: "/enrol",
      instance: "acme-prod",
      link: { body: regenesis, facts: facts("special") },
      browser: `let n = 0; ${passkeys(OPEN_PROMPT, `() => n++ === 0 ? Promise.resolve(${made}) : new Promise(() => {})`)}`,
      press: ["Make a passkey", SPARE_BUTTON],
      says: "Waiting for your passkey…",
      enabled: [],
    },
    {
      ...registering("signer-second-signature"),
      browser: passkeys(
        `() => Promise.resolve({ rawId: new ArrayBuffer(16), response: { authenticatorData: new ArrayBuffer(37),
          clientDataJSON: new ArrayBuffer(2), signature: new ArrayBuffer(70) } })`,
        `() => Promise.resolve(${made})`,
      ),
      press: ["Create passkey", "Confirm and record"],
      says: "Now sign with a passkey you already hold.",
      enabled: ["Sign with a passkey you already hold"],
    },
    {
      ...decision("signer-v1-sign-ended"),
      minutes: 16,
      browser: passkeys(OPEN_PROMPT),
      press: [],
      says: "The time to sign this ended. Nothing was signed.",
      enabled: [],
    },
    {
      ...registering("signer-v1-register-ended"),
      minutes: 16,
      browser: passkeys(OPEN_PROMPT),
      press: [],
      says: "The time to register this passkey ended. No passkey was added to Warden.",
      enabled: [],
    },
  ];
}

/** An authority record is taken until this long after its draft: a quarter of an hour, less the writer's margin. */
export const OPEN_MS = 15 * 60_000 - 15_000;

/** A page the test takes across its deadline: its clock, its passkey answers and what it hands over are the test's. */
export async function timed(): Promise<
  Record<"sign" | "enrol" | "decision" | "testRun" | "register" | "remove", Scene> & { browser: string }
> {
  const sign = record("signer-crossing", "policy.change");
  const buffer = (b: string) => `Uint8Array.from(${JSON.stringify([...Buffer.from(b, "base64url")])}).buffer`;
  return {
    sign: { ...sign, link: { ...(sign.link as object), return: "/authority/policy.change/decide", intent: INTENT } },
    enrol: adding("signer-enrol-crossing"),
    decision: decision("signer-v1-sign-crossing"),
    testRun: testRun("signer-v1-test-run-crossing"),
    register: registering("signer-v1-register-crossing"),
    remove: removing("signer-v1-remove-crossing"),
    browser: `(() => {
      const made = ${await madePasskey()};
      const signed = { rawId: ${buffer(keeper.credential.id)}, response: { authenticatorData: new ArrayBuffer(37),
        clientDataJSON: new ArrayBuffer(2), signature: new ArrayBuffer(70) } };
      const seen = window.seen = { create: 0, get: 0, sent: 0, answer: null };
      const ask = (call, out) => () => { seen[call]++; return new Promise((r) => { seen.answer = () => r(out); }); };
      CredentialsContainer.prototype.create = ask("create", made);
      CredentialsContainer.prototype.get = ask("get", signed);
      HTMLFormElement.prototype.submit = () => { seen.sent++; };
      // While hold is set every digest the page asks for waits in held, so the clock can move under it.
      const digest = SubtleCrypto.prototype.digest;
      seen.held = [];
      SubtleCrypto.prototype.digest = function (...of) {
        const out = digest.apply(this, of);
        return seen.hold ? new Promise((r) => seen.held.push(() => r(out))) : out;
      };
      seen.release = () => seen.held.splice(0).forEach((go) => go());
    })();`,
  };
}

export const VIEWPORTS = [
  { width: 1440, height: 900 },
  { width: 1280, height: 800 },
  { width: 390, height: 844 },
] as const;

// Playwright's own wait evaluates a string in the page, which the signer's policy refuses, so the wait is here.
export async function until(tab: Tab, ready: string): Promise<void> {
  for (let i = 0; i < 200; i++) {
    // A page on its way to another has nothing to ask yet.
    const there = await tab.evaluate<boolean>(ready).catch((e: Error) => {
      if (/context was destroyed|navigation/i.test(e.message)) return false;
      throw e;
    });
    if (there) return;
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`the page never got there: ${ready}`);
}

export const button = (label: string) =>
  `[...document.querySelectorAll("button")].find((b) => b.textContent === ${JSON.stringify(label)} && !b.disabled)`;

/** Opens a page and takes it as far as the attempt goes. */
export async function attempt(tab: Tab, a: Attempt): Promise<void> {
  await tab.addInitScript({ content: a.browser });
  await show(tab, a);
  for (const label of a.press) {
    await until(tab, `${button(label)} !== undefined`);
    await tab.evaluate(`${button(label)}.click()`);
  }
  await until(tab, `document.querySelector("main").textContent.includes(${JSON.stringify(a.says)})`);
}

/** The fragment of a scene's link. */
export const fragment = ({ link }: Scene): string =>
  typeof link === "string" ? link : Buffer.from(JSON.stringify({ v: 2, ...link })).toString("base64url");

/** When a link was drafted: its record's own date, or a version 1 link's. A test run is dated by its token alone. */
function draftOf(link: Scene["link"]): number | undefined {
  if (typeof link === "string") return undefined;
  if (link.v !== 1) return draftedAt(link.body);
  return link.kind === "defend_test_run" ? Date.parse(DRAFTED) : draftedAt(JSON.stringify(link.body ?? link));
}

/** Opens one scene and waits for its record or its refusal. */
export async function show(tab: Tab, scene: Scene): Promise<void> {
  const cfg: SignerConfig = {
    consoleHostname: "wardensec.example.com",
    signingHostname: HOST,
    instanceId: scene.instance,
    loginOrigin: null,
  };
  const { status, headers, body } = handleSignerRequest(
    { method: "GET", url: scene.path, headers: { host: HOST } },
    cfg,
  );
  const drafted = draftOf(scene.link);
  if (drafted !== undefined) {
    const at = drafted + (scene.minutes ?? 0) * 60_000;
    await tab.addInitScript({ content: `window.clock = ${at}; Date.now = () => window.clock;` });
  }
  await tab.route("**/*", (r) => r.fulfill({ status, headers, body }));
  await tab.goto(`https://${HOST}${scene.path}#${fragment(scene)}`, { waitUntil: "load" });
  await until(tab, "document.querySelector('section, main button') !== null");
  if (scene.typed !== undefined) {
    await tab.fill("#sign-gate-input", scene.typed);
    await until(tab, "document.querySelector('ol.check-words') !== null");
  }
}
