import { appendFileSync } from "node:fs";
import { join, relative } from "node:path";
import { inflateRawSync } from "node:zlib";
import { expect, onTestFinished } from "vitest";
import type { AuthorityKind } from "../../authority/kernel/body.js";
import { canon } from "../../authority/kernel/canon.js";
import { describeWarrant, settingHeadline, type WarrantFacts } from "../../authority/kernel/describe.js";
import { enrolChallenge } from "../../authority/kernel/enrol.js";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import { parseEnvelope } from "../../authority/kernel/record.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { bodyChallenge } from "../../authority/kernel/webauthn.js";
import { FIRST_SIGNATURE_WORDS } from "../../authority/words/first-signature.js";
import { ALICE, type consoleHarness, flash } from "../../console/__fixtures__/signing.js";
import type { RawResponse } from "../../console/server.js";
import { TEMP_ROOT_ENV } from "../../testing/__fixtures__/temp.js";
import { hex, type Key, type Ledger } from "../../testing/authority-ledger.js";
import { handleSignerRequest } from "../server.js";
import {
  bytesOf,
  credentialsOfDevices,
  type FakeElement,
  fakeRegistrar,
  ledgerAuthenticator,
  openPage,
} from "./browser.js";

type Harness = Awaited<ReturnType<typeof consoleHarness>>;
const serializedForms = new WeakMap<Parameters<Harness["post"]>[2], string>();
const verifiedSheets = new Set<string>();
const verifiedOfflineSheets = new WeakSet<Awaited<ReturnType<typeof reviewWarrant>>>();
const verifiedFoundingSheets = new WeakSet<FoundingDraft>();

export interface DraftFixture {
  readonly L: Ledger;
  readonly a: Key;
  readonly h: Pick<Harness, "post" | "clock" | "deps">;
}

function noteAcceptedWalk(body: Record<string, Json>, digest: string): void {
  const temp = process.env[TEMP_ROOT_ENV];
  if (temp === undefined) return;
  const test = expect.getState().currentTestName;
  onTestFinished(({ task }) => {
    if (task.result?.state !== "pass") return;
    const suite = relative(process.cwd(), task.file.filepath);
    appendFileSync(
      join(temp, `authority-walk-${process.pid}.jsonl`),
      `${JSON.stringify({ suite, test: test ?? task.name, kind: body.kind, digest })}\n`,
    );
  });
}

/**
 * Record an enrolment walk whose reply carries claims the console never saw (an invited approver's acceptance):
 * the pre-body's leaves were verified against the enrolment sheet, and the finished body folded unrefused.
 */
export function registerEnrolmentWalk(
  pre: { body: Record<string, Json>; text: string },
  full: { body: Record<string, Json>; text: string },
  controls: Parameters<Harness["post"]>[2],
  state: FoldState,
): void {
  expect(serializedForms.has(controls), "the enrolment was submitted from a rendered form").toBe(true);
  expect(verifiedSheets.has(hex(pre.text)), "the pre-body was checked against the rendered sheet").toBe(true);
  expect(state.degraded).toBeNull();
  const digest = hex(full.text);
  expect(state.refused.find(({ body_sha256 }) => body_sha256 === digest)).toBeUndefined();
  noteAcceptedWalk(full.body, digest);
}

export function registerDraftWalk(
  { body, text }: { body: Record<string, Json>; text: string },
  controls: Parameters<Harness["post"]>[2],
  state: FoldState,
): void {
  const digest = hex(text);
  expect(serializedForms.has(controls), "the draft was submitted from a rendered form").toBe(true);
  expect(verifiedSheets.has(digest), "the passkey body was checked against the rendered sheet").toBe(true);
  expect(state.refused.find(({ body_sha256 }) => body_sha256 === digest)).toBeUndefined();
  expect(state.decisions.find(({ body_sha256 }) => body_sha256 === digest)).toBeDefined();
  noteAcceptedWalk(body, digest);
}

export async function checkDraft(
  fixture: DraftFixture,
  kind: AuthorityKind,
  values: Parameters<Harness["post"]>[2],
  route = `/authority/${kind}/draft`,
) {
  if (serializedForms.get(values) !== route) throw new Error(`${route}: expected fields from the rendered form`);
  const { L, a, h } = fixture;
  h.clock.now = new Date(L.t);
  const response = await h.post(ALICE, route, values);
  const consoleHost = h.deps.config.config.console.hostname;
  if (!consoleHost) throw new Error("The draft fixture has no console hostname");
  const { body, text, record } = await checkWarrant(kind, response, L.t, a, consoleHost);
  placeDraftSubmission(L, { body, text, record });
  const state = h.deps.authority === undefined ? fold(L.input(), L.now()) : await h.deps.authority.fold();
  registerDraftWalk({ body, text }, values, state);
  return body;
}

/** Place the browser's actual assertion and body in the test hub's append order. */
export function placeDraftSubmission(
  L: Ledger,
  { body, text, record }: Pick<Awaited<ReturnType<typeof checkWarrant>>, "body" | "text" | "record">,
  controls?: Parameters<Harness["post"]>[2],
) {
  const submission = parseEnvelope(Buffer.from(record), { source: "mailbox" });
  if (!submission.ok || submission.record.sig === undefined) throw new Error(`expected a signed draft submission`);
  const raw = Buffer.from(record);
  const placed = L.drain({ seq: null, lm: L.t, body, body_c14n: text, body_sha256: hex(text), hash: hex(raw), raw });
  expect(placed.body_c14n).toBe(text);
  if (controls !== undefined && serializedForms.has(controls) && verifiedSheets.has(placed.body_sha256)) {
    const state = fold(L.input(), L.now());
    // Control records change another decision and therefore have no decision row of their own.
    const landed =
      state.head?.hash === placed.hash || state.decisions.some(({ body_sha256 }) => body_sha256 === placed.body_sha256);
    if (
      landed &&
      state.degraded === null &&
      !state.refused.some(({ body_sha256 }) => body_sha256 === placed.body_sha256)
    )
      noteAcceptedWalk(body, placed.body_sha256);
  }
  return placed;
}

export async function checkWarrant(
  kind: AuthorityKind,
  response: RawResponse,
  now: number,
  key: Key,
  consoleHost: string,
) {
  expect(response.status, `${kind}: ${flash(response)}`).toBe(200);
  const href = /href="(https:\/\/[^"\s]+\/warrant#[A-Za-z0-9_-]+)"/.exec(response.body)?.[1];
  if (href === undefined) throw new Error(`${kind}: no warrant link`);
  const result = await reviewWarrant(kind, href, now, key, consoleHost);
  if (result.submission === undefined) throw new Error(`${kind}: expected a signer submission`);
  return { ...result, submission: result.submission };
}

export async function checkOfflineWarrant(
  kind: AuthorityKind,
  href: string,
  now: number,
  key: Key,
  consoleHost: string,
) {
  const result = await reviewWarrant(kind, href, now, key, consoleHost);
  if (result.submission !== undefined) throw new Error(`${kind}: expected a signed file`);
  verifiedOfflineSheets.add(result);
  return result;
}

/** Record an offline signing case only after its browser-produced file lands in the fold. */
export function registerOfflineDraftWalk(
  result: Awaited<ReturnType<typeof checkOfflineWarrant>>,
  state: FoldState,
  landed?: { readonly body_sha256: string; readonly hash: string },
): void {
  const { body, text } = result;
  const digest = hex(text);
  expect(verifiedOfflineSheets.has(result), "the command's warrant was reviewed and signed in the browser").toBe(true);
  expect(verifiedSheets.has(digest), "the signed leaves were checked against the rendered sheet").toBe(true);
  expect(state.refused.find(({ body_sha256 }) => body_sha256 === digest)).toBeUndefined();
  const decision = state.decisions.some(({ body_sha256 }) => body_sha256 === digest);
  const control = landed?.body_sha256 === digest && state.head?.hash === landed.hash;
  expect(state.degraded).toBeNull();
  expect(decision || control, "the kernel folded the offline record").toBe(true);
  noteAcceptedWalk(body, digest);
}

/** The canonical body a signer link carries, inflated and digest-checked when the link is compressed (v3). */
function bodyOfLink(link: { body?: string; bodyz?: string; body_sha256?: string }): string {
  if (typeof link.body === "string") return link.body;
  if (typeof link.bodyz !== "string") throw new Error("the link carries no body");
  const text = inflateRawSync(Buffer.from(link.bodyz, "base64url")).toString("utf8");
  expect(hex(text), "the compressed body's digest").toBe(link.body_sha256);
  return text;
}

async function reviewWarrant(kind: AuthorityKind, href: string, now: number, key: Key, consoleHost: string) {
  const url = new URL(href);
  const hostname = url.hostname;
  const raw = url.hash.slice(1);
  const parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as {
    body?: string;
    bodyz?: string;
    body_sha256?: string;
    facts: WarrantFacts;
  };
  const link = { ...parsed, body: bodyOfLink(parsed) };
  const body = JSON.parse(link.body) as Record<string, Json>;
  expect(body.kind).toBe(kind);
  const review = describeWarrant(link.body, link.facts);
  if (!review.ok) throw new Error(`${kind}: ${review.reason}`);

  const device = ledgerAuthenticator(key, hostname);
  const page = handleSignerRequest(
    { method: "GET", url: url.pathname, headers: { host: hostname } },
    {
      consoleHostname: consoleHost,
      instanceId: String(body.instance_id),
      signingHostname: hostname,
      loginOrigin: null,
    },
  );
  expect(page.status).toBe(200);
  const tab = openPage(page.body, { hash: raw, hostname, now, get: credentialsOfDevices([device]) });
  await tab.until("the warrant or refusal", () => tab.sections().length > 0 || tab.lede.className.includes("error"));
  expect(tab.lede.className, tab.lede.textContent).not.toContain("error");
  const button = tab.button("Sign with your passkey");
  expect(button).toBeDefined();
  button?.click();
  const saved = () =>
    tab.root
      .all("a")
      .find((anchor) => anchor.className === "file")
      ?.getAttribute("href");
  await tab.until("the signed record", () => tab.document.submissions.length === 1 || saved() !== undefined);
  const options = tab.gets[0] as { publicKey: { challenge: unknown } };
  expect(bytesOf(options.publicKey.challenge).toString("base64url")).toBe(bodyChallenge(link.body));
  const submission = tab.document.submissions[0];
  const file = saved();
  const record =
    submission?.fields.record ?? (file ? decodeURIComponent(file.slice(file.indexOf(",") + 1)) : undefined);
  if (record === undefined) throw new Error(`${kind}: no signed body`);
  const signedText: string = JSON.parse(record).body_c14n;
  expect(signedText).toBe(link.body);
  checkSignedRows(JSON.parse(signedText), tab.sections()[0]?.rows ?? []);
  const decision = tab.root.children.find((section) => section.className === "decision warrant");
  const reference = tab.root.children.find((section) => section.className === "decision approving");
  expect(decision).toBeDefined();
  if (decision === undefined) throw new Error("missing signing sheet");
  verifySignedLeaves(JSON.parse(signedText), decision, reference);
  // Every row of the warrant, each once: the page puts the technical ones in its fold, so the order is its own.
  expect([...(tab.sections()[0]?.rows ?? [])].sort(byText)).toEqual(
    review.warrant.rows.map(({ label, value }): [string, string] => [drawnLabel(kind, label), value]).sort(byText),
  );
  return { body, text: link.body, record, submission };
}

/** The label the page draws for one the kernel gives: two are worded otherwise. */
const drawnLabel = (kind: string, label: string): string =>
  label === "Co-founder invited"
    ? "Second approver invited"
    : kind === "defend.order" && label === "Starts"
      ? "Earliest start"
      : label;
const byText = (a: readonly string[], b: readonly string[]): number =>
  JSON.stringify(a) < JSON.stringify(b) ? -1 : JSON.stringify(a) > JSON.stringify(b) ? 1 : 0;

// These common fields use a fixed label. Policy values are shown as canonical JSON
// after the friendly words, so their exact signed spelling is an independent witness.
function checkSignedRows(body: Record<string, Json>, rows: readonly (readonly string[])[]): void {
  const expected = [
    ["Note", String(body.note), "note (exact text)"],
    ["Approver", String(body.actor), "actor (exact keeper id)"],
    ["Install", String(body.instance_id), "instance_id (exact install id)"],
    ["Account", String(body.hub_account_id), "hub_account_id (exact account id)"],
  ];
  const change = body.change;
  if (body.kind === "policy.change" && typeof change === "object" && change !== null && !Array.isArray(change)) {
    const exact = (change as Record<string, Json>).value;
    if (exact !== undefined) expected.push(["Value (exact)", canon(exact), "change.value (canonical JSON)"]);
  }
  for (const [label, value, path] of expected) expect(rows, `signed ${path}`).toContainEqual([label, value]);
}

// Allowed renderings of signed scalar values. Keys include the path so that a
// word accepted for one field cannot make a different field's row pass.
const enumText: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "install.params:changes[].effect": {
    widens: "Widens what can change Warden",
    narrows: "Narrows",
    quiets: "Can hide or delay detection",
    louder: "Louder",
    neutral: "Neither wider nor quieter",
  },
  "effect.class": {
    access: "More access",
    loud: "Louder",
    quiet: "Quieter",
    "quiet.narrow": "Quiets one finding",
    restraint: "Takes power away",
    root: "Who decides",
  },
  "change.op": { add: "Add", remove: "Remove", set: "Set", unset: "Clear" },
  "class.max_severity": { info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical" },
  "target.max_severity": { info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical" },
  "finding.severity": { info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical" },
  "case.close:reason": {
    resolved: "dealt with",
    false_positive: "a false alarm",
    authorised: "authorized work",
    duplicate: "a duplicate of another case",
    unconfirmed: "not confirmed",
  },
  "case.downgrade:reason": {
    resolved: "dealt with",
    false_positive: "a false alarm",
    authorised: "authorized work",
    duplicate: "a duplicate of another case",
    unconfirmed: "not confirmed",
  },
  "genesis:baseline": { "defaults-v1": "Warden's defaults, version 1" },
  "baseline.accept:dimension": { api_family: "Kind of call" },
  "credential.freeze:reason": { suspect: "Suspected" },
  "suppress:reason_code": { compensating_control: "A compensating control" },
  "defend.enable:defend_deployment.stage": { prepare: "Prepare the network", activate: "Activate Defend" },
  "proof.order:anchor": { lake: "CloudTrail Lake", trail: "The trail, with log-file validation" },
  "proof.withdraw:reason": {
    pack_withdrawn: "the test script was taken back",
    estate_changed: "the environment changed",
    superseded: "a newer result replaces it",
    keeper_choice: "an approver's choice",
  },
  "defend.order:class": { standard: "Standard" },
  "defend.order:subtype": { managed: "Managed template", night_watch: "Night watch" },
  "defend.order:window.mode": { always: "At any hour", nightly: "Only in the night window" },
  "defend.order:origin.mode": { never: "Never" },
  "defend.order:undo": { box_end: "When its time is up, or by a signed undo" },
  "keeper.remove:reason": { compromised: "Compromised", left: "Left", lost_keys: "Lost their keys" },
  "install.decommission:reason": { replace: "Replace it", retire: "Retire it", compromised: "It is compromised" },
  "people.set:role": { none: "None", viewer: "Can read the console" },
  "secret.stage:secret": { notify_address: "a webhook address", webhook_signing_key: "a webhook signing key" },
  "witness.channels:channels[].format": { chat: "Chat", json: "JSON" },
  "witness.channels:channels[].kind": { email: "Email", webhook: "Webhook" },
  "witness.channels:channels[].role": { alarm: "Alarms", notice: "Notices to one approver", report: "Reports" },
  "witness.test:route": { notice: "Notice", pager: "Pager" },
};

function signedTextFor(kind: string, path: string, value: Json): string[] {
  if (value === null) return ["null", "None"];
  if (typeof value === "boolean") return [String(value), value ? "Yes" : "No"];
  if (typeof value === "number") {
    if (path.endsWith(".alg") && value === -7) return ["ES256 (P-256)"];
    if (path.endsWith(".alg") && value === -8) return ["Ed25519"];
    return [String(value)];
  }
  if (typeof value === "string") {
    if (path === "change.value") return [canon(value)];
    if (value === "" && /^(?:install.params\.\d+|changes\.\d+)\.shown$/.test(path)) return ["Empty", "Not shown"];
    const words = enumText[`${kind}:${path.replace(/\.\d+/g, "[]")}`]?.[value] ?? enumText[path]?.[value];
    if (words !== undefined) return [value, words];
    if (path === "change.key") return [settingHeadline(value)];
    if (/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(value)) {
      const date = new Date(value);
      const day = new Intl.DateTimeFormat("en-GB", {
        day: "numeric",
        month: "long",
        year: "numeric",
        timeZone: "UTC",
      }).format(date);
      return [value, `${day}, ${value.slice(11, 16)} UTC`];
    }
    return [value, canon(value)];
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return ["[]", "None"];
    if (/^stack_targets\.\d+$/.test(path)) {
      const [name, region, phase, stackId] = value;
      return [`${name} · ${region} · ${stackId ?? "No stack ID"} · ${phase}`];
    }
    if (kind === "defend.enable" && path === "classes")
      return [value.map((name) => (name === "contain" ? "containment" : name)).join(", ")];
    if (value.every((part) => typeof part === "string")) return [canon(value), value.join(", ")];
  }
  return [canon(value)];
}

export function verifySignedLeaves(body: Record<string, Json>, section: FakeElement, reference?: FakeElement): void {
  const rows = new Map(
    section.all("dd").flatMap((dd) => {
      const field = dd.getAttribute("data-signed-field");
      return field ? [[field, dd] as const] : [];
    }),
  );
  const kind = String(body.kind);
  function read(value: Json, path: string): void {
    if (path === "ref_body_c14n" && typeof value === "string" && reference !== undefined) {
      expect(body.ref).toMatchObject({ body_sha256: hex(value) });
      verifySignedLeaves(JSON.parse(value), reference);
      return;
    }
    const row = rows.get(path);
    if (row !== undefined) {
      expect(signedTextFor(kind, path, value), `${kind} signed ${path}`).toContain(row.textContent);
    } else if (typeof value === "object" && value !== null) {
      for (const [key, item] of Object.entries(value)) read(item, `${path}.${key}`);
    } else throw new Error(`${kind} signed ${path}: no row on the sheet`);
  }
  for (const [path, value] of Object.entries(body)) read(value, path);
  verifiedSheets.add(hex(canon(body)));
}

interface FoundingDraft {
  readonly record: string;
  readonly full: Record<string, Json>;
  readonly submission: ReturnType<typeof openPage>["document"]["submissions"][number] | undefined;
}

/** Exercise the first-signature browser from its real enrolment link and keep its actual submission. */
export async function checkFoundingDraft(
  response: RawResponse,
  now: number,
  consoleHost: string,
): Promise<FoundingDraft> {
  expect(response.status).toBe(200);
  const href = /href="(https:\/\/[^"\s]+\/enrol#[A-Za-z0-9_-]+)"/.exec(response.body)?.[1];
  if (!href) throw new Error("missing first-signature link");
  const url = new URL(href);
  const hostname = url.hostname;
  const raw = url.hash.slice(1);
  const parsed = JSON.parse(Buffer.from(raw, "base64url").toString("utf8")) as {
    body?: string;
    bodyz?: string;
    body_sha256?: string;
    facts: WarrantFacts;
  };
  const link = { ...parsed, body: bodyOfLink(parsed) };
  const pre = JSON.parse(link.body);
  const review = describeWarrant(link.body, link.facts, { enrolling: true });
  if (!review.ok) throw new Error(`first-signature warrant: ${review.reason}`);
  const page = handleSignerRequest(
    { method: "GET", url: url.pathname, headers: { host: hostname } },
    { consoleHostname: consoleHost, instanceId: pre.instance_id, signingHostname: hostname, loginOrigin: null },
  );
  expect(page.status).toBe(200);
  const device = fakeRegistrar(-7, hostname);
  const tab = openPage(page.body, { hash: raw, hostname, now, create: (options) => device.create(options) });
  const paired = pre.setup.commitment !== undefined && pre.setup.code === undefined;
  const button = paired ? "Make a passkey" : FIRST_SIGNATURE_WORDS.action;
  await tab.until(
    "the first-signature warrant",
    () => tab.button(button) !== undefined || tab.lede.className.includes("error"),
  );
  expect(tab.lede.className, tab.lede.textContent).not.toContain("error");
  const shown = tab.root
    .all("dl")
    .flatMap((list) =>
      list.children.flatMap((term, index) =>
        term.tagName === "dt" ? [[term.textContent, list.children[index + 1]?.textContent]] : [],
      ),
    );
  for (const { label, value } of review.warrant.rows)
    expect(shown).toContainEqual([drawnLabel("genesis", label), value]);
  const sheet = tab.root.children.find((element) => element.className === "decision warrant enrol");
  if (sheet === undefined) throw new Error("missing first-signature sheet");
  verifySignedLeaves(pre, sheet);
  expect(tab.root.all("pre").find((row) => row.className === "warrant")?.textContent).toBe(link.body);
  tab.button(button)?.click();
  await tab.until(
    "the completed founding record",
    () => tab.document.submissions.length === 1 || tab.root.all("a").some((element) => element.className === "file"),
  );
  const request = tab.creates[0] as { publicKey: { challenge: unknown } };
  expect(bytesOf(request.publicKey.challenge).toString("base64url")).toBe(enrolChallenge(pre));
  const submission = tab.document.submissions[0];
  const file = tab.root
    .all("a")
    .find((element) => element.className === "file")
    ?.getAttribute("href");
  const record =
    submission?.fields.record ?? (file ? decodeURIComponent(file.slice(file.indexOf(",") + 1)) : undefined);
  if (!record) throw new Error("the signer did not produce a founding record");
  const full = JSON.parse(JSON.parse(record).body_c14n);
  const { credentials, ...keeper } = full.keeper;
  expect(credentials).toEqual([
    {
      credential_id: device.credential.id,
      alg: -7,
      spki: device.spki.toString("base64url"),
      aaguid: "00000000-0000-0000-0000-000000000000",
    },
  ]);
  expect({ ...full, keeper }).toEqual(pre);
  const founding = { record, full, submission };
  verifiedFoundingSheets.add(founding);
  return founding;
}

export function registerConsoleFoundingWalk(
  founding: FoundingDraft,
  controls: Parameters<Harness["post"]>[2],
  landed: { key: string; bytes: Uint8Array },
  state: FoldState,
): void {
  expect(serializedForms.has(controls), "the founding form came from the console's rendered controls").toBe(true);
  expect(verifiedFoundingSheets.has(founding), "the founding sheet and browser claim were checked").toBe(true);
  const read = parseEnvelope(landed.bytes, { source: "hub", key: landed.key });
  if (!read.ok) throw new Error("the browser's founding record was not stored");
  const text = read.record.body_c14n;
  expect(text).toBe(canon(founding.full));
  expect(state.status).toBe("folded");
  expect(state.degraded).toBeNull();
  expect(state.install?.genesis_hash).toBe(hex(landed.bytes));
  noteAcceptedWalk(founding.full, hex(text));
}

/** Link the browser candidate to the terminal's accepted position-zero record. */
export function registerPairedFoundingWalk(
  founding: FoundingDraft,
  landed: { key: string; bytes: Uint8Array },
  state: FoldState,
  controls?: Parameters<Harness["post"]>[2],
): void {
  if (controls !== undefined) expect(serializedForms.has(controls)).toBe(true);
  expect(verifiedFoundingSheets.has(founding)).toBe(true);
  const read = parseEnvelope(landed.bytes, { source: "hub", key: landed.key });
  if (!read.ok) throw new Error("the reviewed founding candidate was not stored");
  const accepted = JSON.parse(read.record.body_c14n);
  expect({ ...accepted, setup: founding.full.setup }).toEqual(founding.full);
  expect(state.status).toBe("folded");
  expect(state.degraded).toBeNull();
  expect(state.install?.genesis_hash).toBe(hex(landed.bytes));
  expect(state.roster.keepers[0]?.credentials[0]?.spki_sha256).toBe(
    hex(Buffer.from(accepted.keeper.credentials[0].spki, "base64url")),
  );
  noteAcceptedWalk(accepted, hex(read.record.body_c14n));
}

// Console markup uses the shared HTML escaper and double-quoted attributes.
function attributes(source: string): Record<string, string> {
  const entities: Record<string, string> = { amp: "&", quot: '"', "#39": "'", lt: "<", gt: ">" };
  return Object.fromEntries(
    [...source.matchAll(/([\w-]+)(?:\s*=\s*"([^"]*)")?/g)].map(([, name, value]) => [
      name,
      (value ?? "").replace(/&(amp|quot|lt|gt|#39);/g, (entity, key: string) => entities[key] ?? entity),
    ]),
  );
}

export function fillDraftForm(
  html: string,
  kind: AuthorityKind,
  values: Parameters<Harness["post"]>[2],
  action = `/authority/${kind}/draft`,
  buttonLabel?: string,
): Parameters<Harness["post"]>[2] {
  return fillPostForm(html, action, values, buttonLabel);
}

export function fillPostForm(
  html: string,
  action: string,
  values: Parameters<Harness["post"]>[2],
  buttonLabel?: string,
): Parameters<Harness["post"]>[2] {
  const forms = [...html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/g)];
  const matches = forms.filter(([, attrs]) => attributes(attrs ?? "").action === action);
  if (matches.length !== 1) throw new Error(`${action}: expected one form, found ${matches.length}`);
  const controls = [
    ...(matches[0]?.[2] ?? "").matchAll(/<(input)\b([^>]*)>|<(select|textarea|button)\b([^>]*)>([\s\S]*?)<\/\3>/g),
  ].map(([, input, inputAttrs, tag, attrs, content]) => ({
    tag: input ?? tag,
    attrs: attributes(inputAttrs ?? attrs ?? ""),
    content: content ?? "",
  }));
  const submitter =
    buttonLabel === undefined
      ? undefined
      : controls.find(
          ({ tag, attrs, content }) =>
            tag === "button" &&
            (attrs.type === undefined || attrs.type === "submit") &&
            !Object.hasOwn(attrs, "disabled") &&
            content.trim() === buttonLabel,
        );
  if (buttonLabel !== undefined && submitter === undefined)
    throw new Error(`${action}: no submit button named ${buttonLabel}`);
  const result: Record<string, string | string[]> = Object.create(null);
  const edited = new Set<string>();
  let submitted = false;
  function append(name: string, value: string) {
    const normalized = value.replace(/\r\n|\r|\n/g, "\r\n");
    const prior = result[name];
    result[name] = prior === undefined ? normalized : [...(typeof prior === "string" ? [prior] : prior), normalized];
  }
  for (const control of controls) {
    const { tag, attrs, content } = control;
    const { name, type, value } = attrs;
    if (name === undefined || name === "" || Object.hasOwn(attrs, "disabled")) continue;
    const edit = values[name];
    const requested = typeof edit === "string" ? [edit] : edit;
    if (tag === "select") {
      const options = [...content.matchAll(/<option\b([^>]*)>([^<]*)/g)].map(([, optionAttrs, label]) => {
        const option = attributes(optionAttrs ?? "");
        return { option, value: option.value ?? attributes(`text="${label?.trim() ?? ""}"`).text ?? "" };
      });
      const enabled = options.filter(({ option }) => !Object.hasOwn(option, "disabled"));
      if (requested !== undefined) {
        if (
          (!Object.hasOwn(attrs, "multiple") && requested.length !== 1) ||
          requested.some((v) => !enabled.some((option) => option.value === v))
        ) {
          throw new Error(`${action}: unavailable option for ${name}`);
        }
        edited.add(name);
        for (const candidate of enabled) if (requested.includes(candidate.value)) append(name, candidate.value);
      } else {
        const selected = options.filter(({ option }) => Object.hasOwn(option, "selected"));
        const defaults = Object.hasOwn(attrs, "multiple")
          ? selected
          : selected.slice(-1).concat(selected.length ? [] : enabled.slice(0, 1));
        for (const candidate of defaults) if (enabled.includes(candidate)) append(name, candidate.value);
      }
    } else if (type === "checkbox" || type === "radio") {
      const candidate = value ?? "on";
      if (requested?.includes(candidate) || (type === "checkbox" && requested?.length === 0)) edited.add(name);
      if (requested === undefined ? Object.hasOwn(attrs, "checked") : requested.includes(candidate))
        append(name, candidate);
    } else if (tag === "button" || type === "submit") {
      if (submitted || (type !== undefined && type !== "submit") || (submitter !== undefined && submitter !== control))
        continue;
      if (requested !== undefined && !requested.includes(value ?? "")) continue;
      if (requested !== undefined) edited.add(name);
      append(name, value ?? "");
      submitted = true;
    } else if (type !== "file" && type !== "reset" && type !== "button") {
      if (type !== "hidden" && typeof edit === "string") edited.add(name);
      const initial =
        tag === "textarea" ? (attributes(`text="${content.replace(/^\r?\n/, "")}"`).text ?? "") : (value ?? "");
      append(name, edited.has(name) && typeof edit === "string" ? edit : initial);
    }
  }
  for (const [name, requested] of Object.entries(values)) {
    const actual = result[name];
    if (!edited.has(name) || (typeof requested !== "string" && requested.some((item) => !actual?.includes(item)))) {
      throw new Error(`${action}: no editable control for ${name}`);
    }
  }
  if (typeof result.intent !== "string" || result.intent === "") throw new Error(`${action}: no rendered intent`);
  serializedForms.set(result, action);
  return result;
}
