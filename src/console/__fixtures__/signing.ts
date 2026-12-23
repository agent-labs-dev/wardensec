import { randomBytes } from "node:crypto";
import { EID, evidence, RUN_ID, SHA_A, finding as sampleFinding } from "../../model/__fixtures__/samples.js";
import {
  Allowlists,
  type ApprovalQuorum,
  type ConsoleProvider,
  type LoadedConfig,
  type OperatorCredential,
  OperatorsFile,
  PolicyFile,
  SOLO_APPROVALS,
  WardenConfig,
} from "../../model/config.js";
import type { DecisionBody, DecisionSignature } from "../../model/decision.js";
import { EnrolmentBody } from "../../model/enrolment.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { stateKeys } from "../../model/manifest.js";
import { sha256Hex } from "../../model/primitives.js";
import type { ObsLog } from "../../obs/log.js";
import { canonical } from "../../policy/canonical.js";
import { spkiFingerprint } from "../../policy/enrolments.js";
import { emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { type FakeRegistrar, type TestAuthenticator, testAuthenticator } from "../../signer/__fixtures__/browser.js";
import { handleSignerRequest } from "../../signer/server.js";
import { BUCKET, boardFor, type FakeBucket, fakeBucket, INSTANCE, silentLog } from "../../state/__fixtures__/fakes.js";
import { type FindingsBoard, StateStore } from "../../state/s3.js";
import { IDENTITY_HEADERS, type IdentityVerdict, type IdentityVerifier } from "../identity.js";
import { IntentSigner } from "../intent.js";
import { COGNITO_DOMAIN, consoleBlock, EDGE_REGION } from "../pages/__fixtures__/console.js";
import type { SignHandoff } from "../review.js";
import { handleConsoleRequest, type RawResponse } from "../server.js";
import { ConsoleStore } from "../store.js";
import type { ConsoleDeps, PeopleSource } from "../types.js";
import { ALB_KID, albKeyPem, albKeys, albToken } from "./alb.js";
import { rosterSource } from "./roster.js";

// A console with a board, a ledger in a fake bucket and two operators with test passkeys, driven through
// handleConsoleRequest exactly as the edge would drive it: a Host, the provider's identity header, and for a POST the
// form encoding, the Origin and Sec-Fetch-Site a browser sends, and the intent. Nothing here names a real estate.

export const HOST = "console.wardensec.example.com";
export const SIGN_HOST = "sign.wardensec.example.com";
export const NOW = new Date("2026-09-12T10:00:00Z");
export const DAY = 24 * 3600 * 1000;
export const ALICE = "alice@example.com";
export const BOB = "bob@example.com";
export const NOKEY = "nokey@example.com";
export const VIEWER = "viewer@example.com";
// the roster approvals asking a second operator for every kind: the harness default is the product's, one.
export const PAIR: ApprovalQuorum = { critical_suppress: 2, accept_class: 2, overlay: 2 };
export { INSTANCE };

// A verifier that stands in for either provider: it reads the header its provider names, and takes as a token the
// e-mail it vouches for, so a test drives the console as that person. Keys are "sub-<e-mail>" unless `keyOf` says
// otherwise, as the intents the tests issue expect.
const STUB_TOKEN = /^stub\.([A-Za-z0-9_-]+)$/;

export function stubToken(email: string): string {
  return `stub.${Buffer.from(email, "utf8").toString("base64url")}`;
}

export function stubVerifier(
  provider: ConsoleProvider = "alb-cognito",
  keyOf: (email: string) => string = (email) => `sub-${email}`,
): IdentityVerifier {
  return {
    provider,
    header: IDENTITY_HEADERS[provider],
    verify(value): Promise<IdentityVerdict> {
      if (value === undefined) return Promise.resolve({ ok: false, reason: "missing", status: 401 });
      const m = typeof value === "string" ? STUB_TOKEN.exec(value) : null;
      if (m?.[1] === undefined) return Promise.resolve({ ok: false, reason: "malformed", status: 401 });
      const email = Buffer.from(m[1], "base64url").toString("utf8");
      return Promise.resolve({ ok: true, identity: { key: keyOf(email), email } });
    },
  };
}

// The Cognito sub each person signs in with, fixed per e-mail so a test can build the load balancer's token for them
// and the console's own identity for the same request from one value. Nothing here names a real estate.
const SUBS: Readonly<Record<string, string>> = {
  [ALICE]: "7d3b8e2a-1c4f-4a6b-9d8e-2f1a3b4c5d6e",
  [BOB]: "0a1b2c3d-4e5f-4061-8273-8495a6b7c8d9",
  [NOKEY]: "1b2c3d4e-5f60-4172-8394-a5b6c7d8e9f0",
  [VIEWER]: "2c3d4e5f-6071-4283-94a5-b6c7d8e9f001",
};

export function subFor(email: string): string {
  return SUBS[email] ?? "3d4e5f60-7182-4394-a5b6-c7d8e9f00112";
}

// A verifier that also produces the edge proof a first passkey enrolment records: a real ES256 token from the ALB
// fixture's key, pinned to this harness's own edge configuration, and the PEM it verifies under. The console's
// check and the scanner's check of that record are then the same real crypto, not a stub agreeing with itself.
export function edgeVerifier(provider: ConsoleProvider, keyOf: (email: string) => string): IdentityVerifier {
  const base = stubVerifier(provider, keyOf);
  return {
    ...base,
    albKeys: albKeys(),
    proof(value) {
      const m = typeof value === "string" ? STUB_TOKEN.exec(value) : null;
      if (m?.[1] === undefined) return Promise.resolve(null);
      const email = Buffer.from(m[1], "base64url").toString("utf8");
      const block = consoleBlock(provider, HOST, SIGN_HOST).edge as Record<string, string>;
      const token = albToken({
        header: {
          kid: ALB_KID,
          signer: block.alb_arn,
          client: block.client_id,
          iss: `https://cognito-idp.${EDGE_REGION}.amazonaws.com/${block.user_pool_id}`,
          exp: NOW.getTime() / 1000 + 300,
        },
        claims: { sub: subFor(email), email, email_verified: "true", exp: NOW.getTime() / 1000 + 300 },
      });
      return Promise.resolve({ provider: "alb-cognito", token, kid: ALB_KID, key_pem: albKeyPem() });
    },
  };
}

// What a browser sends: the Host and the identity header, and on a POST the form encoding with the Origin and
// Sec-Fetch-Site of the page that rendered the form. A decide route's form is the signer's (and plan signature,
// /defend/plans/:id/sign); every other is the console's.
interface HarnessHosts {
  readonly console: string;
  readonly signer: string;
}
const DEFAULT_HOSTS: HarnessHosts = { console: HOST, signer: SIGN_HOST };

export function browserHeaders(
  verifier: IdentityVerifier,
  email: string,
  method: "GET" | "POST",
  path: string,
  hosts = DEFAULT_HOSTS,
): Record<string, string> {
  const headers: Record<string, string> = { host: hosts.console, [verifier.header]: stubToken(email) };
  if (method === "POST") {
    const signer = /\/decide$|^\/passkeys\/(register|revoke)$|^\/defend\/plans\/[0-9A-Z]{26}\/sign$/.test(
      path.split("?")[0] ?? "",
    );
    headers["content-type"] = "application/x-www-form-urlencoded";
    headers.origin = `https://${signer ? hosts.signer : hosts.console}`;
    headers["sec-fetch-site"] = signer ? "same-site" : "same-origin";
  }
  return headers;
}

// A HIGH state finding citing a persisted record, so its material hash is computed over the record itself.
const HIGH_FP = fingerprintFor("V-013a", 1, [EID]);
export const HIGH: Finding = {
  ...sampleFinding(),
  finding_id: findingIdFor(HIGH_FP),
  fingerprint: HIGH_FP,
  rule_id: "V-013a",
  rule_version: "1.0",
  title: "EC2 instance accepts IMDSv1",
  mode: "state",
  severity: { floor: "medium", ceiling: "critical", assigned: "high", reasons: [] },
  evidence: [{ ref: EID, fields: ["material.PasswordEnabled"], ahash_at_eval: SHA_A }],
  facts: { check: "imds_v1", weak_count: 5, ratio: 0.25, launch_template: true },
  remediation_template: "R-12",
};
// A CRITICAL log finding citing an event: its material hash is the citation's ahash_at_eval.
export const CRITICAL: Finding = sampleFinding();
// A self finding: never suppressed.
const META_FP = fingerprintFor("V-025", 1, ["scope:collector"]);
export const META: Finding = {
  ...sampleFinding(),
  finding_id: findingIdFor(META_FP),
  fingerprint: META_FP,
  rule_id: "V-025",
  rule_version: "1.0",
  title: "Warden could not read part of its scope",
  mode: "meta",
  severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
  evidence: [],
  facts: { code: "COLLECTOR_FAILED" },
  remediation_template: "R-01",
};
// A name an estate could hand the board: every page that prints it must escape it.
export const HOSTILE_TITLE = 'EC2 instance accepts IMDSv1 <on "prod">';

export function tail(f: Finding): string {
  return f.finding_id.slice(2);
}

function shownFor(f: Finding, title: string): DashboardInput["findings"][number] {
  return {
    fid: f.finding_id,
    rule_id: f.rule_id,
    title,
    severity: f.severity.assigned,
    state: f.state,
    age_days: f.age_days,
    first_seen: f.first_seen,
    last_seen: f.last_seen,
    account: { id: f.account },
    resources: [],
    observed: "observed on synthetic accounts",
    evidence: f.evidence.map((c) => c.ref),
  };
}

// The run's findings board, its one persisted record, and the dashboard input that names the run. The board and the
// record are run objects, written once, so a test that plays the board changing under a console, as a later run's board
// would, passes `replace`: the two are then set in the fake bucket directly.
export async function seedBoard(
  state: StateStore,
  findings: readonly Finding[],
  over: Partial<DashboardInput> = {},
  replace?: FakeBucket,
  beside: Pick<FindingsBoard, "measured" | "held"> = {},
): Promise<void> {
  if (replace === undefined) {
    await state.putFindings({ ...boardFor(RUN_ID, [...findings]), ...beside });
    await state.putEvidence(RUN_ID, [evidence()]);
  } else {
    replace.putGzJson(stateKeys.findings(INSTANCE, RUN_ID), boardFor(RUN_ID, [...findings]));
    replace.putJson(stateKeys.evidence(INSTANCE, RUN_ID, EID), evidence());
  }
  const empty = emptyDashboardInput();
  await state.putDashboardInput(RUN_ID, {
    ...empty,
    run: { ...empty.run, run_id: RUN_ID, instance_id: state.instance_id },
    findings: findings.map((f) => shownFor(f, f.finding_id === HIGH.finding_id ? HOSTILE_TITLE : f.title)),
    ...over,
  });
}

export interface Harness {
  provider: ConsoleProvider;
  bucket: FakeBucket;
  state: StateStore;
  store: ConsoleStore;
  deps: ConsoleDeps;
  intents: IntentSigner;
  alice: TestAuthenticator;
  bob: TestAuthenticator;
  clock: { now: Date };
  intent(email: string, formId: string): string;
  get(email: string, path: string): Promise<RawResponse>;
  // With a form id, a fresh intent for it is added; without one, the fields carry their own (the signer's post).
  /** A field given as a list is posted once per value, as a browser posts ticked boxes of one name. */
  post(
    email: string,
    path: string,
    fields: Record<string, string | readonly string[]>,
    formId?: string,
  ): Promise<RawResponse>;
}

export interface HarnessOptions {
  // The console's front door, which decides the identity header and whether /signout exists.
  provider?: ConsoleProvider;
  approvals?: ApprovalQuorum;
  // the roster `admins`: who may administer Warden itself. Alice by default, so an admin route has an admin.
  admins?: readonly string[];
  // The credentials the roster lists for each person. The default is one test passkey each for Alice and
  // Bob; an empty list is a person who has been added by pull request and holds no key yet, which is the only state
  // from which a first enrolment can happen.
  credentials?: Partial<Record<string, readonly OperatorCredential[]>>;
  /** The name each person's default passkey carries, as its owner named the device. */
  labels?: Partial<Record<string, string>>;
  // Identify people by their Cognito sub, as the load balancer does, and give the verifier the signed proof a first
  // enrolment records. Off by default, because most tests care about neither.
  edge?: true;
  // Where the console's lines go. Silent by default; a test that reads what was logged passes its own.
  log?: ObsLog;
  // A second console of the same install rather than a second install: the state bucket and the Secrets Manager
  // stand-in the first harness built. The console runs two replicas behind a load balancer that pins nobody to a pod
  // (charts/wardensec/templates/console.yaml), and everything those two share they share through AWS. Anything a pod keeps in memory — its store's cache, whatever a request left behind — stays its own here,
  // which is what makes a test over two harnesses a test of the thing that actually broke.
  bucket?: FakeBucket;
  people?: PeopleSource;
  /** An install no run has touched: the state bucket holds no board, no manifest and no run (tools/console-fresh.ts). */
  empty?: true;
  /** Override the fixture install id when reading an existing board. */
  instance?: string;
  /** An authority fixture can bind this console and signer to its own origin and RP ID. */
  hosts?: HarnessHosts;
}

export async function consoleHarness(
  findings: readonly Finding[] = [HIGH, CRITICAL, META],
  over: HarnessOptions = {},
): Promise<Harness> {
  const {
    provider = "alb-cognito",
    approvals = SOLO_APPROVALS,
    admins = [ALICE],
    edge,
    credentials,
    instance = INSTANCE,
    hosts = DEFAULT_HOSTS,
  } = over;
  const keyOf = (email: string) => (edge === true ? `cognito:${subFor(email)}` : `sub-${email}`);
  const bucket = over.bucket ?? fakeBucket();
  const state = new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: instance, log: silentLog });
  if (over.empty !== true) await seedBoard(state, findings);
  const alice = testAuthenticator(ALICE, hosts.signer);
  const bob = testAuthenticator(BOB, hosts.signer);
  // Read as the loader reads the roster, so an approvals block wardensec-policy-check refuses reads here as the
  // scanner and the console would read it.
  const named = (email: string, c: OperatorCredential): OperatorCredential => {
    const label = over.labels?.[email];
    return label === undefined ? c : { ...c, label };
  };
  const listed = (email: string, fallback: readonly OperatorCredential[]) =>
    credentials !== undefined && Object.hasOwn(credentials, email) ? (credentials[email] ?? []) : fallback;
  const parsed: OperatorsFile = OperatorsFile.parse({
    viewers: [VIEWER],
    operators: [
      { email: ALICE, credentials: listed(ALICE, [named(ALICE, alice.credential)]) },
      { email: BOB, credentials: listed(BOB, [named(BOB, bob.credential)]) },
      { email: NOKEY, credentials: [] },
    ],
    admins: [...admins],
    approvals: { ...approvals },
  });
  const operators: OperatorsFile = parsed;
  const config: LoadedConfig = {
    config: WardenConfig.parse({
      instance_id: instance,
      state: { bucket: BUCKET },
      admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
      console: consoleBlock(provider, hosts.console, hosts.signer),
    }),
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse({}),
    suppressions: [],
    invalid_suppressions: [],
    operators,
    hashes: { config_hash: "0".repeat(64), suppressions_hash: "0".repeat(64), allowlists_hash: "0".repeat(64) },
    warnings: [],
  };
  const clock = { now: NOW };
  const intents = new IntentSigner(Buffer.alloc(32, 5));
  let tick = 0;
  const identity = edge === true ? edgeVerifier(provider, keyOf) : stubVerifier(provider, keyOf);
  const deps: ConsoleDeps = {
    config,
    operators,
    // who may come in is the ledger's roster. Alice, Bob and Nokey are keepers; the viewer reads.
    people: over.people ?? rosterSource([ALICE, BOB, NOKEY], [VIEWER]),
    // No cache: a test that re-seeds the board sees the new board on the next request.
    store: new ConsoleStore(state, config, () => clock.now, 0, identity.albKeys ?? null),
    identity,
    intents,
    log: over.log ?? silentLog,
    clock: () => clock.now,
    newDecisionId: () => `D-01J9Q7${String(tick++).padStart(20, "0")}`,
    newEnrolmentId: () => `E-01J9Q7${String(tick++).padStart(20, "0")}`,
  };
  const prior = state.getPriorCaseIndex.bind(state);
  state.getPriorCaseIndex = () => {
    const source = deps.live;
    if (source?.recording && "recordedIndex" in source && typeof source.recordedIndex === "function")
      return source.recordedIndex();
    return prior();
  };
  const intent = (email: string, formId: string) => intents.issue(keyOf(email), formId, clock.now.getTime());
  const send = (email: string, method: "GET" | "POST", path: string, body: string) =>
    handleConsoleRequest(
      { method, url: path, headers: browserHeaders(deps.identity, email, method, path, hosts), body },
      deps,
    );
  return {
    provider,
    bucket,
    state,
    store: deps.store,
    deps,
    intents,
    alice,
    bob,
    clock,
    intent,
    get: (email, path) => send(email, "GET", path, ""),
    post: (email, path, fields, formId) => {
      const form = new URLSearchParams(formId === undefined ? {} : { intent: intent(email, formId) });
      for (const [k, v] of Object.entries(fields)) {
        if (typeof v === "string") form.set(k, v);
        else for (const one of v) form.append(k, one);
      }
      return send(email, "POST", path, form.toString());
    },
  };
}

// The hand-off a review page put in front of the signer. `body` is narrowed to a decision: a run request is signed
// through the same page but is drafted, checked and recorded by src/console/runrequest.ts, and every caller of this
// helper is asserting about decisions.
export function handoffFrom(res: RawResponse): SignHandoff & { body: DecisionBody } {
  const m = /href="https:\/\/sign\.wardensec\.example\.com\/sign#([A-Za-z0-9_-]+)"/.exec(res.body);
  if (res.status !== 200 || m?.[1] === undefined) throw new Error(`no signer link (HTTP ${res.status}): ${flash(res)}`);
  const handoff = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as SignHandoff;
  if (handoff.body.kind === "run") throw new Error("this hand-off carries a run request, not a decision");
  return handoff as SignHandoff & { body: DecisionBody };
}

// What the signer posts back for `body` signed on `device`, without the page in between.
export function signedFields(
  intent: string,
  body: unknown,
  device: TestAuthenticator,
  over?: { rp?: string; origin?: string; flags?: number },
): Record<string, string> {
  const text = canonical(body);
  const sig = device.sign(sha256Hex(text), over);
  return {
    intent,
    body: text,
    sig_credential_id: sig.credential_id,
    sig_authenticator_data: sig.authenticator_data,
    sig_client_data_json: sig.client_data_json,
    sig_signature: sig.signature,
  };
}

// ---- passkey records ------------------------------------------------------------------------------------------------

function assertionFields(sig: DecisionSignature, prefix: string): Record<string, string> {
  return {
    [`${prefix}_credential_id`]: sig.credential_id,
    [`${prefix}_authenticator_data`]: sig.authenticator_data,
    [`${prefix}_client_data_json`]: sig.client_data_json,
    [`${prefix}_signature`]: sig.signature,
  };
}

export interface EnrolOptions {
  // The person the record is for; the harness's own identity for that e-mail signs the request.
  actor?: string;
  // A passkey the operator already holds, which authorises this one. Absent = a first enrolment, which the load
  // balancer's token authorises instead.
  existing?: TestAuthenticator;
  first?: boolean;
  created?: string;
  note?: string;
  // The console's own challenge for the ceremony, base64url. Repeating one is what the ledger refuses.
  challenge?: string;
  label?: string;
}

// The fields the signer's page posts for an enrolment, built exactly as src/signer/page.ts builds them: the page runs
// the ceremony, composes the body from what it can show a person, and signs the body's own hash with the new key and
// with one the operator already holds. A test that posts these is posting what a real device produced.
export async function enrolFields(
  device: FakeRegistrar,
  over: EnrolOptions = {},
): Promise<{ fields: Record<string, string>; body: EnrolmentBody; hash: string; challenge: string }> {
  const actor = over.actor ?? ALICE;
  const created = over.created ?? NOW.toISOString();
  const challengeText = over.challenge ?? randomBytes(32).toString("base64url");
  const challenge = Buffer.from(challengeText, "base64url");
  const made = (await device.create({ publicKey: { challenge } })) as {
    rawId: ArrayBuffer;
    response: { clientDataJSON: ArrayBuffer; attestationObject: ArrayBuffer };
  };
  const body = EnrolmentBody.parse({
    v: 1,
    kind: "enroll_credential",
    instance_id: INSTANCE,
    created,
    actor,
    actor_sub: `cognito:${subFor(actor)}`,
    nonce: randomBytes(18).toString("base64url"),
    note: over.note ?? "Registered on the console's Passkeys page.",
    first: over.first ?? over.existing === undefined,
    credential: {
      id: Buffer.from(made.rawId).toString("base64url"),
      alg: device.credential.alg,
      public_key: device.spki.toString("base64"),
      ...(over.label === undefined ? {} : { label: over.label }),
      added: created,
    },
    attestation: {
      client_data_json: Buffer.from(made.response.clientDataJSON).toString("base64url"),
      attestation_object: Buffer.from(made.response.attestationObject).toString("base64url"),
    },
  });
  const text = canonical(body);
  const hash = sha256Hex(text);
  return {
    body,
    hash,
    challenge: challengeText,
    fields: {
      body: text,
      ...assertionFields(device.sign(hash), "sig_credential"),
      ...(over.existing === undefined ? {} : assertionFields(over.existing.sign(hash), "sig_existing")),
    },
  };
}

// The fields the signer's page posts to remove a passkey: the key withdrawn, named by id and by fingerprint, signed
// by another passkey of the same person.
export function revokeFields(
  target: OperatorCredential,
  signedBy: TestAuthenticator,
  over: { actor?: string; created?: string; note?: string } = {},
): { fields: Record<string, string>; body: EnrolmentBody; hash: string } {
  const actor = over.actor ?? ALICE;
  const body = EnrolmentBody.parse({
    v: 1,
    kind: "revoke_credential",
    instance_id: INSTANCE,
    created: over.created ?? NOW.toISOString(),
    actor,
    actor_sub: `cognito:${subFor(actor)}`,
    nonce: randomBytes(18).toString("base64url"),
    note: over.note ?? "Removed on the console's Passkeys page.",
    credential_id: target.id,
    spki_fingerprint: spkiFingerprint(target.public_key),
    scope: "credential",
  });
  const text = canonical(body);
  const hash = sha256Hex(text);
  return { body, hash, fields: { body: text, ...assertionFields(signedBy.sign(hash), "sig_existing") } };
}

function unesc(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

// The refusal sentence a page shows, unescaped.
export function flash(res: RawResponse): string {
  const m =
    /<div class="flash error" role="alert">([^<]*)<\/div>/.exec(res.body) ??
    /<div class="[^"]*\bflash error\b[^"]*"[^>]*role="alert"[^>]*><p>([^<]*)<\/p><\/div>/.exec(res.body);
  return unesc(m?.[1] ?? "");
}

export function recordedId(res: RawResponse): string {
  const id = /[?&]recorded=(D-[0-9A-HJKMNP-TV-Z]{26})$/.exec(res.headers.location ?? "")?.[1];
  if (res.status !== 303 || id === undefined) throw new Error(`not recorded (HTTP ${res.status}): ${flash(res)}`);
  return id;
}

// A page as the signer pod serves it for this harness's config.
export function signerHtml(page: "sign" | "register", provider: ConsoleProvider = "alb-cognito"): string {
  return handleSignerRequest(
    { method: "GET", url: `/${page}`, headers: { host: SIGN_HOST } },
    {
      consoleHostname: HOST,
      signingHostname: SIGN_HOST,
      instanceId: INSTANCE,
      loginOrigin: provider === "alb-cognito" ? `https://${COGNITO_DOMAIN}` : null,
    },
  ).body;
}
