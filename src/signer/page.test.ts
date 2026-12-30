import { createHash, generateKeyPairSync, randomBytes, webcrypto } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
// biome-ignore lint/style/noRestrictedImports: the seal parity test runs the page script's own seal function in a realm of its own, as the browser fixture runs the page
import { createContext, runInContext } from "node:vm";
import { deflateRawSync } from "node:zlib";
import { describe, expect, it, vi } from "vitest";
import {
  bodyText,
  CLAIM_1,
  CREATED,
  facts,
  GENESIS,
  H,
  INVITE,
  KEEPER_B,
  warrantCases,
} from "../authority/__fixtures__/warrant.js";
import { verifyKeeperEnrolment } from "../authority/kernel/attest.js";
import { AUTHORITY_KINDS, HEADER_FIELDS, linkKindFor, readBody } from "../authority/kernel/body.js";
import { canon } from "../authority/kernel/canon.js";
import { fromLastModified } from "../authority/kernel/clock.js";
import {
  describeWarrant,
  type FieldSpec,
  SETTING_WORDS,
  settingHeadline,
  settingItemText,
  settingValueText,
  WARRANT_DATA,
} from "../authority/kernel/describe.js";
import { readEffect } from "../authority/kernel/effect.js";
import { enrolChallenge, readClaims } from "../authority/kernel/enrol.js";
import { MAX_GENESIS_CLUSTERS, readGenesis } from "../authority/kernel/genesis.js";
import { readGenesisDeployment } from "../authority/kernel/genesis-deployment.js";
import {
  DEFEND_ENABLE_FIELDS,
  MAX_BREAKGLASS,
  MAX_DEPLOY_ASSUMERS,
  MAX_SCOPE,
  MAX_SETTING_BYTES,
  readDefendChoice,
  readDefendSettingsChange,
} from "../authority/kernel/genesiscarry.js";
import { foundRoster } from "../authority/kernel/keepers.js";
import { validDefendStandDown } from "../authority/kernel/kinds/defend-deployment.js";
import { MAX_EMBERS_PER_RECORD } from "../authority/kernel/kinds/ember-drill.js";
import { readEmberExcept } from "../authority/kernel/kinds/ember-except.js";
import { readAcceptClass } from "../authority/kernel/kinds/exceptions.js";
import { readInstallParams } from "../authority/kernel/kinds/install-params.js";
import { validMemberDeploymentField } from "../authority/kernel/kinds/member-deployment.js";
import { readAdoptBody, TRUST_PATH_FILES } from "../authority/kernel/kinds/release-adopt.js";
import { type RemovalStack, removalStackDigest } from "../authority/kernel/kinds/removal-stacks.js";
import { validStackPolicyDeployment } from "../authority/kernel/kinds/stack-policy-deployment.js";
import { CHANNEL_EVENTS, readChannel } from "../authority/kernel/kinds/witness-channels.js";
import { type Grant, modelTargetRevision, wideGrantDigest } from "../authority/kernel/policykeys/model-target.js";
import { OBS_FAMILIES } from "../authority/kernel/policykeys/observe.js";
import { checkSpec } from "../authority/kernel/policykeys/row.js";
import { POLICY_DEFAULTS, POLICY_KEY_TABLE, POLICY_KEYS, readChange } from "../authority/kernel/policykeys.js";
import { parseEnvelope } from "../authority/kernel/record.js";
import { readRegenesis } from "../authority/kernel/regenesis.js";
import { seal as kernelSeal, SEAL_WORDS } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import * as releaseTrust from "../authority/kernel/trust.js";
import { bodyChallenge, verifyKeeperAssertion } from "../authority/kernel/webauthn.js";
import { FIRST_SIGNATURE_WORDS } from "../authority/words/first-signature.js";
import { NOT_PROVEN, passkeyUserName, SPARE_BUTTON, SPARE_TRAP } from "../authority/words/keyclass.js";
import type { DrillStatement } from "../authority/words/proof-statement.js";
import { draftAuthority, enrolLink, signLink } from "../console/authority/draft.js";
import { acceptEnrolLink, draftKeeperAccept } from "../console/authority/keeper-accept.js";
import { DRAFT_ROUTE_KINDS } from "../console/authority/routes.js";
import { DEFEND_INTENT_TTL_MS, IntentSigner } from "../console/intent.js";
import { DAY, invite, K1, Ledger, MIN, newKey, run, twoKeepers } from "../console/pages/__fixtures__/authority.js";
import { uninstallSections } from "../console/pages/uninstall.js";
import { describeBody, FRESH_MS, fragmentOf, whenText } from "../console/review.js";
import { THEME_JS, themeHead } from "../console/theme.js";
import { claimViolations, plainViolations } from "../console/words/plain.js";
import { ADMIN_WORDS, STOPS_IDENTITY } from "../defend/impact-words.js";
import { ACTION_WORDS, BLAST_LABELS, CAVEAT_WORDS, INVERSE_RULE_WORDS, STEP_WORDS } from "../defend/words.js";
import { memberAuditName } from "../install/regional-audit.js";
import { removalRegion, UNINSTALL_STACKS } from "../install/removal-target.js";
import { OPERATOR_LIMITS } from "../model/config.js";
import { DecisionBody } from "../model/decision.js";
import {
  CredentialAssertion,
  type CredentialAssertion as CredentialAssertionType,
  EnrolmentBody,
} from "../model/enrolment.js";
import { findingIdFor } from "../model/finding.js";
import { IsoDateTime, sha256Hex } from "../model/primitives.js";
import { RunRequestBody } from "../model/run-request.js";
import { type NotaryConfig, precheck } from "../notary/handler.js";
import { MIN_SIGN_BY_LEFT_MS } from "../notary/place.js";
import { canonical } from "../policy/canonical.js";
import { runRequestBodyHash } from "../policy/run-requests.js";
import { type Vector, vectorBytes } from "../proof/wdp2/__fixtures__/vectors.js";
import type { Wdproof2 } from "../proof/wdp2/format.js";
import { PROOF_RECORD_NOTE } from "../proof/wdp2/note.js";
import { databaseFinding, protectedInputs } from "../rules/__fixtures__/finding-admission.js";
import { ACCOUNT, ceremonyFor, hex, iso, type Key, WITNESS_ACCOUNT } from "../testing/authority-ledger.js";
import { signerStatementLines } from "./statement-lines.js";

// The WebAuthn challenge's preimage for a decision body: sha256 over its RFC 8785 form.
const decisionBodyHash = (body: DecisionBody): string => sha256Hex(canonical(body));

import { challengeFor, type StoredCredential, verifyAssertion, verifyAttestation } from "../policy/webauthn.js";
import { CAVEATS } from "../verifier/actions/table.js";
import { actHash, challengeOf } from "../verifier/challenge.js";
import { BLAST_KEYS, parseStored, readActBody } from "../verifier/parse.js";
import { actor, caseOf, inventory, keyTarget, PLAIN_USER, userTarget } from "../verifier/testing/case-input.js";
import { withClass } from "../verifier/testing/judge.js";
import { build } from "../verifier/testing/response-plan.js";
import {
  bytesOf,
  cborBytes,
  cborInt,
  cborMap,
  cborText,
  credentialsOfDevices,
  draftedAt,
  type FakeElement,
  fakeRegistrar,
  openPage,
  type PageOptions,
  type SignerTab,
  testAuthenticator,
} from "./__fixtures__/browser.js";
import { open as openPlan, settled } from "./__fixtures__/plan-page.js";
import { SIGNER_JS, SIGNER_V2_JS, signerPage } from "./page.js";

const HOST = "sign.wardensec.example.com";
const CONSOLE = "https://wardensec.example.com";
const INSTANCE = "wardensec";
const FP = createHash("sha256").update("a fingerprint").digest("hex");
const FID = findingIdFor(FP);
// A token the console actually issues, not a shape copied from it: the signer carries the console's intent through
// untouched and refuses anything that is not one, so the two patterns have to be pinned to each other or a change to
// the token refuses every signature on the page that is meant to carry it.
const intentIssued = (atMs: number): string =>
  new IntentSigner(Buffer.alloc(32, 3)).issue("sub-alice@example.com", "decide:config", atMs, DEFEND_INTENT_TTL_MS);
const INTENT = intentIssued(Date.now());
const TITLE = 'EC2 instance accepts IMDSv1 <on "prod">';
const D1 = "D-01J9Q7AAAAAAAAAAAAAAAAAAAA";
const R_SUPPRESS = `/f/${FID.slice(2)}/decide`;
const R_CLASS = "/f/2QQQn5XkAB/decide";
const R_DECISION = `/decisions/${D1}/decide`;
const R_ADMIN = "/config/admin/decide";
const R_RUN = "/runs/decide";

const alice = testAuthenticator("alice@example.com", HOST);

function testRun(intent = INTENT): { body: string; hash: string } {
  const body = JSON.stringify(["warden.defend.test-run.v1", INSTANCE, "keeper", "a".repeat(32)]);
  const handoff = { v: 1, kind: "defend_test_run", body, intent, credentials: [alice.credential.id] };
  return { body, hash: Buffer.from(JSON.stringify(handoff)).toString("base64url") };
}

it("signs only the approval test challenge and posts to its fixed route", async () => {
  const { body, hash } = testRun();
  const tab = openPage(page("sign"), { hash, hostname: HOST, get: (options) => alice.get(options) });
  const sign = tab.button("Sign test run");
  expect(sign).toBeDefined();
  sign?.click();
  await tab.until("the signed test run", () => tab.document.submissions.length === 1);
  const post = tab.document.submissions[0];
  expect(post?.action).toBe(`${CONSOLE}/defend/test-run/decide`);
  expect(post?.fields.body).toBe(body);
  expect(post?.fields.sig_signature).toBeTruthy();
});

// The hash a passkey signs, for either kind of body this page renders. The two functions differ only in what they
// take, because there is one rule: sha256 over the RFC 8785 form of the object without its signature.
function hashOf(body: DecisionBody | RunRequestBody): string {
  return body.kind === "run" ? runRequestBodyHash(body) : decisionBodyHash(body);
}

function page(kind: "sign" | "register", over: { instanceId?: string } = {}): string {
  return signerPage({
    page: kind,
    nonce: "bm9uY2U=",
    consoleOrigin: CONSOLE,
    instanceId: over.instanceId ?? INSTANCE,
    signingHostname: HOST,
  });
}

const base = {
  v: 1,
  instance_id: INSTANCE,
  created: "2026-09-12T09:58:00.000Z",
  actor: "alice@example.com",
  nonce: "q2Jk0x9vW3lN8sRt5yUe1A",
  note: "Café ✓ 日本語 — accepted until the agent upgrade lands 🎉",
};

// A version 1 page opened the moment its link was drafted.
const AT_DRAFT = { hostname: HOST, now: Date.parse(base.created) };

const suppress = DecisionBody.parse({
  ...base,
  kind: "suppress",
  reason: "accepted_risk",
  expires: "2026-10-12T09:58:00.000Z",
  proposed_by_model: true,
  model_confidence: "medium",
  target: { rule_id: "V-013a", fingerprint: FP, ahash: "b".repeat(64), max_severity: "high", finding_id: FID },
});
// "Run a scan now" (src/model/run-request.ts). The signer refuses a field it cannot show, so this branch is a
// deliberate edit to the page rather than a shape it happened to accept.
const runNow = RunRequestBody.parse({
  ...base,
  kind: "run",
  not_after: "2026-09-12T10:08:00.000Z",
});
// Send test is a run request naming one channel; the page shows the channel and that the words are fixed.
const sendTest = RunRequestBody.parse({ ...runNow, send_test: "C-0a1b2c3d" });
const critical = DecisionBody.parse({
  ...base,
  kind: "suppress",
  reason: "false_positive",
  expires: "2026-09-30T00:00:00Z",
  target: { rule_id: "V-004", fingerprint: FP, ahash: "c".repeat(64), max_severity: "critical", finding_id: FID },
});
const accept = DecisionBody.parse({
  ...base,
  actor: "bob@example.com",
  kind: "accept_class",
  reason: "documented_exception",
  expires: "2026-11-01T00:00:00Z",
  class: {
    rule_id: "V-002",
    max_severity: "critical",
    facts: {
      check: "gd_feature_off",
      runtime_monitoring: false,
      detectors: 3,
      ratio: 0.125,
      big: 1e21,
      negative: -42,
      tiny: 5e-7,
      token: "a:b/c*d+e=f",
    },
  },
});
const overlay = DecisionBody.parse({
  ...base,
  kind: "overlay",
  expires: "2027-03-01T00:00:00Z",
  overlay: {
    deployer_principals: ["arn:aws:iam::*:role/deployer"],
    known_external_accounts: [{ id: "123456789012", reason: "vendor audit — Ünïcode", expires: "2026-12-01" }],
    intentionally_public_buckets: ["public-assets"],
    weak_imds_asgs: [{ asg_or_lt_tag: "team=build", max_count: 4 }],
    image_registries: ["ghcr.io"],
    dormant_by_design: [
      {
        arn: "arn:aws:iam::123456789012:role/ops/break-glass",
        kind: "break_glass",
        owner: "security",
        reason: "incident runbook only — Ünïcode",
        reviewed: "2026-09-12",
        expires: "2026-12-10",
      },
    ],
    cluster_admins: [
      {
        arn: "arn:aws:iam::123456789012:user/alice",
        owner: "platform",
        reason: "cluster owner, MFA console only",
        reviewed: "2026-09-12",
        expires: "2026-12-10",
      },
    ],
  },
});
const setting = DecisionBody.parse({
  ...base,
  kind: "setting",
  expires: "2026-11-01T00:00:00Z",
  setting: { key: "llm.chat.spend_cap_day_usd", value: 0.5 },
});
const secretStage = DecisionBody.parse({
  ...base,
  kind: "secret_stage",
  secret: { secret: "model_key", value_id: "Z".repeat(43), fingerprint: "a1b2c3d4" },
});
const approve = DecisionBody.parse({ ...base, kind: "approve", ref: decisionBodyHash(accept), target_body: accept });
const revoke = DecisionBody.parse({ ...base, kind: "revoke", ref: decisionBodyHash(overlay), target_body: overlay });

// The same value with every object's keys in reverse order: the page must not sign the order it was handed.
function scrambled(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(scrambled);
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value)
        .reverse()
        .map(([k, v]) => [k, scrambled(v)]),
    );
  }
  return value;
}

function link(body: unknown, ret: string, over: Record<string, unknown> = {}): string {
  return fragmentOf({
    v: 1,
    return: ret,
    intent: INTENT,
    body: scrambled(body),
    credentials: [alice.credential.id],
    context: { title: TITLE },
    ...over,
  });
}

interface GetOptions {
  publicKey: {
    challenge: unknown;
    rpId: string;
    userVerification: string;
    timeout: number;
    allowCredentials: { type: string; id: unknown }[];
  };
}

const ready = (tab: SignerTab) => tab.until("ready to sign", () => tab.button("Sign with passkey")?.disabled === false);
// Every link on the page, as its words and where it goes.
const links = (tab: SignerTab) => tab.root.all("a").map((a) => [a.textContent, a.getAttribute("href")]);

describe("the signer's page: what it shows and what it signs", () => {
  it("tells a Send test approver about the manual scan and its daily cost", async () => {
    const tab = openPage(page("sign"), { hash: link(sendTest, R_RUN), ...AT_DRAFT, get: (o) => alice.get(o) });
    await ready(tab);
    expect(tab.root.textContent).toContain("can start a manual scan at the next gate check");
    expect(tab.root.textContent).toContain("uses one of the day's manual runs");
    expect(tab.root.textContent).toContain("If a scheduled scan is due, it serves the request.");
    expect(tab.root.textContent).toContain("the selected Slack channel or signed webhook");
  });

  it.each(protectedInputs)("shows the exact admitted class facts on the independent signer", async (raw) => {
    const finding = databaseFinding(raw);
    const body = { ...accept, class: { ...accept.class, rule_id: finding.rule_id, facts: finding.facts } };
    const tab = openPage(page("sign"), { hash: link(body, R_CLASS), ...AT_DRAFT, get: (o) => alice.get(o) });
    await ready(tab);
    expect(tab.root.textContent).toContain(String(finding.facts.db_status));
    expect(tab.root.textContent).not.toContain(raw);
  });

  it.each([
    { name: "a HIGH suppression proposed by the model", body: suppress, ret: R_SUPPRESS },
    { name: "a CRITICAL suppression", body: critical, ret: R_SUPPRESS },
    { name: "a class acceptance with every kind of fact", body: accept, ret: R_CLASS },
    { name: "an overlay touching every allowlist", body: overlay, ret: "/config/decide" },
    { name: "a spend cap an admin lowered", body: setting, ret: R_ADMIN },
    { name: "a secret value an admin staged", body: secretStage, ret: R_ADMIN },
    { name: "an approval of a class", body: approve, ret: R_DECISION },
    { name: "a revoke of an overlay", body: revoke, ret: `/decisions/${D1}/decide` },
    { name: "a request that a scan start now", body: runNow, ret: R_RUN },
    { name: "a request to send the test message to one channel", body: sendTest, ret: R_RUN },
  ])(
    "$name: the console's words from the body alone, and the RFC 8785 SHA-256 as the challenge",
    async ({ body, ret }) => {
      const tab = openPage(page("sign"), { hash: link(body, ret), ...AT_DRAFT, get: (o) => alice.get(o) });
      await ready(tab);
      expect(tab.sections()).toEqual(describeBody(body));
      // How many operators must sign is the signed ledger's to say, which the signer never reads, so it states no count.
      expect(tab.sections().flatMap((s) => s.rows.map(([label]) => label))).not.toContain("Operators needed");
      expect(tab.root.textContent).not.toContain("second operator");
      expect(tab.root.textContent).toContain(`As the console describes it: ${TITLE}`);
      expect(tab.root.textContent).toContain(`The signature goes to ${new URL(CONSOLE).host}.`);
      // The deadline the console's freshness check sets, in the words the console's review page uses.
      const deadline = whenText(new Date(Date.parse(body.created) + FRESH_MS).toISOString());
      expect(deadline).toBe("2026-09-12 10:13 UTC");
      expect(tab.root.textContent).toContain(
        `Sign before ${deadline}: the console refuses a draft more than 15 minutes old.`,
      );

      tab.button("Sign with passkey")?.click();
      await tab.until("the signed form", () => tab.document.submissions.length === 1);
      const options = (tab.gets[0] as GetOptions).publicKey;
      // The challenge is sha256 over the RFC 8785 body, whatever kind it is: a request hashes exactly as a decision
      // does, which is why one page can sign both and one verifier can check both.
      expect(bytesOf(options.challenge).toString("hex")).toBe(hashOf(body));
      expect(options.rpId).toBe(HOST);
      expect(options.userVerification).toBe("required");
      expect(options.timeout).toBe(120000);
      expect(options.allowCredentials.map((c) => [c.type, bytesOf(c.id).toString("base64url")])).toEqual([
        ["public-key", alice.credential.id],
      ]);

      const sent = tab.document.submissions[0];
      expect(sent?.method).toBe("post");
      expect(sent?.action).toBe(`${CONSOLE}${ret}`);
      expect(sent?.names).toEqual([
        "intent",
        "body",
        "sig_credential_id",
        "sig_authenticator_data",
        "sig_client_data_json",
        "sig_signature",
      ]);
      expect(sent?.fields.intent).toBe(INTENT);
      expect(sent?.fields.body).toBe(canonical(body));
      const assertion = {
        credential_id: sent?.fields.sig_credential_id ?? "",
        authenticator_data: sent?.fields.sig_authenticator_data ?? "",
        client_data_json: sent?.fields.sig_client_data_json ?? "",
        signature: sent?.fields.sig_signature ?? "",
      };
      expect(
        verifyAssertion(assertion, alice.credential, {
          challenge: challengeFor(hashOf(body)),
          rpId: HOST,
          origin: `https://${HOST}`,
        }),
      ).toEqual({ ok: true });
    },
  );

  it("submits nothing when the passkey prompt ends without a signature, says why in words, and links back", async () => {
    const tab = openPage(page("sign"), { hash: link(suppress, R_SUPPRESS), ...AT_DRAFT });
    await ready(tab);
    expect(links(tab)).toEqual([
      ["Back to the finding", `${CONSOLE}/f/${FID.slice(2)}`],
      ["Passkeys", `${CONSOLE}/passkeys`],
    ]);
    tab.button("Sign with passkey")?.click();
    expect(tab.gets).toHaveLength(1);
    await tab.until("the prompt to end", () => tab.button("Sign with passkey")?.disabled === false);
    expect(tab.status()).toBe(
      "Nothing was signed. The passkey prompt was closed or timed out. Try again. If this device has no Warden passkey, sign on the device you registered.",
    );
    expect(tab.document.submissions).toEqual([]);
  });

  it.each(["AbortError", "SecurityError"])(
    "words a passkey error it has no sentence for (%s), with the name only as a muted aside",
    async (name) => {
      const tab = openPage(page("sign"), {
        hash: link(overlay, "/config/decide"),
        ...AT_DRAFT,
        get: () => Promise.reject(Object.assign(new Error("interrupted"), { name })),
      });
      await ready(tab);
      tab.button("Sign with passkey")?.click();
      await tab.until("the prompt to end", () => tab.status().startsWith("Nothing was signed."));
      expect(tab.status()).toBe(
        `Nothing was signed. The passkey prompt did not complete. Try again on the device you registered, or register this device on Passkeys. (${name})`,
      );
      const asides = tab.root.all("span").filter((s) => s.textContent.includes(name));
      expect(asides.map((s) => [s.className, s.textContent])).toEqual([["muted", ` (${name})`]]);
      expect(links(tab)[0]).toEqual(["Back to config", `${CONSOLE}/config`]);
      expect(tab.document.submissions).toEqual([]);
    },
  );

  it.each([
    {
      name: "a return path off the console",
      hash: link(suppress, "//evil.example.com/decide"),
      to: ["Back to the console", "/"],
    },
    { name: "an unreadable link", hash: "not*base64", to: ["Back to the console", "/"] },
    {
      name: "a body for another instance",
      hash: link({ ...suppress, instance_id: "staging" }, R_SUPPRESS),
      to: ["Back to the finding", `/f/${FID.slice(2)}`],
    },
    {
      name: "an overlay returned to a decision",
      hash: link(overlay, R_DECISION),
      to: ["Back to decisions", "/decisions"],
    },
  ])(
    "links a refused link ($name) back to the console page its return path names, and to Passkeys",
    async ({ hash, to }) => {
      const tab = openPage(page("sign"), { hash, ...AT_DRAFT });
      await tab.until("a refusal", () => tab.lede.className === "flash error");
      expect(links(tab)).toEqual([
        [to[0], `${CONSOLE}${to[1]}`],
        ["Passkeys", `${CONSOLE}/passkeys`],
      ]);
    },
  );

  const refusals: { name: string; hash: string; says: string }[] = [
    { name: "a fragment that is not base64url", hash: "not*base64", says: "This link is empty or incomplete" },
    {
      name: "a fragment that is not JSON",
      hash: Buffer.from("{nope").toString("base64url"),
      says: "This link is empty or incomplete",
    },
    { name: "another link version", hash: link(suppress, R_SUPPRESS, { v: 2 }), says: "the link is not version 1" },
    {
      name: "a hash handed over by the console",
      hash: link(suppress, R_SUPPRESS, { hash: "c".repeat(64) }),
      says: "the link carries a field this page cannot show (hash)",
    },
    {
      name: "a return path off the console",
      hash: link(suppress, "//evil.example.com/decide"),
      says: "the link does not return to a console decision",
    },
    { name: "a return path to a draft", hash: link(overlay, "/config/draft"), says: "does not return to a console" },
    {
      // The console's token names the key that signed it (console/intent.ts). A token without one is not a token this
      // console issues, and the console would refuse it on the way back anyway.
      name: "a console form token with no key id",
      hash: link(suppress, R_SUPPRESS, { intent: INTENT.split(".").slice(1).join(".") }),
      says: "the console form token is not well formed",
    },
    { name: "a finding id outside base58", hash: link(suppress, "/f/0OIl0OIl0O/decide"), says: "does not return" },
    {
      name: "a body for another instance",
      hash: link({ ...suppress, instance_id: "staging" }, R_SUPPRESS),
      says: "the decision is for instance staging, and this signer serves wardensec",
    },
    {
      name: "a suppression returned to config",
      hash: link(suppress, "/config/decide"),
      // This sentence changed: no builder word on the signing page.
      says: "only a settings change returns to config",
    },
    {
      name: "a suppression returned to another finding",
      hash: link(suppress, R_CLASS),
      says: "the decision names a different finding than the one it returns to",
    },
    {
      name: "an overlay returned to a decision",
      hash: link(overlay, R_DECISION),
      says: "only an approval or a revoke returns to a decision",
    },
    {
      name: "no registered passkey",
      hash: link(suppress, R_SUPPRESS, { credentials: [] }),
      // This sentence changed: the signing page names no policy file.
      says: "no passkey is registered for you yet: register one on Passkeys first",
    },
    {
      // The cap the page refuses above is OPERATOR_LIMITS.passkeys itself, so quorumShortfall and this check cannot
      // name two numbers: an operator the console cannot hand a link to counts toward no quorum.
      name: "more passkeys than an operator can hold",
      hash: link(suppress, R_SUPPRESS, {
        credentials: Array.from({ length: OPERATOR_LIMITS.passkeys + 1 }, (_, i) => `${alice.credential.id}${i}`),
      }),
      says: "the link lists more passkeys than an operator can hold",
    },
    {
      name: "a body field the page cannot show",
      hash: link({ ...suppress, severity_floor: "low" }, R_SUPPRESS),
      says: "the decision carries a field this page cannot show (severity_floor)",
    },
    {
      name: "a target field the page cannot show",
      hash: link({ ...suppress, target: { ...suppress.target, account: "123456789012" } }, R_SUPPRESS),
      says: "the finding carries a field this page cannot show (account)",
    },
    {
      name: "a note with a bidi override",
      hash: link({ ...suppress, note: "fine \u202etxt.exe" }, R_SUPPRESS),
      says: "the note is not well formed",
    },
    {
      name: "a note with a lone surrogate",
      hash: link({ ...suppress, note: "broken \ud800 text" }, R_SUPPRESS),
      says: "the decision carries broken text",
    },
    {
      name: "a console title with a control character",
      hash: link(suppress, R_SUPPRESS, { context: { title: "bell\u0007" } }),
      says: "the console context is not well formed",
    },
    {
      name: "an approval of an approval",
      hash: link({ ...approve, target_body: approve }, R_DECISION),
      says: "an approval or a revoke acts on a decision, not on another approval",
    },
    {
      name: "a fact that is not a scalar",
      hash: link({ ...accept, class: { ...accept.class, facts: { nested: { a: 1 } } } }, R_CLASS),
      says: "the fact nested is not well formed",
    },
    {
      name: "an approval whose decision is not the one it names",
      hash: link({ ...approve, ref: "c".repeat(64) }, R_DECISION),
      says: "the decision it acts on is not the one it names",
    },
  ];

  it.each(refusals)("refuses $name, and never asks for a passkey", async ({ hash, says }) => {
    const tab = openPage(page("sign"), { hash, ...AT_DRAFT, get: (o) => alice.get(o) });
    await tab.until("a refusal", () => tab.lede.className === "flash error");
    expect(tab.lede.textContent).toMatch(/^This link (cannot be signed: |is empty or incomplete\. )/);
    expect(tab.lede.textContent).toContain(says);
    tab.button("Sign with passkey")?.click();
    expect(tab.button("Sign with passkey")?.disabled ?? true).toBe(true);
    expect(tab.gets).toEqual([]);
    expect(tab.document.submissions).toEqual([]);
  });

  it("does nothing when the server embedded no instance to check against", () => {
    const tab = openPage(page("sign", { instanceId: "" }), { hash: link(suppress, R_SUPPRESS), ...AT_DRAFT });
    expect(tab.lede.textContent).toBe("This signer is not configured: it has no console origin or instance.");
    expect(tab.sections()).toEqual([]);
  });

  it("is one page with its nonce'd scripts and one style, no external asset, and scripts that cannot fetch or write markup", () => {
    const html = page("sign");
    expect(html.match(/<script\b/g)).toHaveLength(2);
    expect(html).toContain(themeHead("bm9uY2U="));
    expect(html.match(/<style\b/g)).toHaveLength(1);
    expect(html).toContain('<script nonce="bm9uY2U=">');
    expect(html).toContain('<style nonce="bm9uY2U=">');
    // The one <link> is the tab icon, a data: URI, so it fetches nothing.
    const icon = /<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml,[^"]+">/;
    expect(html).toMatch(icon);
    expect(html.replace(icon, "")).not.toMatch(/<(link|img|iframe|object|embed|form)\b|\bsrc=/);
    for (const js of [SIGNER_JS, THEME_JS])
      expect(js).not.toMatch(
        /innerHTML|outerHTML|insertAdjacentHTML|document\.write|fetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|eval\(|Function\(|import\(|<\//,
      );
  });
});

describe("the signer's pages when signing in dropped the link", () => {
  it.each([
    {
      kind: "sign" as const,
      says: "Signing in to the signing page dropped the decision it was carrying. Close this tab and choose Sign with passkey again on the review page. You are signed in now, so it will open straight away.",
      back: [
        ["Back to the console", `${CONSOLE}/`],
        ["Passkeys", `${CONSOLE}/passkeys`],
      ],
    },
    {
      kind: "register" as const,
      says: "Signing in to the signing page dropped what it was carrying. Choose Register this device, or Remove, again on Passkeys. You are signed in now, so it will open straight away.",
      back: [["Back to Passkeys", `${CONSOLE}/passkeys`]],
    },
  ])(
    "/$kind with an empty fragment says what happened, submits nothing and never calls navigator.credentials",
    async ({ kind, says, back }) => {
      const device = fakeRegistrar(-7);
      const tab = openPage(page(kind), {
        hash: "",
        ...AT_DRAFT,
        get: (o) => alice.get(o),
        create: (o) => device.create(o),
      });
      expect(tab.lede.textContent).toBe(says);
      expect(tab.lede.className).toBe("flash error");
      expect(tab.root.all("button")).toEqual([]);
      expect(tab.root.all("input")).toEqual([]);
      expect(links(tab)).toEqual(back);
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(tab.gets).toEqual([]);
      expect(tab.creates).toEqual([]);
      expect(tab.document.submissions).toEqual([]);
    },
  );

  it("sends its reply's Origin: the referrer policy is strict-origin, never no-referrer", () => {
    for (const kind of ["sign", "register"] as const) {
      const html = page(kind);
      expect(html).toContain('<meta name="referrer" content="strict-origin">');
      expect(html).not.toContain("no-referrer");
    }
  });
});

describe("a signing page that is given another link, or shown again by the browser", () => {
  const PAGES = [
    ["sign", () => openPage(page("sign"), { hash: link(suppress, R_SUPPRESS), ...AT_DRAFT })],
    ["register", () => openPage(page("register"), { hash: fragmentOf(enrolHandoff()), ...AT_DRAFT })],
    ["warrant", () => v2Open("warrant", { body: INVITE, facts: facts("root"), credentials: KEEPER_CRED })],
    ["enrol", () => v2Open("enrol", { body: bodyText("credential.add", {}), facts: facts("root") })],
    ["refused", () => openPage(v2Page("warrant"), { hash: "not*base64", hostname: V2_HOST })],
  ] as const;

  it.each(PAGES)("starts again when the link in the address changes (%s)", (_name, opened) => {
    const tab = opened();
    expect(tab.reloads()).toBe(0);
    tab.fire("hashchange");
    expect(tab.reloads()).toBe(1);
  });

  it.each(PAGES)("starts again when the browser brings back a page it kept, and only then (%s)", (_name, opened) => {
    const tab = opened();
    tab.fire("pageshow", { persisted: false });
    expect(tab.reloads()).toBe(0);
    tab.fire("pageshow", { persisted: true });
    expect(tab.reloads()).toBe(1);
  });
});

interface CreateOptions {
  publicKey: {
    rp: { id: string; name: string };
    user: { id: unknown; name: string; displayName: string };
    challenge: unknown;
    pubKeyCredParams: { type: string; alg: number }[];
    authenticatorSelection: { userVerification: string; residentKey: string };
    attestation: string;
    excludeCredentials: { type: string; id: unknown }[];
    timeout: number;
  };
}

const SUB = "cognito:7d3b8e2a-1c4f-4a6b-9d8e-2f1a3b4c5d6e";
const CHALLENGE = randomBytes(32).toString("base64url");
const NONCE = randomBytes(18).toString("base64url");

function enrolHandoff(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    kind: "enroll_credential",
    intent: INTENT,
    instance_id: INSTANCE,
    created: "2026-09-12T09:58:00.000Z",
    actor: "alice@example.com",
    actor_sub: SUB,
    nonce: NONCE,
    note: "Registered on the console's Passkeys page.",
    challenge: CHALLENGE,
    first: true,
    exclude: [],
    ...over,
  };
}

function revokeHandoff(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    v: 1,
    kind: "revoke_credential",
    intent: INTENT,
    instance_id: INSTANCE,
    created: "2026-09-12T09:58:00.000Z",
    actor: "alice@example.com",
    actor_sub: SUB,
    nonce: NONCE,
    note: "Removed on the console's Passkeys page.",
    credential_id: alice.credential.id,
    spki_fingerprint: createHash("sha256").update(Buffer.from(alice.credential.public_key, "base64")).digest("hex"),
    label: "Test key",
    exclude: [alice.credential.id],
    ...over,
  };
}

// The signed record as the console will parse it: the page's canonical text, the body it decodes to, and the
// assertions beside it.
function submitted(tab: SignerTab): {
  action: string;
  body: EnrolmentBody;
  text: string;
  fields: Record<string, string>;
} {
  const post = tab.document.submissions[0];
  if (post === undefined) throw new Error("nothing was submitted");
  const text = post.fields.body ?? "";
  return { action: post.action, body: EnrolmentBody.parse(JSON.parse(text)), text, fields: post.fields };
}

function assertionFrom(fields: Record<string, string>, prefix: string): CredentialAssertionType {
  return CredentialAssertion.parse({
    credential_id: fields[`${prefix}_credential_id`],
    authenticator_data: fields[`${prefix}_authenticator_data`],
    client_data_json: fields[`${prefix}_client_data_json`],
    signature: fields[`${prefix}_signature`],
  });
}

// The second of a further passkey's two signatures has a button of its own.
const HELD = "Sign with a passkey you already hold";

describe("the signer's registration page", () => {
  // The whole point of the credential ledger: what this page posts must be a record the scanner can verify by itself,
  // with no console in the trust path. Every check refusalForEnrolment runs is run here against the real submission.
  it("records a first passkey the scanner can verify: the console's challenge, the key the device made, and that key's own signature", async () => {
    const device = fakeRegistrar(-7, HOST);
    const tab = openPage(page("register"), {
      hash: fragmentOf(enrolHandoff()),
      ...AT_DRAFT,
      create: (o) => device.create(o),
      get: (o) => device.get(o),
    });
    expect(tab.lede.textContent).toBe("Registering a passkey for alice@example.com");
    tab.button("Create passkey")?.click();
    await tab.until("the new passkey", () => tab.button("Confirm and record") !== undefined);

    const options = (tab.creates[0] as CreateOptions).publicKey;
    expect({ ...options.rp }).toEqual({ id: HOST, name: "Warden" });
    // The handle is the Cognito sub, so a changed e-mail does not orphan the key and a re-registration on the same
    // device replaces the right credential.
    expect(bytesOf(options.user.id).toString("utf8")).toBe(SUB);
    expect(bytesOf(options.challenge).toString("base64url")).toBe(CHALLENGE);
    expect({ ...options.authenticatorSelection }).toEqual({ userVerification: "required", residentKey: "preferred" });
    expect(options.attestation).toBe("none");
    expect(options.excludeCredentials).toEqual([]);

    // The fingerprint is on the page before anything is recorded, in the same grouping the console prints.
    const fingerprint = createHash("sha256").update(device.spki).digest("hex");
    expect(tab.root.textContent).toContain(fingerprint.slice(0, 16).replace(/(.{4})(?=.)/g, "$1 "));

    tab.button("Confirm and record")?.click();
    await tab.until("the reply", () => tab.document.submissions.length === 1);
    const post = submitted(tab);
    expect(post.action).toBe(`${CONSOLE}/passkeys/register`);
    expect(post.fields.intent).toBe(INTENT);
    // A first enrolment carries no second signature: there is no earlier key of this person's to give one.
    expect(Object.keys(post.fields).filter((k) => k.startsWith("sig_existing"))).toEqual([]);
    expect(post.body.credential).toEqual({
      id: device.credential.id,
      alg: -7,
      public_key: device.spki.toString("base64"),
      added: "2026-09-12T09:58:00.000Z",
    });
    expect(post.body.first).toBe(true);
    expect(post.text).toBe(canonical(post.body));

    // The ceremony verifies for this signer, and the key it reports is the key the body names: this is the check that
    // replaces a human reading a public key out of a pull request.
    const attestation = post.body.attestation;
    if (attestation === undefined) throw new Error("no attestation");
    const made = verifyAttestation(attestation, {
      challenge: CHALLENGE,
      rpId: HOST,
      origin: `https://${HOST}`,
    });
    expect(made).toEqual({
      ok: true,
      credential: {
        id: device.credential.id,
        alg: -7,
        public_key: device.spki.toString("base64"),
        sign_count: 0,
        // 2.1: the class comes from the ceremony's flags; this device sets no backup flag.
        backup_eligible: false,
        backed_up: false,
        key_class: "device_bound",
      },
    });
    // And the new key signed the record itself, so a public key whose private half lives elsewhere cannot be enrolled.
    const hash = sha256Hex(post.text);
    expect(
      verifyAssertion(assertionFrom(post.fields, "sig_credential"), post.body.credential as StoredCredential, {
        challenge: challengeFor(hash),
        rpId: HOST,
        origin: `https://${HOST}`,
      }),
    ).toEqual({ ok: true });
  });

  it("has a further passkey authorized by one the operator already holds, device to device", async () => {
    const device = fakeRegistrar(-7, HOST);
    const tab = openPage(page("register"), {
      hash: fragmentOf(enrolHandoff({ first: false, exclude: [alice.credential.id] })),
      ...AT_DRAFT,
      create: (o) => device.create(o),
      get: credentialsOfDevices([device, alice]),
    });
    tab.button("Create passkey")?.click();
    await tab.until("the new passkey", () => tab.button("Confirm and record") !== undefined);
    expect(
      (tab.creates[0] as CreateOptions).publicKey.excludeCredentials.map((c) => bytesOf(c.id).toString("base64url")),
    ).toEqual([alice.credential.id]);
    tab.button("Confirm and record")?.click();
    await tab.until("the second signature's own button", () => tab.button(HELD) !== undefined);
    expect(tab.document.submissions).toEqual([]);
    tab.button(HELD)?.click();
    await tab.until("the reply", () => tab.document.submissions.length === 1);
    const post = submitted(tab);
    expect(post.body.first).toBe(false);

    // Two assertions over the same hash: the new key proving it holds its own private half, and a key Alice already
    // holds authorising the addition. A compromised console can produce neither.
    const hash = sha256Hex(post.text);
    const expected = { challenge: challengeFor(hash), rpId: HOST, origin: `https://${HOST}` };
    const gets = tab.gets as GetOptions[];
    expect(gets.map((g) => g.publicKey.allowCredentials.map((c) => bytesOf(c.id).toString("base64url")))).toEqual([
      [device.credential.id],
      [alice.credential.id],
    ]);
    expect(gets.every((g) => g.publicKey.userVerification === "required" && g.publicKey.rpId === HOST)).toBe(true);
    expect(verifyAssertion(assertionFrom(post.fields, "sig_credential"), device.credential, expected)).toEqual({
      ok: true,
    });
    expect(verifyAssertion(assertionFrom(post.fields, "sig_existing"), alice.credential, expected)).toEqual({
      ok: true,
    });
  });

  it("asks for one passkey per click, and a failed second one does not ask for the first again", async () => {
    const device = fakeRegistrar(-7, HOST);
    const answer = credentialsOfDevices([device, alice]);
    let cancel = true;
    const tab = openPage(page("register"), {
      hash: fragmentOf(enrolHandoff({ first: false, exclude: [alice.credential.id] })),
      ...AT_DRAFT,
      create: (o) => device.create(o),
      get: (o) => {
        const [asked] = (o as GetOptions).publicKey.allowCredentials.map((c) => bytesOf(c.id).toString("base64url"));
        if (asked !== alice.credential.id || !cancel) return answer(o);
        cancel = false;
        return Promise.reject(Object.assign(new Error("canceled"), { name: "NotAllowedError" }));
      },
    });
    const asked = () =>
      (tab.gets as GetOptions[]).map((g) =>
        g.publicKey.allowCredentials.map((c) => bytesOf(c.id).toString("base64url")).join(),
      );
    tab.button("Create passkey")?.click();
    await tab.until("the new passkey", () => tab.button("Confirm and record") !== undefined);
    const confirm = tab.button("Confirm and record");
    confirm?.click();
    await tab.until("the second signature's own button", () => tab.button(HELD) !== undefined);
    expect(asked()).toEqual([device.credential.id]);
    expect(confirm?.hidden).toBe(true);
    expect(tab.status()).toBe("Signed with the new passkey. Now sign with a passkey you already hold.");

    const held = tab.button(HELD);
    held?.click();
    expect(held?.disabled).toBe(true);
    await tab.until("the canceled prompt", () => tab.status().startsWith("Nothing was recorded"));
    expect(held?.disabled).toBe(false);
    expect(tab.document.submissions).toEqual([]);
    held?.click();
    await tab.until("the reply", () => tab.document.submissions.length === 1);
    expect(asked()).toEqual([device.credential.id, alice.credential.id, alice.credential.id]);
    const post = submitted(tab);
    const expected = { challenge: challengeFor(sha256Hex(post.text)), rpId: HOST, origin: `https://${HOST}` };
    for (const [prefix, credential] of [
      ["sig_credential", device.credential],
      ["sig_existing", alice.credential],
    ] as const)
      expect(verifyAssertion(assertionFrom(post.fields, prefix), credential, expected)).toEqual({ ok: true });
  });

  it("refuses a key Warden cannot verify, and a link the console did not build", async () => {
    const odd = fakeRegistrar(-35, HOST);
    const tab = openPage(page("register"), {
      hash: fragmentOf(enrolHandoff()),
      ...AT_DRAFT,
      create: (o) => odd.create(o),
    });
    tab.button("Create passkey")?.click();
    await tab.until("the refusal", () => tab.status().startsWith("No passkey was created"));
    expect(tab.status()).toContain("this device made a key Warden cannot verify");
    expect(tab.document.submissions).toEqual([]);

    for (const bad of [
      enrolHandoff({ actor: "Alice@Example.com" }),
      enrolHandoff({ challenge: undefined }),
      enrolHandoff({ first: false }),
      enrolHandoff({ first: true, exclude: [alice.credential.id] }),
      enrolHandoff({ credential_id: alice.credential.id }),
      enrolHandoff({ instance_id: "somewhere-else" }),
      enrolHandoff({ intent: "not-an-intent" }),
      enrolHandoff({ extra: true }),
      revokeHandoff({ exclude: [alice.credential.id, undefined] }),
      revokeHandoff({ credential_id: "A".repeat(20) }),
      revokeHandoff({ challenge: CHALLENGE }),
    ]) {
      const refused = openPage(page("register"), { hash: fragmentOf(bad), ...AT_DRAFT });
      expect(
        refused.lede.textContent.startsWith("This link cannot register or remove a passkey: "),
        JSON.stringify(bad),
      ).toBe(true);
      expect(refused.button("Create passkey")).toBeUndefined();
      expect(refused.button("Remove this passkey")).toBeUndefined();
      expect(links(refused)).toEqual([["Back to Passkeys", `${CONSOLE}/passkeys`]]);
    }
  });

  it("says in words that this device already holds a recorded passkey, that the prompt was canceled, or that it did not complete", async () => {
    const cases: [string, string][] = [
      [
        "InvalidStateError",
        "No passkey was created. This device already holds one of your recorded passkeys, so it can already sign decisions.",
      ],
      ["NotAllowedError", "No passkey was created. The passkey prompt was closed or timed out. Try again."],
      [
        "SecurityError",
        "No passkey was created. The passkey prompt did not complete. Try again, or register another device from Passkeys. (SecurityError)",
      ],
    ];
    for (const [name, says] of cases) {
      const tab = openPage(page("register"), {
        hash: fragmentOf(enrolHandoff({ first: false, exclude: [alice.credential.id] })),
        ...AT_DRAFT,
        create: () => Promise.reject(Object.assign(new Error("refused"), { name })),
        get: (o) => alice.get(o),
      });
      tab.button("Create passkey")?.click();
      await tab.until("the refusal", () => tab.status().startsWith("No passkey was created"));
      expect(tab.status(), name).toBe(says);
      expect(tab.document.submissions).toEqual([]);
      expect(links(tab)).toEqual([["Back to Passkeys", `${CONSOLE}/passkeys`]]);
    }
  });
});

describe("the signer's removal page", () => {
  it("removes a passkey with another passkey of the same person, and says the removal is permanent", async () => {
    const other = testAuthenticator("alice@example.com", HOST);
    const tab = openPage(page("register"), {
      hash: fragmentOf(revokeHandoff({ exclude: [alice.credential.id, other.credential.id] })),
      ...AT_DRAFT,
      get: credentialsOfDevices([alice, other]),
    });
    expect(tab.lede.textContent).toBe("Removing a passkey for alice@example.com");
    expect(tab.root.textContent).toContain("This is permanent");
    tab.button("Remove this passkey")?.click();
    await tab.until("the reply", () => tab.document.submissions.length === 1);
    const post = submitted(tab);
    expect(post.action).toBe(`${CONSOLE}/passkeys/revoke`);
    expect(post.body.kind).toBe("revoke_credential");
    expect(post.body.credential_id).toBe(alice.credential.id);
    expect(post.body.scope).toBe("credential");
    // Nothing proves possession of the key being removed, and nothing should: the device may be the stolen one.
    expect(Object.keys(post.fields).filter((k) => k.startsWith("sig_credential"))).toEqual([]);
    // The key that signs is the OTHER one. A passkey that could sign its own removal would let whoever holds a
    // stolen device withdraw the keys that could revoke it.
    const asked = (tab.gets as GetOptions[])[0]?.publicKey.allowCredentials.map((c) =>
      bytesOf(c.id).toString("base64url"),
    );
    expect(asked).toEqual([other.credential.id]);
    expect(
      verifyAssertion(assertionFrom(post.fields, "sig_existing"), other.credential, {
        challenge: challengeFor(sha256Hex(post.text)),
        rpId: HOST,
        origin: `https://${HOST}`,
      }),
    ).toEqual({ ok: true });
  });

  it("refuses to remove the only passkey a person holds, and says what to do instead", () => {
    const tab = openPage(page("register"), {
      hash: fragmentOf(revokeHandoff()),
      ...AT_DRAFT,
      get: (o) => alice.get(o),
    });
    expect(tab.lede.textContent).toContain("this is your only passkey");
    expect(tab.lede.textContent).toContain("Register another passkey first");
    expect(tab.button("Remove this passkey")).toBeUndefined();
    expect(tab.document.submissions).toEqual([]);
  });
});

describe("the version 1 pages once the console would refuse the reply", () => {
  const FRESH = FRESH_MS;
  const other = testAuthenticator("alice@example.com", HOST);
  const held = { first: false, exclude: [alice.credential.id] };
  const removal = { exclude: [alice.credential.id, other.credential.id] };
  // Each page: its link, the button that asks for a passkey, the last millisecond its own record is taken in, and what
  // it then says. A test run carries no date of its own.
  const PAGES = [
    ["a decision", "sign", (intent: string) => link(overlay, "/config/decide", { intent }), "Sign with passkey", FRESH],
    [
      "a request to scan",
      "sign",
      (intent: string) => link(runNow, R_RUN, { intent }),
      "Sign with passkey",
      10 * MIN - 1,
    ],
    ["a test run", "sign", (intent: string) => testRun(intent).hash, "Sign test run", null],
    [
      "a registration",
      "register",
      (intent: string) => fragmentOf(enrolHandoff({ ...held, intent })),
      "Create passkey",
      FRESH,
    ],
    [
      "a removal",
      "register",
      (intent: string) => fragmentOf(revokeHandoff({ ...removal, intent })),
      "Remove this passkey",
      FRESH,
    ],
  ] as const;
  const ENDS = {
    "a decision": ["sign this ended. Nothing was signed.", "Back to config", "/config"],
    "a request to scan": ["sign this ended. Nothing was signed.", "Back to runs", "/runs"],
    "a test run": ["sign this test run ended. No signature was sent.", "Back to Defend", "/defend"],
    "a registration": ["register this passkey ended. No passkey was added to Warden.", "Back to Passkeys", "/passkeys"],
    "a removal": ["remove this passkey ended. Nothing was removed.", "Back to Passkeys", "/passkeys"],
  } as const;
  const drafted = AT_DRAFT.now;
  const settle = () => new Promise((resolve) => setTimeout(resolve, 20));
  const off = (tab: SignerTab) => [...tab.root.all("button"), ...tab.root.all("input")].every((c) => c.disabled);

  for (const [name, kind, hash, label, taken] of PAGES) {
    const [what, words, path] = ENDS[name];
    const open = (at: number, intent = intentIssued(drafted)) =>
      openPage(page(kind), { hash: hash(intent), hostname: HOST, now: at });
    const press = async (tab: SignerTab) => {
      await settle();
      tab.button(label)?.click();
      await settle();
      return tab.gets.length + tab.creates.length;
    };
    const isOver = async (tab: SignerTab) => {
      expect(tab.lede.textContent).toBe(
        `The time to ${what} Go back to the console and start this step again. If you just started it, check the clock on this device. ${words}`,
      );
      expect(tab.lede.all("a").map((a) => a.getAttribute("href"))).toEqual([`${CONSOLE}${path}`]);
      expect([tab.lede.className, tab.lede.getAttribute("role"), tab.status()]).toEqual(["flash error", "alert", ""]);
      expect(off(tab)).toBe(true);
      // A press that reaches a button already off, and a clock set back, change nothing.
      tab.button(label)?.dispatch("click");
      tab.pass(-60 * MIN);
      tab.fire("focus");
      await settle();
      expect([off(tab), tab.status(), tab.gets, tab.creates, tab.document.submissions]).toEqual([true, "", [], [], []]);
    };

    it(`${name}: asks to the last millisecond the console takes the reply in, and not in the next`, async () => {
      if (taken !== null) {
        expect(await press(open(drafted + taken))).toBe(1);
        await isOver(open(drafted + taken + 1));
        await isOver(open(drafted + 16 * MIN));
      }
      const intent = intentIssued(drafted - 25 * MIN);
      expect(await press(open(drafted + 5 * MIN - 1, intent))).toBe(1);
      await isOver(open(drafted + 5 * MIN, intent));
      await isOver(open(drafted, intent.replace(/\.[0-9]{13}\./, `.${"0".repeat(13)}.`)));
    });

    it(`${name}: turns itself off as the deadline passes, and when a tab that slept is looked at`, async () => {
      const last = drafted + (taken ?? 30 * MIN - 1);
      for (const wake of [null, "visibilitychange", "focus"] as const) {
        const tab = open(drafted);
        await settle();
        tab.pass(last - drafted);
        expect(off(tab)).toBe(false);
        tab.pass(1, { asleep: wake !== null });
        if (wake !== null) {
          expect(off(tab)).toBe(false);
          tab.fire(wake);
        }
        await isOver(tab);
      }
    });

    it(`${name}: refuses a token whose end is negative or out of shape`, () => {
      for (const end of ["-000000000001", "0", "", "Infinity"]) {
        const tab = open(drafted, INTENT.replace(/\.[0-9]{13}\./, `.${end}.`));
        expect(tab.lede.className, end).toBe("flash error");
        expect(tab.root.all("button"), end).toEqual([]);
      }
    });
  }

  // Every place a version 1 link carries a time: its page, the button that asks for a passkey, and the link.
  const act = (body: object, path: string) => (intent: string) => link(body, path, { intent });
  const enrol = (handoff: Record<string, unknown>) => (intent: string) => fragmentOf({ ...handoff, intent });
  const TIMES = [
    ["sign", "Sign with passkey", (t: string) => act({ ...overlay, created: t }, "/config/decide")],
    ["sign", "Sign with passkey", (t: string) => act({ ...runNow, created: t, not_after: t }, R_RUN)],
    ["sign", "Sign with passkey", (t: string, now: string) => act({ ...runNow, created: now, not_after: t }, R_RUN)],
    [
      "sign",
      "Sign with passkey",
      (t: string, now: string) => act({ ...suppress, created: now, expires: t }, R_SUPPRESS),
    ],
    [
      "sign",
      "Sign with passkey",
      (t: string, now: string) => act({ ...overlay, created: now, expires: t }, "/config/decide"),
    ],
    ["sign", "Sign with passkey", (t: string, now: string) => act({ ...setting, created: now, expires: t }, R_ADMIN)],
    ["register", "Create passkey", (t: string) => enrol(enrolHandoff({ ...held, created: t }))],
    ["register", "Remove this passkey", (t: string) => enrol(revokeHandoff({ ...removal, created: t }))],
  ] as const;
  // Each page is opened a minute before the moment JavaScript reads the time as, and its button pressed: nothing but
  // the time itself can be what stops it.
  const pressedAt = async (t: string): Promise<SignerTab[]> => {
    const now = (Number.isNaN(Date.parse(t)) ? drafted : Date.parse(t)) - MIN;
    const tabs = TIMES.map(([kind, , make]) =>
      openPage(page(kind), { hash: make(t, new Date(now).toISOString())(intentIssued(now)), hostname: HOST, now }),
    );
    await settle();
    TIMES.forEach(([, label], i) => {
      tabs[i]?.button(label)?.click();
    });
    await settle();
    return tabs;
  };

  it.each([
    "2026-09-31T12:00:00Z",
    "2026-04-31T12:00:00Z",
    "2026-02-29T12:00:00Z",
    "2100-02-29T12:00:00Z",
    "2026-00-10T12:00:00Z",
    "2026-09-00T12:00:00Z",
    "2026-13-41T09:58:00Z",
    "2026-09-12T24:00:00Z",
    "2026-09-12T10:60:00Z",
    "2026-09-12T10:00:60Z",
    "2026-09-12T10:00Z",
  ])("asks for no passkey over %s, a time the console's schema refuses", async (t) => {
    expect(IsoDateTime.safeParse(t).success).toBe(false);
    for (const tab of await pressedAt(t)) {
      expect([tab.root.all("button"), tab.gets, tab.creates]).toEqual([[], [], []]);
      expect(tab.lede.textContent).toMatch(/the (creation time|deadline|expiry) is not well formed/);
    }
  });

  it.each(["2024-02-29T12:00:00Z", "2028-02-29T12:00:00Z", "2028-02-29T23:59:59.999Z"])(
    "asks for the passkey over %s, a leap day there is",
    async (t) => {
      expect(IsoDateTime.safeParse(t).success).toBe(true);
      for (const tab of await pressedAt(t)) {
        expect(tab.lede.textContent).not.toContain("not well formed");
        expect(tab.gets.length + tab.creates.length).toBe(1);
      }
    },
  );

  it("holds the dates inside an allowlist entry to the calendar as well", () => {
    const entries = overlay.overlay as Record<string, Record<string, unknown>[]>;
    for (const [list, field] of [
      ["known_external_accounts", "expires"],
      ["dormant_by_design", "reviewed"],
      ["dormant_by_design", "expires"],
      ["cluster_admins", "reviewed"],
      ["cluster_admins", "expires"],
    ] as const) {
      const dated = (day: string) => {
        const changed = { ...entries, [list]: [{ ...entries[list]?.[0], [field]: day }] };
        return openPage(page("sign"), { hash: link({ ...overlay, overlay: changed }, "/config/decide"), ...AT_DRAFT });
      };
      for (const day of ["2026-09-31", "2026-02-29", "2026-00-10", "2026-09-00"]) {
        const tab = dated(day);
        expect(tab.lede.textContent, `${list} ${field}`).toMatch(/(entry expiry|review date) is not well formed/);
        expect(tab.root.all("button")).toEqual([]);
      }
      expect(dated("2028-02-29").button("Sign with passkey"), `${list} ${field}`).toBeDefined();
    }
  });

  it("keeps a reply that went out in time, and a refusal, as they are past the deadline", async () => {
    const sent = openPage(page("sign"), {
      hash: link(overlay, "/config/decide"),
      ...AT_DRAFT,
      get: (o) => alice.get(o),
    });
    await ready(sent);
    sent.button("Sign with passkey")?.click();
    await sent.until("the reply", () => sent.document.submissions.length === 1);
    sent.pass(16 * MIN);
    expect(sent.status()).toBe("Signed. Sending the signature to the console...");
    const refused = openPage(page("sign"), {
      hash: link({ ...approve, ref: "c".repeat(64) }, R_DECISION),
      ...AT_DRAFT,
    });
    await refused.until("the refusal", () => refused.lede.className === "flash error");
    refused.pass(16 * MIN);
    expect(refused.lede.textContent).toContain("the decision it acts on is not the one it names");
  });

  it("asks the time right before every passkey call of both page scripts, with nothing awaited between", () => {
    for (const script of [SIGNER_JS, SIGNER_V2_JS]) {
      const calls = script.split(/navigator\.credentials\.(?:get|create)\(\{/).length - 1;
      const asked = script.match(
        /if \(time\.ended\(\)\) return(?: Promise\.resolve\(null\))?;\s*(?:[\w.]+ = [^;()]+;\s*)*(?:return )?navigator\.credentials\.(?:get|create)\(\{/g,
      );
      expect(calls).toBe(3);
      expect(asked).toHaveLength(calls);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The version 2 signer: authority records, rendered by a port of kernel/describe.ts.

const V2_HOST = "sign.wardensec.example.com";
const v2Sha = (t: string): string => createHash("sha256").update(t).digest("hex");
const V2_CASES = warrantCases(v2Sha);

function v2Page(kind: "warrant" | "enrol"): string {
  return signerPage({
    page: kind,
    nonce: "bm9uY2U=",
    consoleOrigin: CONSOLE,
    instanceId: INSTANCE,
    signingHostname: V2_HOST,
  });
}

function v2Link(fields: Record<string, unknown>): string {
  return Buffer.from(JSON.stringify({ v: 2, ...fields })).toString("base64url");
}

function v2Open(kind: "warrant" | "enrol", fields: Record<string, unknown>, o: Partial<PageOptions> = {}): SignerTab {
  return openPage(v2Page(kind), { hash: v2Link(fields), hostname: V2_HOST, now: draftedAt(fields.body), ...o });
}

function textOf(tab: SignerTab, cls: string): string | null {
  const p = tab.root.all("p").find((x) => x.className.split(" ").includes(cls));
  return p === undefined ? null : p.textContent;
}

// Every label and value the page drew, wherever it sits (the glance block, a disclosure, a setting's own list), as
// pairs. The first signature folds its rows by group, so what is held equal to the kernel's is the set of rows, not
// their order.
function rowsAnywhere(tab: SignerTab): [string, string][] {
  const out: [string, string][] = [];
  const walk = (e: FakeElement): void => {
    e.children.forEach((c, i) => {
      if (c.tagName === "dt") out.push([c.textContent, e.children[i + 1]?.textContent ?? ""]);
      walk(c);
    });
  };
  walk(tab.root);
  return out;
}
/** The line beside the button once a passkey call failed: an alert of its own, apart from the title line. */
const failure = (tab: SignerTab): FakeElement | undefined =>
  tab.root.all("p").find((p) => p !== tab.lede && p.className === "flash error" && p.getAttribute("role") === "alert");
/** The label the page draws for one the kernel gives: two are worded otherwise, and their rows are the same. */
const shownLabel = (kind: string, label: string): string => {
  if (label === "Co-founder invited") return "Second approver invited";
  return kind === "defend.order" && label === "Starts" ? "Earliest start" : label;
};
const byPair = (a: [string, string], b: [string, string]): number =>
  `${a[0]}\u0000${a[1]}`.localeCompare(`${b[0]}\u0000${b[1]}`);

function barWords(tab: SignerTab): string[] {
  const bar = tab.root.all("div").find((d) => d.className.split(" ").includes("sign-bar"));
  return (bar?.all("li") ?? []).map((li) => li.textContent);
}

function sealsOf(tab: SignerTab): { words: string; sigil: string[] }[] {
  return tab.root
    .all("div")
    .filter((d) => d.className === "seal")
    .map((d) => {
      const cells = d.all("span").map((s) => s.getAttribute("data-cell") ?? "");
      const sigil: string[] = [];
      for (let r = 0; r < 8; r++) sigil.push(cells.slice(r * 8, r * 8 + 8).join(""));
      return { words: d.all("p").find((p) => p.className === "seal-words")?.textContent ?? "", sigil };
    });
}

const keeperKey = testAuthenticator("", V2_HOST);
const KEEPER_CRED = [{ id: keeperKey.credential.id, key_class: "device_bound" }];

/** The signer gets the exact statement and the records the draft refers to. */
const statementOf = (c: { readonly statement?: string; readonly proofRecords?: readonly string[] }) =>
  c.statement === undefined ? {} : { statement: c.statement, proofRecords: c.proofRecords };

const sent = (tab: SignerTab): boolean => tab.document.submissions.length > 0;

async function rendered(tab: SignerTab): Promise<void> {
  await tab.until("the warrant or a refusal", () => tab.sections().length > 0 || tab.lede.className.includes("error"));
}

describe("the removal warrant", () => {
  const now = Date.UTC(2026, 2, 1, 10);
  const home = "us-east-1";
  const regional = [
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "ca-central-1",
    "eu-central-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-north-1",
    "ap-south-1",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-southeast-1",
    "ap-southeast-2",
    "sa-east-1",
    "eu-south-1",
    "me-south-1",
    "af-south-1",
    "ap-east-1",
    "eu-central-2",
    "eu-south-2",
    "ap-south-2",
    "ap-southeast-3",
    "ap-southeast-4",
    "il-central-1",
    "me-central-1",
  ].map((region) => memberAuditName(region) as string);
  const targets = Object.fromEntries(
    [...UNINSTALL_STACKS, ...regional]
      .slice(0, 32)
      .map((name) => [
        name,
        `arn:aws:cloudformation:${removalRegion(name, home)}:111111111111:stack/${name}/00000000-0000-0000-0000-000000000001`,
      ]),
  );
  const form = uninstallSections({
    genesis: { kind: "read", value: "founded" },
    bootstrapClose: "pending",
    defendNeverEnabled: false,
    installId: "abcd2345",
    inventory: { kind: "read", value: null },
    defend: { kind: "read", value: { on: false, live_items: 0 } },
    decommissions: { kind: "read", value: [] },
    progress: { kind: "read", value: null },
    stackPreview: {
      region: home,
      targets,
      statuses: {},
      singleAccount: true,
      issued_ms: now - 60_000,
      expires_ms: now + 540_000,
    },
    now_ms: now,
    release_sha256: "a".repeat(64),
    draft_intent: INTENT,
  });
  const fields: { stack_targets: RemovalStack[]; stack_digest: string } = JSON.parse(
    (/name="fields" value="([^"]*)"/.exec(form)?.[1] ?? "").replaceAll("&quot;", '"'),
  );
  const stacks = fields.stack_targets;
  function removal(
    over: Record<string, Json> = {},
    solo = true,
    projected = false,
    projection?: { computed_ms: number; effective_ms: number | null; conditions: string[] },
    lockS?: number,
  ) {
    const body = bodyText("install.decommission", { created: iso(now), ...fields, ...over });
    const tab = openPage(v2Page("warrant"), {
      hash: v2Link({
        body,
        facts: {
          ...facts("root", { lock_row: "install.decommission", keepers: solo ? 1 : 2, quorum: solo ? 1 : 2, solo }),
          ...(lockS === undefined ? {} : { lock_s: lockS }),
          ...(projection !== undefined
            ? { removal_projection: projection }
            : projected
              ? {
                  removal_projection: {
                    computed_ms: now,
                    effective_ms: now + (solo ? 72 : 24) * 3600_000 + 1000,
                    conditions: [],
                  },
                }
              : {}),
        },
        credentials: KEEPER_CRED,
        return: "/authority/install.decommission/decide",
        intent: INTENT,
      }),
      now,
      hostname: V2_HOST,
      get: credentialsOfDevices([keeperKey]),
    });
    return { tab, body };
  }

  it("shows every stack followed by the verified digest and signs the exact record", async () => {
    const { tab, body } = removal();
    expect(stacks).toHaveLength(32);
    expect(fields.stack_digest).toBe(removalStackDigest(stacks));
    await rendered(tab);
    const rows = tab.sections()[0]?.rows.filter(([label]) => label.startsWith("Removal stack"));
    expect(rows).toEqual([
      ...stacks.map(([name, region, phase, arn], i) => [
        `Removal stack ${i + 1}`,
        `${name} · ${region} · ${arn} · ${phase}`,
      ]),
      ["Removal stacks (hash)", fields.stack_digest],
    ]);
    const button = tab.button("Sign with your passkey");
    expect(button).toBeDefined();
    button?.click();
    await tab.until("the signed removal", () => tab.document.submissions.length > 0);
    expect(JSON.parse(tab.document.submissions[0]?.fields.record ?? "").body_c14n).toBe(body);
  });

  it("preserves the case and Region of a signed Defend cluster stack", async () => {
    const name = "wardensec-defend-cluster-Blue";
    const arn =
      "arn:aws:cloudformation:ap-northeast-1:111111111111:stack/wardensec-defend-cluster-Blue/00000000-0000-0000-0000-000000000001";
    const rows: RemovalStack[] = [[name, "ap-northeast-1", "gate", arn]];
    const { tab } = removal({ stack_targets: rows, stack_digest: removalStackDigest(rows) });
    await rendered(tab);
    expect(tab.sections()[0]?.rows).toContainEqual([
      "Removal stack 1",
      [name, "ap-northeast-1", arn, "gate"].join(" · "),
    ]);
    expect(tab.button("Sign with your passkey")).toBeDefined();
  });

  it.each([1, 84])("shows the kernel digest for %i stack rows with a null ARN", async (count) => {
    const rows: RemovalStack[] = Array.from({ length: count }, (_, i) => [
      `wardensec-preview-${String(i).padStart(2, "0")}`,
      "us-east-1",
      "administrator",
      null,
    ]);
    const digest = removalStackDigest(rows);
    const { tab } = removal({ stack_targets: rows, stack_digest: digest });
    await rendered(tab);
    expect(tab.sections()[0]?.rows.filter(([label]) => /^Removal stack \d+$/.test(label))).toHaveLength(count);
    expect(tab.sections()[0]?.rows).toContainEqual(["Removal stacks (hash)", digest]);
    expect(tab.button("Sign with your passkey")).toBeDefined();
  });

  it("refuses a changed stack with the original digest", async () => {
    const changed = [...stacks];
    const first = stacks[0];
    if (first === undefined) throw new Error("missing first stack from the Uninstall form");
    const [name, region, phase, arn] = first;
    changed[0] = [name, region, phase === "gate" ? "administrator" : "gate", arn];
    const { tab } = removal({ stack_targets: changed });
    await rendered(tab);
    expect(tab.lede.textContent).toContain("stack_digest");
    expect(tab.button("Sign with your passkey")).toBeUndefined();
  });

  it("keeps signed bounds visible without guessing an effective date", async () => {
    const { tab } = removal();
    await rendered(tab);
    expect(tab.sections()[0]?.rows).toContainEqual(["Not before", "2026-03-01T10:00:00Z"]);
    expect(tab.sections()[0]?.rows).toContainEqual(["Expires", "2026-03-15T10:00:00Z"]);
    expect(tab.sections()[0]?.rows.some(([label]) => label === "Removal can start")).toBe(false);
  });

  it.each([{}, []])("refuses an unknown empty container by path (%j)", async (value) => {
    const { tab } = removal({ unknown_container: value });
    await rendered(tab);
    expect(tab.lede.textContent).toContain("unknown_container");
    expect(tab.button("Sign with your passkey")).toBeUndefined();
  });

  it.each([
    [true, "2026-03-04T10:00:01Z", "2026-03-07T10:00:01Z"],
    [false, "2026-03-02T10:00:01Z", "2026-03-05T10:00:01Z"],
  ])("shows the enforced window (solo: %s)", async (solo, from, until) => {
    const { tab } = removal({}, solo, true);
    await rendered(tab);
    expect(tab.sections()[0]?.rows).toContainEqual(["Removal can start", from]);
    expect(tab.sections()[0]?.rows).toContainEqual(["Removal must finish before", until]);
    expect(tab.sections()[0]?.rows).toContainEqual(["Computed at", "2026-03-01T10:00:00Z"]);
    expect(tab.root.textContent).toContain("Each hour that approval comes later");
  });

  // The review's forged-projection probe (608 H1): a window no lock can produce is refused, conditions or not.
  // The solo minimum is the row's own floor (now zero), so a solo projection effective exactly the solo lock
  // after it was computed is shown, while one effective before it was computed is refused.
  it("shows a solo projection effective the solo lock after it was computed, and refuses an earlier one", async () => {
    const { tab } = removal({}, true, false, { computed_ms: now, effective_ms: now + 3600_000, conditions: [] });
    await rendered(tab);
    expect(tab.sections()[0]?.rows.some(([label]) => label === "Removal can start") ?? false).toBe(true);
    expect(tab.button("Sign with your passkey")).toBeDefined();
    const forged = removal({}, true, false, { computed_ms: now, effective_ms: now - 1, conditions: [] });
    await rendered(forged.tab);
    expect(forged.tab.sections()[0]?.rows.some(([label]) => label === "Removal can start") ?? false).toBe(false);
    expect(forged.tab.button("Sign with your passkey")).toBeUndefined();
  });

  it("refuses a window earlier than the lock the facts carry", async () => {
    const { tab } = removal(
      {},
      true,
      false,
      { computed_ms: now, effective_ms: now + 72 * 3600_000, conditions: [] },
      96 * 3600,
    );
    await rendered(tab);
    expect(tab.button("Sign with your passkey")).toBeUndefined();
  });

  it.each([
    [{ surprise: true }, "surprise"],
    [{ reason: 12 }, "reason"],
  ] as const)("names the refused field and the next step", async (over, path) => {
    const { tab } = removal(over);
    await rendered(tab);
    expect(tab.lede.textContent).toContain(path);
    expect(tab.lede.textContent).toContain("Nothing was signed");
    expect(tab.lede.textContent).toContain("the console and the signing page may not be from the same release");
    expect(tab.button("Sign with your passkey")).toBeUndefined();
  });
});

describe("the removal forecast and the real fold", () => {
  it.each(["solo baseline", "two approvers", "Witness hold", "away mode", "stricter release floor"] as const)(
    "shows exactly the fold's removal window under %s",
    async (scenario) => {
      const pair = scenario === "two approvers" ? twoKeepers() : null;
      const L = pair?.L ?? new Ledger();
      const key = pair?.a ?? newKey(K1);
      const away = iso(L.t + 4 * DAY);
      if (pair === null) {
        L.genesis(
          [key],
          undefined,
          scenario === "away mode" ? { assurance: [{ key: "assurance.away_until", op: "set", value: away }] } : {},
        );
      }
      if (scenario === "Witness hold") {
        L.put(
          "witness.bind",
          K1,
          {
            account_id: WITNESS_ACCOUNT,
            region: "eu-west-1",
            checkpoint_spki: L.witnessSpki(),
            notice_policy_sha256: "d".repeat(64),
            ...L.witnessKeys(),
          },
          { key },
        );
        L.wait(3 * DAY + 10 * MIN);
        L.signCheckpoint();
      }
      if (scenario === "stricter release floor") {
        const original = releaseTrust.readTrust;
        vi.spyOn(releaseTrust, "readTrust").mockImplementation((files) => {
          const view = original(files);
          if (view === null) return null;
          const row = view.floors.locks["install.decommission"];
          return {
            ...view,
            floors: {
              ...view.floors,
              locks: {
                ...view.floors.locks,
                "install.decommission": {
                  ...row,
                  solo_lock_s: (4 * DAY) / 1000,
                },
              },
            },
          };
        });
      }
      L.t += 1000;
      const at = L.t;
      const projection = run(L).removal_review?.current;
      expect(projection?.computed_ms).toBe(at);
      const d = L.put(
        "install.decommission",
        K1,
        {
          release_sha256: "a".repeat(64),
          reason: "retire",
          not_before: iso(at),
          expires: iso(at + 14 * DAY),
        },
        { key, lm: at, created: at },
      );
      if (pair !== null) L.put("approve", pair.b.keeper, Ledger.ref(d), { key: pair.b, lm: at, created: at });
      const state = run(L, 5 * DAY + MIN);
      const actual = state.install_records.decommissions.find((row) => row.body_sha256 === d.body_sha256);
      expect(actual).toBeDefined();
      const tab = v2Open(
        "warrant",
        {
          body: d.body_c14n,
          facts: {
            ...facts("root", {
              lock_row: "install.decommission",
              keepers: pair ? 2 : 1,
              quorum: pair ? 2 : 1,
              solo: !pair,
            }),
            removal_projection: projection,
          },
          credentials: KEEPER_CRED,
        },
        { now: at + 40 * DAY },
      );
      await rendered(tab);
      const rows = new Map(tab.sections()[0]?.rows);
      expect(rows.get("Computed at")).toBe(iso(at));
      if (scenario === "Witness hold") {
        expect(actual?.status).toBe("waiting");
        expect(rows.get("Timing condition")).toBe("Witness hold");
        expect(rows.has("Removal can start")).toBe(false);
        expect(rows.has("Removal must finish before")).toBe(false);
      } else {
        expect(projection?.effective_ms).toBe(actual?.effective_at_ms);
        expect(rows.get("Removal can start")).toBe(iso(actual?.from_ms ?? 0));
        expect(rows.get("Removal must finish before")).toBe(iso(actual?.until_ms ?? 0));
        if (scenario === "away mode") expect(rows.get("Timing condition")).toBe("Away mode");
        if (scenario === "stricter release floor") expect(rows.get("Timing condition")).toBe("Release floor");
      }
    },
  );
});

function valuesAt(value: unknown, path: string): { value: unknown; index: number }[] {
  let entries: { value: unknown; index: number }[] = [{ value, index: 0 }];
  const segments = path.split(".");
  for (const [i, segment] of segments.entries()) {
    const name = segment.replace(/\[\]$/, "");
    entries = entries.flatMap(({ value, index }) => {
      if (value === null || typeof value !== "object" || Array.isArray(value) || !Object.hasOwn(value, name)) return [];
      const next = (value as Record<string, unknown>)[name];
      return segment.endsWith("[]") && i < segments.length - 1 && Array.isArray(next)
        ? next.map((item, j) => ({ value: item, index: j + 1 }))
        : [{ value: next, index }];
    });
  }
  return entries;
}

function tableFor(kind: (typeof AUTHORITY_KINDS)[number], body: Record<string, unknown>) {
  const table = WARRANT_DATA.kinds[kind];
  if (!table) throw new Error(`No table for ${kind}`);
  return table.variant?.cases[String(body[table.variant.by])] ?? table;
}

// Populate optional display paths that no end-to-end fixture happens to carry. These inputs exercise the page's
// field renderer in isolation. The real form tests establish that the actual drafted bytes sign and fold.
it("renders each remaining defined table path in the signer", () => {
  const covered = new Set<string>();
  for (const c of V2_CASES) {
    const body = JSON.parse(c.text);
    for (const spec of tableFor(c.kind, body).fields) {
      if (valuesAt(body, spec.path).length > 0) covered.add(`${c.kind}:${spec.path}`);
    }
  }
  // Both values are also checked, in their real shape, by the 32 and 84-row removal tests.
  covered.add("install.decommission:stack_targets");
  covered.add("install.decommission:stack_digest");
  covered.add("install.params:deployment_intent");
  covered.add("install.params:deployment_intents");
  covered.add("install.params:deployment_intents_sha256");
  // The two-stack limit test renders these rows through the full signer.
  covered.add("defend.disable:local_deployment");
  covered.add("policy.change:stack_deployment.v");
  covered.add("policy.change:stack_deployment.apply");
  covered.add("policy.change:stack_deployment.expiry");

  // The carried-choice test renders a complete, valid Defend choice at this path.
  covered.add("genesis:defend");
  for (const path of ["channels", "model", "clusters"]) covered.add(`genesis:${path}`);
  for (const path of ["deploy_assumers", "path_targets", "path_access", "alarm_targets", "network", "concurrency"])
    covered.add(`genesis:defend_deployment.facts.${path}`);
  covered.add("genesis:defend_deployment.sha256");
  // The two-stack limit test renders these rows through the full signer.
  covered.add("defend.disable:local_deployment");
  covered.add("policy.change:stack_deployment.v");
  covered.add("policy.change:stack_deployment.apply");
  covered.add("policy.change:stack_deployment.expiry");
  covered.add("genesis:assurance");
  covered.add("genesis:policy");

  const samples: Partial<Record<FieldSpec["as"], Json>> = {
    text: "Shown value",
    token: "sample",
    hex: "a".repeat(64),
    id: "example-id",
    role_arn: "arn:aws:iam::111111111111:role/Approver+Test",
    cluster_arn: "arn:aws:eks:eu-west-1:111111111111:cluster/example",
    time_zone: "Etc/GMT+5",
    int: 1,
    date: "2026-03-01T10:00:00Z",
    instant: "2026-03-01T10:00:00Z",
    bool: true,
    b64: "YQ",
    alg: -7,
    aaguid: "00000000-0000-0000-0000-000000000000",
    keeper: K1,
    account: "111111111111",
    json: { example: true },
    map: { example: true },
    licence: "WDL1.YQ.YQ",
    host: "warden.example.com",
    origin: "https://warden.example.com",
    bucket: "warden-example",
    setup: "A".repeat(24),
    policykey: WARRANT_DATA.policy_keys[0] ?? "recon.enabled",
  };
  const probes = [];
  for (const kind of AUTHORITY_KINDS) {
    const table = WARRANT_DATA.kinds[kind];
    if (!table) throw new Error(`Missing table for ${kind}`);
    for (const variant of [table, ...Object.values(table.variant?.cases ?? {})]) {
      for (const field of variant.fields) {
        const path = `${kind}:${field.path}`;
        if (covered.has(path)) continue;
        const identity = { arn: "arn:aws:iam::123456789012:role/FirstRole", unique_id: "AROA1234567890123456" };
        const sample =
          field.path === "member_deployment"
            ? { release_sha256: "a".repeat(64), apply: "b".repeat(64), expiry: null }
            : path === "defend.settings:breakglass" || path === "defend.settings:deploy_assumers"
              ? [identity]
              : field.as === "enum"
                ? Object.keys(field.words ?? {})[0]
                : samples[field.as];
        if (sample === undefined) throw new Error(`No display sample for ${path} (${field.as})`);
        const nested = field.path.split(".").reduceRight<Json>((value, segment) => {
          const list = segment.endsWith("[]");
          return { [segment.replace(/\[\]$/, "")]: list ? [value] : value };
        }, sample);
        const fields = nested as Record<string, Json>;
        if (path === "policy.change:member_deployment") {
          fields.change = { key: "scope.accounts", op: "set", value: { mode: "all", accounts: [] } };
        }
        probes.push({ kind, path, field, body: bodyText(kind, fields) });
        covered.add(path);
      }
    }
  }
  const result: { path: string; labels?: string[]; error?: string }[] = [];
  const root = { getAttribute: () => "" };
  const context = createContext({
    probes,
    result,
    document: { getElementById: () => root },
    addEventListener: () => undefined,
  });
  const entry = "  var req;\n  try { req = readLink(); }";
  const harness = SIGNER_V2_JS.replace(
    entry,
    `  for (var probe of probes) {
    var fields = [probe.field];
    if (probe.path === 'policy.change:member_deployment') {
      fields = fields.concat([
        { path: 'change.key', label: 'Key', as: 'token' },
        { path: 'change.op', label: 'Operation', as: 'token' },
        { path: 'change.value', label: 'Value', as: 'json' }
      ]);
    }
    DATA.kinds[probe.kind] = { sentence: 'Review.', fields: fields };
    try {
      var read = part(probe.body, null, 0, false, null);
      result.push({ path: probe.path, labels: read.part.rows.map(function (row) { return row.label; }) });
    } catch (e) { result.push({ path: probe.path, error: e.code || String(e) }); }
  }
  return;
${entry}`,
  );
  runInContext(harness, context, { timeout: 2000 });
  expect(result).toHaveLength(probes.length);
  for (const [i, output] of result.entries()) {
    const field = probes[i]?.field;
    if (!field) throw new Error(`Missing display probe ${output.path}`);
    const label = field.label.replace("{n}", "1");
    expect(
      output.labels?.some((shown) => shown === label || shown.startsWith(`${label}: `)),
      `${output.path}: ${output.error ?? "no field row"}`,
    ).toBe(true);
  }
});

function kernelEmptyRefusal(c: (typeof V2_CASES)[number], body: Record<string, Json>, path: string): string {
  if (path === "link" || path.startsWith("link.")) {
    const result = readBody(canon(body));
    return result.ok ? "accepted" : result.reason;
  }
  if (path === "effect" || path === "effect.basis") return readEffect(body.effect).ok ? "accepted" : "bad_effect";
  if (c.kind === "genesis" && path.startsWith("keeper")) {
    const result = foundRoster(
      {
        seq: 0,
        lm: fromLastModified(Date.parse(String(body.created))),
        body_c14n: canon(body),
        signer: null,
      },
      { party: { rp_id: V2_HOST, origin: `https://${V2_HOST}` }, models: [], enrol_min: "synced" },
    );
    return result.ok ? "accepted" : result.reason;
  }
  if (c.kind === "genesis") {
    const result = readGenesis(canon(body));
    return result.ok ? "accepted" : result.reason;
  }
  if (c.kind === "regenesis") return readRegenesis(canon(body)) === null ? "bad_body" : "accepted";
  const created = Date.parse(String(body.created));
  const ledger = new Ledger();
  ledger.t = created - DAY;
  const key = newKey(K1);
  ledger.genesis([key]);
  const fields = Object.fromEntries(
    Object.entries(body).filter(([name]) => !(HEADER_FIELDS as readonly string[]).includes(name)),
  );
  const record = ledger.put(c.kind, key.keeper, fields, {
    lm: created + MIN,
    created,
    link: c.facts.class !== "special" && linkKindFor(c.kind, c.facts.class) === "anchor" ? "anchor" : "prev",
    key: c.kind === "keeper.accept" ? null : key,
    ...(["credential.add", "keeper.accept"].includes(c.kind) ? { ceremonies: [ceremonyFor(key, "a".repeat(43))] } : {}),
  });
  return run(ledger).refused.find((r) => r.body_sha256 === record.body_sha256)?.reason ?? "accepted";
}

describe("compressed (version 3) signer links", () => {
  const Z = "This link is empty or incomplete. Open the change in the console and choose Review and sign again.";
  const zFields = (body: string, kind: string, over: Record<string, unknown> = {}): Record<string, unknown> => ({
    v: 3,
    kind,
    bodyz: deflateRawSync(Buffer.from(body, "utf8"), { level: 9 }).toString("base64url"),
    body_sha256: v2Sha(body),
    facts: facts("root", { quorum: 2, lock_row: "root" }),
    credentials: KEEPER_CRED,
    return: `/authority/${kind}/decide`,
    intent: INTENT,
    ...over,
  });
  const openZ = (fields: Record<string, unknown>) =>
    openPage(v2Page("warrant"), {
      hash: v2Link(fields),
      hostname: V2_HOST,
      now: draftedAt(INVITE),
      get: credentialsOfDevices([keeperKey]),
    });

  it("inflates, shows the same sheet as the plain form, and signs the exact body", async () => {
    const plain = v2Open(
      "warrant",
      {
        body: INVITE,
        facts: facts("root", { quorum: 2, lock_row: "root" }),
        credentials: KEEPER_CRED,
        return: "/authority/keeper.invite/decide",
        intent: INTENT,
      },
      { get: credentialsOfDevices([keeperKey]) },
    );
    await rendered(plain);
    const tab = openZ(zFields(INVITE, "keeper.invite"));
    await rendered(tab);
    expect(tab.sections()).toEqual(plain.sections());
    const button = tab.button("Sign with your passkey");
    expect(button).toBeDefined();
    button?.click();
    await tab.until("the signed record", () => tab.document.submissions.length > 0);
    expect(JSON.parse(tab.document.submissions[0]?.fields.record ?? "").body_c14n).toBe(INVITE);
  });

  it.each(["none", "no-raw"] as const)(
    "says the browser is the problem, not the link, when it cannot inflate one (%s)",
    async (inflate) => {
      const hash = v2Link(zFields(INVITE, "keeper.invite"));
      const tab = openPage(v2Page("warrant"), { hash, hostname: V2_HOST, inflate });
      await rendered(tab);
      expect(tab.lede.textContent).toBe("This browser cannot open this link. Update it or use another browser.");
      expect(tab.lede.className).toBe("flash error");
      expect(tab.root.textContent).not.toMatch(/incomplete|choose Review and sign again/);
      expect(tab.root.all("a").map((a) => a.textContent)).toEqual(["Back to the console"]);
      expect(tab.button("Sign with your passkey")).toBeUndefined();
    },
  );

  it("refuses a bomb past the kind's envelope cap, a trailing byte, an early end, and a wrong digest, with one word", async () => {
    // A bomb whose inflated bytes are shaped like its kind's body, so only the cap can refuse it.
    const bomb = JSON.stringify({ kind: "keeper.invite", pad: "x".repeat(100_000) });
    const genesisBomb = JSON.stringify({ kind: "genesis", pad: "x".repeat(300_000) });
    const cases: [string, Record<string, unknown>][] = [
      ["bomb past the 64 KiB cap", zFields(bomb, "keeper.invite")],
      ["bomb past the genesis cap", zFields(genesisBomb, "genesis")],
      [
        "trailing byte",
        zFields(INVITE, "keeper.invite", {
          bodyz: Buffer.concat([deflateRawSync(Buffer.from(INVITE, "utf8")), Buffer.from("junk")]).toString(
            "base64url",
          ),
        }),
      ],
      [
        "early end",
        zFields(INVITE, "keeper.invite", {
          bodyz: deflateRawSync(Buffer.from(INVITE, "utf8")).subarray(0, 8).toString("base64url"),
        }),
      ],
      ["wrong digest", zFields(INVITE, "keeper.invite", { body_sha256: v2Sha("another body") })],
      ["kind mismatch", zFields(INVITE, "keeper.remove")],
      [
        "not deflate",
        zFields(INVITE, "keeper.invite", { bodyz: Buffer.from("plain bytes, not deflate").toString("base64url") }),
      ],
    ];
    for (const [name, fields] of cases) {
      const tab = openZ(fields);
      await rendered(tab);
      expect(tab.lede.textContent, name).toBe(Z);
      expect(tab.button("Sign with your passkey"), name).toBeUndefined();
      expect(tab.gets, name).toHaveLength(0);
    }
  });
});

describe("unknown empty fields and the kernel", () => {
  it.each(V2_CASES.map((c) => [c.name, c] as const))(
    "checks top-level and structured nested fields of %s",
    async (_name, c) => {
      const original = JSON.parse(c.text) as Record<string, Json>;
      const table = tableFor(c.kind, original);
      const parents = new Set(
        table.fields.flatMap(({ path }) => {
          const segments = path.split(".");
          return segments.slice(0, -1).map((_, i) => segments.slice(0, i + 1).join("."));
        }),
      );
      for (const extra of [{}, []] as const) {
        for (const path of ["", "link", "link.anchor", "link.prev", ...parents]) {
          const probe = JSON.parse(c.text) as Record<string, Json>;
          const nodes = path === "" ? [{ value: probe }] : valuesAt(probe, `${path}.__probe__`);
          // A terminal array segment resolves to the array itself. Its objects are the signed nested rows.
          const targets =
            path === ""
              ? nodes.map((x) => x.value)
              : valuesAt(probe, path).flatMap(({ value }) => (Array.isArray(value) ? value : [value]));
          for (const target of targets) {
            if (target === null || typeof target !== "object" || Array.isArray(target)) continue;
            const copy = structuredClone(probe);
            const targetList =
              path === ""
                ? [copy]
                : valuesAt(copy, path).flatMap(({ value }) => (Array.isArray(value) ? value : [value]));
            const index = targets.indexOf(target);
            Object.defineProperty(targetList[index], "unknown_empty", { enumerable: true, value: extra });
            const msg = `${c.kind}:${path || "<root>"}`;
            const refusal = kernelEmptyRefusal(c, copy, path);
            expect(refusal, msg).toMatch(/^bad_(body|genesis|change|effect|claim|quorum)$/);
            const tab = v2Open("warrant", {
              body: canon(copy),
              facts: c.facts,
              credentials: KEEPER_CRED,
              ...statementOf(c),
            });
            await rendered(tab);
            expect(tab.lede.textContent, msg).toContain(path.startsWith("link") ? "link" : "unknown_empty");
            expect(tab.button("Sign with your passkey"), msg).toBeUndefined();
          }
        }
      }
    },
  );
});

describe("the draft route catalogue", () => {
  const kinds = AUTHORITY_KINDS.filter((kind) => {
    const route = DRAFT_ROUTE_KINDS[kind].route;
    return route === "form" || route === "page_fields";
  });
  const cases = V2_CASES.filter((c) => kinds.includes(c.kind));

  it("has a draft witness for every routable kind", () => {
    expect(new Set(cases.map((c) => c.kind))).toEqual(new Set(kinds));
  });

  it("runs every console draft kind through its normal draft builder and the browser signer", async () => {
    const proof = cases.find((c) => c.kind === "proof.seal");
    if (proof === undefined) throw new Error("missing proof seal draft witness");
    const header = JSON.parse(proof.text);
    const ledger = new Ledger(header.hub_account_id, header.instance_id);
    // The governance drafts validate their subjects against the roster at each step of enrolment.
    ledger.t = Date.parse(CREATED) - 3 * DAY;
    const founder = newKey(K1);
    const spare = newKey(K1);
    const fingerprint = (key: Key) => hex(Buffer.from(key.spki, "base64url"));
    ledger.genesis([founder, spare]);
    const state = run(ledger);
    const invitation = invite(ledger, founder, KEEPER_B, "Bea Example");
    ledger.wait(DAY);
    const invited = run(ledger);
    const offer = invited.roster.invites.find((i) => i.body_sha256 === invitation.body_sha256);
    if (!offer) throw new Error("missing invitation");
    const other = newKey(KEEPER_B);
    const keys = [other, newKey(KEEPER_B)];
    const accepted = ledger.enrolling("keeper.accept", KEEPER_B, Ledger.ref(invitation), keys);
    const pending = run(ledger);
    const confirmation = { ...Ledger.ref(accepted), spki_sha256: keys.map(fingerprint) };
    ledger.put("keeper.confirm", K1, confirmation, { key: founder });
    ledger.wait(DAY);
    const confirmed = run(ledger);
    expect(confirmed.refused).toEqual([]);
    expect(confirmed.roster.keepers.find((k) => k.keeper_id === KEEPER_B)?.state).toBe("confirmed");
    for (const c of cases) {
      const record = JSON.parse(c.text);
      const now = new Date(record.created);
      if (c.kind === "keeper.accept") {
        const drafted = draftKeeperAccept(invited, offer, invitation.body_c14n, record.note, now);
        if (!drafted.ok) throw new Error(`${c.name}: ${drafted.refusal}`);
        const url = new URL(acceptEnrolLink(V2_HOST, drafted.draft, INTENT, []));
        const tab = openPage(v2Page("enrol"), { hash: url.hash.slice(1), hostname: V2_HOST, now: now.getTime() });
        await rendered(tab);
        expect(tab.lede.className, `${c.name}: ${tab.lede.textContent}`).not.toContain("error");
        expect(tab.button("Make a passkey"), c.name).toBeDefined();
        continue;
      }
      const enrolling = c.kind === "credential.add";
      const fields = Object.fromEntries(
        Object.entries(record).filter(
          ([field]) => !(HEADER_FIELDS as readonly string[]).includes(field) && (!enrolling || field !== "credential"),
        ),
      );
      let roster = state;
      switch (c.kind) {
        case "keeper.confirm":
          roster = pending;
          Object.assign(fields, confirmation);
          break;
        case "credential.revoke":
          fields.credential_id = spare.credential_id;
          fields.spki_sha256 = fingerprint(spare);
          break;
        case "credential.freeze":
          fields.credential_id = other.credential_id;
          roster = confirmed;
          break;
        case "keeper.remove":
        case "quorum.set":
          roster = confirmed;
          break;
      }
      const drafted = draftAuthority(
        roster,
        {
          kind: c.kind,
          cls: c.facts.class,
          fields: canon(fields),
          note: record.note,
          actor: K1,
          ...(c.facts.before === undefined ? {} : { before: c.facts.before }),
        },
        now,
      );
      if (!drafted.ok) throw new Error(`${c.name}: ${drafted.refusal}`);
      const proof =
        c.statement === undefined || c.proofRecords === undefined
          ? undefined
          : { statement: c.statement, proofRecords: c.proofRecords };
      const url = new URL(
        enrolling
          ? enrolLink(V2_HOST, drafted.draft, INTENT, [])
          : signLink(V2_HOST, drafted.draft, null, undefined, undefined, proof),
      );
      const tab = openPage(v2Page(enrolling ? "enrol" : "warrant"), {
        hash: url.hash.slice(1),
        hostname: V2_HOST,
        now: now.getTime(),
      });
      await rendered(tab);
      expect(tab.lede.className, `${c.name}: ${tab.lede.textContent}`).not.toContain("error");
      expect(tab.button(enrolling ? "Make a passkey" : "Sign with your passkey"), c.name).toBeDefined();
    }
  });
});

it.each([
  { hashes: "all" },
  ...[MAX_EMBERS_PER_RECORD, MAX_EMBERS_PER_RECORD + 1].map((length) => ({
    hashes: Array.from({ length }, (_, i) => i.toString(16).padStart(64, "0")),
  })),
  { hashes: [] },
  { hashes: ["short"] },
  { hashes: ["a".repeat(64), "a".repeat(64)] },
])("shows the Decoy exception list only when the kernel admits it", async ({ hashes }) => {
  const sample = V2_CASES.find((candidate) => candidate.kind === "ember.except");
  if (!sample) throw new Error("missing Decoy exception fixture");
  const body = { ...JSON.parse(sample.text), h: hashes };
  const now = Date.parse(body.created);
  const text = canon(body);
  const accepted = readEmberExcept(body, now) !== null;
  const tab = v2Open("warrant", { body: text, facts: sample.facts, credentials: KEEPER_CRED }, { now });
  await rendered(tab);
  expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
  if (accepted) {
    expect(tab.sections()[0]?.rows).toContainEqual(["Decoys (hash), or all", canon(hashes)]);
    if (Array.isArray(hashes))
      expect(tab.sections()[0]?.rows).toContainEqual([
        "Decoys (hash), or all · Size",
        `${hashes.length} of ${MAX_EMBERS_PER_RECORD} hashes`,
      ]);
  } else expect(tab.lede.textContent).toContain("(h)");
});

it.each(
  [
    ["run"],
    ["alarm", "letter"],
    [],
    ["other"],
    ["run", "run"],
    "run",
    CHANNEL_EVENTS,
    [...CHANNEL_EVENTS, "other"],
  ].map((events) => ({ events })),
)("only offers signing for channel events the kernel accepts: $events", async ({ events }) => {
  const sample = V2_CASES.find((candidate) => candidate.kind === "witness.channels");
  if (!sample) throw new Error("missing alert channel fixture");
  const body = JSON.parse(sample.text);
  body.channels[0].events = events;
  const text = canon(body);
  const accepted = readChannel(body.channels[0]) !== null;
  expect(describeWarrant(text, sample.facts).ok).toBe(accepted);
  const tab = v2Open("warrant", { body: text, facts: sample.facts, credentials: KEEPER_CRED });
  await rendered(tab);
  expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
  if (accepted) expect(tab.sections()[0]?.rows).toContainEqual(["Channel 1: events", canon(events)]);
  else expect(tab.lede.textContent).toContain("channels[].events");
});

it.each(["one value", "a".repeat(129), "", "valid_token", true, 42])(
  "accepts class fact %j exactly when the kernel admits it",
  async (value) => {
    const sample = V2_CASES.find((candidate) => candidate.kind === "accept_class");
    if (!sample) throw new Error("missing class pass fixture");
    const body = JSON.parse(sample.text);
    body.class.facts = { check: value };
    const text = canon(body);
    const now = Date.parse(body.created);
    const accepted = readAcceptClass(body, now) !== null;
    expect(describeWarrant(text, sample.facts).ok).toBe(accepted);
    const tab = v2Open("warrant", { body: text, facts: sample.facts, credentials: KEEPER_CRED }, { now });
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
    if (accepted) expect(tab.sections()[0]?.rows).toContainEqual(["Fact: check", String(value)]);
    else expect(tab.lede.textContent).toContain("class.facts");
  },
);

it.each([8192, 8193])("matches the custom rule reader at %i body bytes", async (bytes) => {
  const rule = `{"lang":"wdc1","note":"${"x".repeat(bytes - '{"lang":"wdc1","note":""}'.length)}"}`;
  const change = {
    key: "rules.custom",
    op: "set",
    subject: "CR-001",
    value: {
      version: 1,
      status: "shadow",
      severity: "low",
      body: rule,
      body_sha256: sha256Hex(rule),
      preview_sha256: "a".repeat(64),
    },
  };
  const text = bodyText("policy.change", {
    change,
    effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
    reason: "Review.",
  });
  const reviewFacts = facts("loud");
  const accepted = readChange(change).ok;
  expect(accepted).toBe(bytes === 8192);
  const tab = v2Open(
    "warrant",
    { body: text, facts: reviewFacts, credentials: KEEPER_CRED },
    { now: Date.parse(JSON.parse(text).created) },
  );
  await rendered(tab);
  expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
  if (accepted) expect(tab.sections()[0]?.rows).toContainEqual(["Rule body size", "8,192 of 8,192 bytes"]);
});

it.each(["defend.enable", "defend.disable", "policy.change"] as const)(
  "matches the member deployment hash boundary for %s",
  async (kind) => {
    const sample = V2_CASES.find((candidate) => candidate.kind === kind);
    if (!sample) throw new Error(`missing ${kind} fixture`);
    const slots = kind === "policy.change" ? ["release_sha256", "apply", "expiry"] : ["release_sha256", "apply"];
    for (const slot of slots) {
      for (const length of [64, 65]) {
        const body = JSON.parse(sample.text);
        if (kind === "policy.change") {
          body.change = { key: "scope.accounts", op: "set", value: { mode: "all", accounts: [] } };
          body.expires = "2026-10-04T12:00:00Z";
        }
        body.member_deployment = {
          release_sha256: "a".repeat(64),
          apply: "b".repeat(64),
          expiry: null,
          [slot]: "c".repeat(length),
        };
        const accepted = validMemberDeploymentField(kind, body);
        expect(accepted, slot).toBe(length === 64);
        const text = canon(body);
        expect(describeWarrant(text, sample.facts).ok, slot).toBe(accepted);
        const tab = v2Open("warrant", { body: text, facts: sample.facts, credentials: KEEPER_CRED });
        await rendered(tab);
        expect(tab.button("Sign with your passkey") !== undefined, slot).toBe(accepted);
        if (accepted) {
          expect(tab.sections()[0]?.rows).toContainEqual([
            "Reviewed member deployment commitments",
            canon(body.member_deployment),
          ]);
          expect(tab.sections()[0]?.rows).toContainEqual([
            "Reviewed member deployment commitments · Size",
            "64 hexadecimal characters per hash",
          ]);
        }
      }
    }
  },
);

it.each([
  { path: "local_deployment", kind: "defend.disable", label: "Reviewed local stacks to turn off" },
  { path: "apply", kind: "policy.change", label: "Stack changes on approval" },
  { path: "expiry", kind: "policy.change", label: "Stack changes at expiry" },
] as const)("matches the two-stack limit for $path", async ({ path, kind, label }) => {
  const sample = V2_CASES.find((candidate) => candidate.kind === kind);
  if (!sample) throw new Error(`missing ${kind} fixture`);
  const tuple = {
    v: 2,
    release_sha256: "a".repeat(64),
    target: { kind: "stack", name: "wardensec-cluster" },
    parameters: { DefendEnabled: "no" },
  };
  for (const length of [2, 3]) {
    const body = JSON.parse(sample.text);
    const tuples = Array.from({ length }, () => tuple);
    let accepted: boolean;
    if (path === "local_deployment") {
      body.local_deployment = tuples;
      accepted = validDefendStandDown(tuples);
    } else {
      body.change = { key: "scope.regions", op: "set", value: { mode: "all", regions: [] } };
      body.expires = "2026-10-04T12:00:00Z";
      body.stack_deployment = { v: 1, apply: [tuple], expiry: null, [path]: tuples };
      accepted = validStackPolicyDeployment(body);
    }
    expect(accepted).toBe(length === 2);
    const text = canon(body);
    expect(describeWarrant(text, sample.facts).ok).toBe(accepted);
    const tab = v2Open("warrant", { body: text, facts: sample.facts, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
    if (accepted) {
      expect(tab.sections()[0]?.rows).toContainEqual([label, canon(tuples)]);
      if (path !== "local_deployment") expect(tab.sections()[0]?.rows).toContainEqual(["Stack deployment format", "1"]);
      expect(tab.sections()[0]?.rows).toContainEqual([`${label} · Size`, "2 of 2 stack changes"]);
    }
  }
});

it.each(["from", "trust_paths"] as const)("matches the release reader at the %s boundary", async (path) => {
  const sample = V2_CASES.find(
    (candidate) => candidate.kind === "release.adopt" && candidate.name.includes("distribution"),
  );
  if (!sample) throw new Error("missing distribution adoption fixture");
  for (const extra of [0, 1]) {
    const body = JSON.parse(sample.text);
    if (path === "from") {
      body.from.version = `1234.1234.123456-${"x".repeat(32 + extra)}`;
    } else if (extra > 0) {
      body.trust_paths["extra.json"] = "e".repeat(64);
    }
    const accepted = readAdoptBody(body) !== null;
    expect(accepted).toBe(extra === 0);
    const text = canon(body);
    expect(describeWarrant(text, sample.facts).ok).toBe(accepted);
    const tab = v2Open("warrant", { body: text, facts: sample.facts, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
    if (accepted) {
      expect(tab.sections()[0]?.rows).toContainEqual(
        path === "from"
          ? ["Replaces · Version size", "49 of 49 characters"]
          : ["Trust-path files (hashes) · Size", `${TRUST_PATH_FILES.length} of ${TRUST_PATH_FILES.length} entries`],
      );
    }
  }
});

it.each(["defend.enable:hold", "defend.enable:settings", "genesis:defend"] as const)(
  "matches the carried Defend choice reader for %s",
  async (path) => {
    const sample = V2_CASES.find((candidate) => candidate.kind === "defend.enable");
    if (!sample) throw new Error("missing Defend activation fixture");
    for (const extra of [0, 1]) {
      const body = JSON.parse(sample.text);
      if (path === "defend.enable:settings") {
        body.settings = { limits: { note: "x".repeat(MAX_SETTING_BYTES - '{"note":""}'.length + extra) } };
      } else {
        const accounts = Array.from({ length: MAX_SCOPE + extra }, (_, i) => String(i + 1).padStart(12, "0"));
        body.scope = { accounts, clusters: [] };
        body.hold = accounts.map((account_id) => ({ account_id, mode: "account" }));
      }
      const choice = Object.fromEntries(DEFEND_ENABLE_FIELDS.map((field) => [field, body[field]]));
      const accepted = readDefendChoice(choice) !== null;
      expect(accepted).toBe(extra === 0);
      if (path === "genesis:defend") {
        const pre = JSON.parse(GENESIS);
        delete pre.keeper.credentials;
        pre.defend = choice;
        const text = canon(pre);
        const reviewFacts = facts("special");
        expect(describeWarrant(text, reviewFacts, { enrolling: true }).ok).toBe(accepted);
        const tab = v2Open("enrol", { body: text, facts: reviewFacts });
        await rendered(tab);
        expect(tab.button("Make a passkey and sign") !== undefined, tab.lede.textContent).toBe(accepted);
        if (accepted)
          expect(rowsAnywhere(tab)).toContainEqual(["Defend, turned on now · Hold modes", "64 of 64 accounts"]);
      } else {
        const text = canon(body);
        expect(describeWarrant(text, sample.facts).ok).toBe(accepted);
        const tab = v2Open("warrant", { body: text, facts: sample.facts, credentials: KEEPER_CRED });
        await rendered(tab);
        expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
        if (accepted)
          expect(rowsAnywhere(tab)).toContainEqual(
            path.endsWith(":hold")
              ? ["Hold mode per account · Hold modes", "64 of 64 accounts"]
              : ["Limits · Size", "16,000 of 16,000 UTF-16 code units"],
          );
      }
    }
  },
);

it.each([
  {
    name: "deploy_assumers",
    limit: MAX_DEPLOY_ASSUMERS,
    label: "Roles that may use the deployment role",
    unit: "identities",
  },
  { name: "path_targets", limit: 2048, label: "Measured deployment targets", unit: "targets" },
  {
    name: "path_access",
    limit: 2048,
    label: "Deployment path access (account root always has access)",
    unit: "access entries",
  },
  { name: "alarm_targets", limit: 32, label: "Alarm destinations", unit: "destinations" },
  { name: "network", limit: 32, label: "Network deployment facts", unit: "network facts" },
] as const)("matches the paired deployment boundary for $name", async ({ name, limit, label, unit }) => {
  const seq = (i: number) => String(i).padStart(16, "0");
  const target = "arn:aws:x::111122223333:t";
  const values = {
    deploy_assumers: (i: number) => ({
      arn: `arn:aws:iam::111122223333:role/role${seq(i)}`,
      unique_id: `AROA${seq(i)}`,
    }),
    path_targets: (i: number) => `${target}${seq(i)}`,
    path_access: (i: number) =>
      `arn:aws:iam::111122223333:role/${Math.floor(i / 62).toString(36)} AROAX ${target} ${"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"[i % 62]}`,
    alarm_targets: (i: number) => `destination-${i}`,
    network: (i: number) => `network-${i}`,
  };
  for (const count of [limit, limit + 1]) {
    const body = JSON.parse(GENESIS);
    delete body.keeper.credentials;
    body.setup = { commitment: "c".repeat(64) };
    const deploymentFacts = {
      deploy_assumers: [],
      path_targets: [target],
      path_access: [],
      alarm_targets: [],
      network: ["VpcId: vpc-demo"],
      concurrency: "shared",
      [name]: Array.from({ length: count }, (_, i) => values[name](i)),
    };
    if (name === "path_access") deploymentFacts.path_access.sort();
    body.defend = {
      classes: ["identity"],
      scope: { accounts: ["111122223333"], clusters: [] },
      hold: [{ account_id: "111122223333", mode: "account" }],
      release_keyset_sha256: "a".repeat(64),
      settings: { deploy_assumers: deploymentFacts.deploy_assumers },
    };
    body.defend_deployment = { facts: deploymentFacts, sha256: sha256Hex(canon(deploymentFacts)) };
    const accepted = readGenesisDeployment(body.defend_deployment) !== null;
    expect(accepted).toBe(count === limit);
    const text = canon(body);
    const reviewFacts = facts("special");
    expect(describeWarrant(text, reviewFacts, { enrolling: true }).ok).toBe(accepted);
    const tab = v2Open("enrol", { body: text, facts: reviewFacts });
    await rendered(tab);
    expect(tab.button("Make a passkey") !== undefined, tab.lede.textContent).toBe(accepted);
    if (accepted) {
      const number = limit.toLocaleString("en-US");
      expect(rowsAnywhere(tab)).toContainEqual([`${label} · Size`, `${number} of ${number} ${unit}`]);
    }
  }
});

it.each(["single", "paired"] as const)("checks the install %s deployment intent byte source", async (mode) => {
  const sample = V2_CASES.find(
    (candidate) => candidate.kind === "install.params" && candidate.name.includes("OwnerEmail"),
  );
  if (!sample) throw new Error("missing parameter change fixture");
  for (const size of [16_384, 16_385]) {
    const body = JSON.parse(sample.text);
    function intent(name: string) {
      const base = {
        v: 2,
        release_sha256: body.release_sha256,
        target: { kind: "stack", name },
        parameters: { ReconEnabled: "yes", Config: "" },
      };
      base.parameters.Config = "x".repeat(size - canon(base).length);
      return base;
    }
    const intents =
      mode === "single" ? [intent("wardensec-hub")] : [intent("wardensec-hub"), intent("wardensec-hub-global")];
    if (mode === "single") body.deployment_intent = intents[0];
    else {
      body.deployment_intents = intents;
      body.changes = [
        {
          stack: "hub",
          name: "ReconEnabled",
          before_sha256: sha256Hex("no"),
          after_sha256: sha256Hex("yes"),
          shown: "yes",
          effect: "widens",
        },
      ];
    }
    body.deployment_intents_sha256 = sha256Hex(canon(intents.map((value) => sha256Hex(canon(value))).sort()));
    const accepted = readInstallParams(body) !== null;
    expect(accepted).toBe(size === 16_384);
    const text = canon(body);
    const reviewFacts = facts("root", { quorum: 2, lock_row: "root" });
    expect(describeWarrant(text, reviewFacts).ok).toBe(accepted);
    const tab = v2Open("warrant", { body: text, facts: reviewFacts, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
    if (accepted) {
      const count = "16,384 of 16,384 UTF-16 code units";
      expect(rowsAnywhere(tab)).toContainEqual(
        mode === "single"
          ? ["Exact deployment plan · Size", count]
          : ["Exact deployment plans · Size", `${count} · ${count}`],
      );
    }
  }
});

it.each(["channels", "model", "clusters"] as const)("matches the genesis reader's %s bound", async (field) => {
  const base = JSON.parse(GENESIS);
  const founder = base.keeper.keeper_id;
  const clusters =
    field === "clusters"
      ? Array.from({ length: MAX_GENESIS_CLUSTERS + 1 }, (_, i) => {
          const name = `cluster-${i}`;
          return {
            account: "123456789012",
            region: "eu-central-1",
            name,
            arn: `arn:aws:eks:eu-central-1:123456789012:cluster/${name}`,
            uid: `0b0c0d0e-1111-4222-8333-${String(i).padStart(12, "0")}`,
            role_arn: "arn:aws:iam::123456789012:role/WardensecClusterReader",
            sign_key_arn: "arn:aws:kms:eu-central-1:123456789012:key/0b0c0d0e-1111-4222-8333-444455556666",
            mac_key_arn: "arn:aws:kms:eu-central-1:123456789012:key/1b0c0d0e-1111-4222-8333-444455556666",
            spki: generateKeyPairSync("ec", { namedCurve: "P-256" })
              .publicKey.export({ format: "der", type: "spki" })
              .toString("base64url"),
            max_age_minutes: 1440,
            field_policy_accept: ["a".repeat(64)],
          };
        })
      : [];
  for (const extra of [0, 1]) {
    const body = JSON.parse(GENESIS);
    if (field === "clusters") body.clusters = clusters.slice(0, MAX_GENESIS_CLUSTERS + extra);
    else if (field === "channels") {
      body.channels = Array.from({ length: 32 + extra }, (_, i) => ({
        channel_id: `C-${i.toString(16).padStart(8, "0")}`,
        role: i === 0 ? "alarm" : i === 1 ? "notice" : "report",
        kind: "email",
        fp: i.toString(16).padStart(64, "0"),
        ...(i === 1 ? { keeper_id: founder } : {}),
      }));
    } else {
      const host = [63, 63, 63, 61 + extra].map((size) => "x".repeat(size)).join(".");
      body.model = { llm_enabled: true, planner_endpoint: { kind: "host", host, model_slug: "m".repeat(128) } };
      body.egress = { hosts: [host] };
    }
    const accepted = readGenesis(canon(body)).ok;
    expect(accepted).toBe(extra === 0);
    delete body.keeper.credentials;
    const text = canon(body);
    const reviewFacts = facts("special");
    expect(describeWarrant(text, reviewFacts, { enrolling: true }).ok).toBe(accepted);
    const tab = v2Open("enrol", { body: text, facts: reviewFacts });
    await rendered(tab);
    expect(tab.button("Make a passkey and sign") !== undefined, tab.lede.textContent).toBe(accepted);
    if (accepted) {
      const expected =
        field === "clusters"
          ? ["Clusters · Size", "32 of 32 clusters"]
          : field === "channels"
            ? ["Notice channels · Size", "32 of 32 channels"]
            : ["Model · Host size", "253 of 253 characters"];
      expect(rowsAnywhere(tab)).toContainEqual(expected);
    }
  }
});

it.each(Object.entries(WARRANT_DATA.carried_policy_limits))(
  "checks the carried %s policy count",
  async (field, limit) => {
    const samples = Object.entries(WARRANT_DATA.scalar_policy).flatMap(([key, row]) => {
      if (field === "assurance" && !key.startsWith("assurance.")) return [];
      const subjects = row.subjects ?? [null];
      const values =
        row.check.kind === "int" ? [row.check.min] : row.check.kind === "bool" ? [false] : row.check.values;
      return subjects.flatMap((subject) =>
        (row.ops.includes("add") ? values : values.slice(0, 1)).map((value) => ({
          key,
          op: row.ops.includes("add") ? "add" : "set",
          value,
          ...(subject === null ? {} : { subject }),
        })),
      );
    });
    if (field === "assurance") samples.push({ key: "assurance.away_until", op: "set", value: "2026-10-08T12:00:00Z" });
    else samples.push({ key: "scan.anchor_utc", op: "set", value: "23:59" });
    expect(samples.length).toBeGreaterThan(limit);
    for (const count of [limit, limit + 1]) {
      const body = JSON.parse(GENESIS);
      body[field] = samples.slice(0, count);
      const accepted = readGenesis(canon(body)).ok;
      expect(accepted).toBe(count === limit);
      delete body.keeper.credentials;
      const text = canon(body);
      const reviewFacts = facts("special");
      expect(describeWarrant(text, reviewFacts, { enrolling: true }).ok).toBe(accepted);
      const tab = v2Open("enrol", { body: text, facts: reviewFacts });
      await rendered(tab);
      expect(tab.button("Make a passkey and sign") !== undefined, tab.lede.textContent).toBe(accepted);
      if (accepted) {
        const label = field === "assurance" ? "How approval is set up" : "Settings chosen at setup";
        expect(rowsAnywhere(tab)).toContainEqual([`${label} · Size`, `${limit} of ${limit} changes`]);
      }
    }
  },
);

const settingBoundaries = [
  ...[
    "limits",
    "protected_add",
    "protected_remove",
    "crown_jewel_accounts",
    "raise_class",
    "estate_egress",
    "wardensec_node_groups",
  ].map((path) => ({ path, max: MAX_SETTING_BYTES, at: (size: number): Json => "x".repeat(size - 2) })),
  ...[
    { path: "breakglass", max: MAX_BREAKGLASS },
    { path: "deploy_assumers", max: MAX_DEPLOY_ASSUMERS },
  ].map((row) => ({
    ...row,
    at: (size: number): Json =>
      Array.from({ length: size }, (_, index) => ({
        arn: `arn:aws:iam::123456789012:role/Role-${index}`,
        unique_id: `AROA${String(index).padStart(16, "0")}`,
      })),
  })),
];

it.each(settingBoundaries)("matches the Defend reader at the $path boundary", async ({ path, max, at }) => {
  for (const size of [max, max + 1]) {
    const fields = { [path]: at(size) };
    const body = bodyText("defend.settings", fields);
    const reviewFacts = facts("defend", { lock_row: "defend.settings" });
    const accepted = readDefendSettingsChange(fields) !== null;
    expect(accepted, `${path}: kernel admits ${size}`).toBe(size === max);
    expect(describeWarrant(body, reviewFacts).ok, `${path}: describe admits ${size}`).toBe(accepted);
    const tab = v2Open(
      "warrant",
      { body, facts: reviewFacts, credentials: KEEPER_CRED },
      {
        now: Date.parse(JSON.parse(body).created),
      },
    );
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined, `${path}: browser admits ${size}`).toBe(accepted);
  }
});

it.each([
  {
    key: "observe.endpoint",
    value: { families: [...OBS_FAMILIES], health_json: true },
    overflow: { families: [...OBS_FAMILIES, OBS_FAMILIES[0]], health_json: true },
    size: "3 of 3 families",
  },
  {
    key: "observe.labels",
    value: { scope: "account_region", rules: true, orders: true },
    overflow: { scope: "account_region", rules: true, orders: true, actors: true },
    size: "3 of 3 fields",
  },
  {
    key: "sensors.flowlogs",
    value: { on: true, regions: Array.from({ length: 64 }, (_, i) => scopeItem("regions", i)), max_gb_per_run: 500 },
    overflow: { on: true, regions: Array.from({ length: 65 }, (_, i) => scopeItem("regions", i)), max_gb_per_run: 500 },
    size: "64 of 64 regions",
  },
] as const)("matches the object bound of $key", async ({ key, value, overflow, size }) => {
  for (const candidate of [value, overflow]) {
    const change = { key, op: "set", value: JSON.parse(JSON.stringify(candidate)) };
    const accepted = readChange(change).ok;
    expect(accepted).toBe(candidate === value);
    const text = bodyText("policy.change", {
      change,
      effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
      reason: "Review.",
    });
    const reviewFacts = facts("loud");
    expect(describeWarrant(text, reviewFacts).ok).toBe(accepted);
    const tab = v2Open(
      "warrant",
      { body: text, facts: reviewFacts, credentials: KEEPER_CRED },
      {
        now: Date.parse(JSON.parse(text).created),
      },
    );
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
    if (accepted) expect(tab.sections()[0]?.rows).toContainEqual(["Value (exact) · Size", size]);
  }
});

const reviewItem = {
  arn: "arn:aws:iam::111122223333:role/Review",
  owner: "operations",
  reason: "x".repeat(200),
  reviewed: "2026-10-01",
  expires: "2026-10-31",
};
const policyTag = "x".repeat(128) + "=" + "x".repeat(256);
const objectPolicyBoundaries: readonly {
  key: string;
  subject?: string;
  at: (extra: number) => Json;
}[] = [
  { key: "rules.vendor_pack", at: (extra) => ({ serial: 1, sha256: "a".repeat(64 + extra) }) },
  {
    key: "cognito.pools",
    subject: "eu-west-1_ABCDE1",
    at: (extra) => ({ auth_flows: Array.from({ length: 16 + extra }, (_, i) => "ALLOW_" + "A".repeat(i + 1)) }),
  },
  {
    key: "revocations",
    at: (extra) => ({ kind: "access_key", id: "x".repeat(2048 + extra), revoked_at: "2026-10-04T12:00:00Z" }),
  },
  { key: "assets.classes", at: (extra) => ({ match: { tag: policyTag + "x".repeat(extra) }, class: "identity" }) },
  {
    key: "allowlists.known_external_accounts",
    at: (extra) => ({ id: "1".repeat(12), reason: "x".repeat(200 + extra), expires: "2026-10-31" }),
  },
  { key: "allowlists.weak_imds_asgs", at: (extra) => ({ asg_or_lt_tag: policyTag + "x".repeat(extra), max_count: 1 }) },
  {
    key: "allowlists.dormant_by_design",
    at: (extra) => ({ ...reviewItem, kind: "break_glass", reason: reviewItem.reason + "x".repeat(extra) }),
  },
  {
    key: "allowlists.cluster_admins",
    at: (extra) => ({ ...reviewItem, reason: reviewItem.reason + "x".repeat(extra) }),
  },
  {
    key: "observe.unit_prices",
    at: (extra) => ({ unit: "x".repeat(64 + extra), usd_micros: 10, dated: "2026-10-04" }),
  },
  {
    key: "export.targets",
    at: (extra) => ({
      id: "x-01",
      sink: "files",
      formats: ["ocsf", "asff", "csv", "jsonl", ...Array.from({ length: extra }, () => "csv")],
      content: ["findings"],
      min_severity: "low",
      text_mode: "ids_only",
    }),
  },
];

it.each(objectPolicyBoundaries)("matches the object member bound for $key", async ({ key, subject, at }) => {
  const limits = WARRANT_DATA.object_policy[key];
  if (limits === undefined) throw new Error(`missing reader specification for ${key}`);
  for (const extra of [0, 1]) {
    const change = {
      key,
      op: limits.ops.includes("add") ? "add" : "set",
      value: at(extra),
      ...(subject === undefined ? {} : { subject }),
    };
    const accepted = readChange(change).ok;
    expect(accepted).toBe(extra === 0);
    const text = bodyText("policy.change", {
      change,
      effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
      reason: "Review.",
    });
    const reviewFacts = facts("loud");
    expect(describeWarrant(text, reviewFacts).ok).toBe(accepted);
    const tab = v2Open(
      "warrant",
      { body: text, facts: reviewFacts, credentials: KEEPER_CRED },
      {
        now: Date.parse(JSON.parse(text).created),
      },
    );
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
    if (accepted) {
      const size = limits.max.toLocaleString("en-US");
      expect(tab.sections()[0]?.rows).toContainEqual(["Value (exact) · Size", `${size} of ${size} ${limits.unit}`]);
    }
  }
});

function scopeItem(field: string, index: number): string {
  if (field === "accounts") return String(index + 1).padStart(12, "0");
  if (field === "regions") return `aa-${"a".repeat(Math.floor(index / 10) + 1)}-${index % 10}`;
  return `arn:aws:eks:us-east-1:111122223333:cluster/cluster-${index}`;
}

it.each(Object.entries(WARRANT_DATA.scope_policy))(
  "matches the signed scope count bound for %s",
  async (key, limits) => {
    for (const count of [limits.count, limits.count + 1]) {
      const value = {
        mode: "only",
        [limits.field]: Array.from({ length: count }, (_, i) => scopeItem(limits.field, i)),
      };
      const change = { key, op: "set", value };
      const accepted = readChange(change).ok;
      expect(accepted).toBe(count === limits.count);
      const text = bodyText("policy.change", {
        change,
        effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
        reason: "Review.",
      });
      const reviewFacts = facts("loud");
      expect(describeWarrant(text, reviewFacts).ok).toBe(accepted);
      const tab = v2Open(
        "warrant",
        { body: text, facts: reviewFacts, credentials: KEEPER_CRED },
        {
          now: Date.parse(JSON.parse(text).created),
        },
      );
      await rendered(tab);
      expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
      if (accepted) {
        const size = count.toLocaleString("en-US");
        expect(tab.sections()[0]?.rows).toContainEqual(["Value (exact) · Size", `${size} of ${size} ${limits.field}`]);
      }
    }
  },
);

const policyTextBoundary: Readonly<Record<string, string>> = {
  "agent.standing_rules": "x".repeat(300),
  "allowlists.image_registries": "x".repeat(253),
  "allowlists.intentionally_public_buckets": "x".repeat(63),
  "assets.public_by_design": "x".repeat(2048),
  "assets.sensitive_buckets": "x".repeat(63),
  "assets.signing_apis": (() => {
    const suffix = ":execute-api:*:111122223333:aaaaaaaaaa/";
    const prefix = "arn:aws" + "-a".repeat(Math.ceil((2048 - 1024 - 7 - suffix.length) / 2));
    return prefix + suffix + "x".repeat(2048 - prefix.length - suffix.length);
  })(),
  "digest.timezone": "America/A" + "x".repeat(55),
  "guardduty.empty_region_exceptions": "111122223333:aa-" + "x".repeat(30) + "-1",
  "kubernetes.crd_groups": [63, 63, 63, 61].map((size) => "x".repeat(size)).join("."),
  "scan.anchor_utc": "23:59",
};

it.each(Object.entries(WARRANT_DATA.text_policy))("checks the text bound of %s", async (key, limits) => {
  const boundary = policyTextBoundary[key];
  if (boundary === undefined) throw new Error(`missing boundary input for ${key}`);
  expect(boundary.length).toBe(limits.max);
  for (const value of [boundary, boundary + "x"]) {
    const change = { key, op: limits.ops.includes("add") ? "add" : "set", value };
    const accepted = readChange(change).ok;
    expect(accepted).toBe(value === boundary);
    const text = bodyText("policy.change", {
      change,
      effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
      reason: "Review.",
    });
    const reviewFacts = facts("loud");
    expect(describeWarrant(text, reviewFacts).ok).toBe(accepted);
    const tab = v2Open(
      "warrant",
      { body: text, facts: reviewFacts, credentials: KEEPER_CRED },
      {
        now: Date.parse(JSON.parse(text).created),
      },
    );
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
    if (accepted) {
      const size = limits.max.toLocaleString("en-US");
      expect(tab.sections()[0]?.rows).toContainEqual(["Value (exact) · Size", `${size} of ${size} UTF-16 code units`]);
    }
  }
});

function emberPolicyValue(hashes: readonly string[]): Json {
  return {
    salt: "a".repeat(64),
    count: hashes.length,
    embers: hashes.map((h) => ({ kind: "access_key", type_label: "IAM access key", h })),
  };
}

const maxDeployerPrincipal = "arn:" + "a".repeat(1016) + "::::" + "x".repeat(1024);
const maxCidr = new Array<string>(8).fill("ffff").join(":") + "/128";

const marketplaceEndpoint = "arn:aws:sagemaker:us-east-1:123456789012:endpoint/customer-model";
const marketplaceGrant: Grant = {
  action: "bedrock:InvokeModel",
  resources: ["arn:aws:bedrock:us-east-1:123456789012:marketplace/model-endpoint/all-access"],
  profileArn: null,
  requestedRegion: null,
  scope: "signed-wide",
};
const modelChoice = {
  v: 1,
  ref: { installId: "a2b3c4d5", accountId: "123456789012", generation: "a".repeat(64), lane: "lead" },
  before: "b".repeat(64),
  target: {
    kind: "marketplace",
    invokeId: marketplaceEndpoint,
    directArn: marketplaceEndpoint,
    sourceRegion: "us-east-1",
    backingModelArn: null,
    maker: "customer-model",
    geography: { kind: "fixed", regions: ["us-east-1"] },
    grants: [marketplaceGrant],
    caps: {
      maxIn: 256,
      maxOut: 64,
      dayIn: 1024,
      dayOut: 256,
      price: {
        mode: "strict",
        dayMicrousd: 1000,
        source: "customer-ceiling",
        rateMicrousdPerMillion: { input: 100, output: 200, cacheRead: 10, cacheWrite: 20 },
        sourceRef: "customer-rates",
      },
    },
    probe: { mode: "single-billed-attempt", maxIn: 256, maxOut: 64, timeoutMs: 15000 },
    globalConsent: false,
    wideConsentSha256: wideGrantDigest(marketplaceGrant),
  },
} as const;

const signModelChoice = (choice: Parameters<typeof modelTargetRevision>[0]) => ({
  ...choice,
  ref: { ...choice.ref, revision: modelTargetRevision(choice) },
});

const unionPolicyBoundaries = [
  {
    key: "agents.models",
    subject: "lead",
    valid: [...WARRANT_DATA.policy_model_ids].sort((a, b) => b.length - a.length)[0] ?? "off",
    rejected: "not-a-model".repeat(12),
  },
  {
    key: "agents.model_target",
    subject: "lead",
    valid: signModelChoice(modelChoice),
    rejected: signModelChoice({ ...modelChoice, target: { ...modelChoice.target, wideConsentSha256: "0".repeat(64) } }),
  },
  {
    key: "assets.embers",
    valid: emberPolicyValue(Array.from({ length: 64 }, (_, i) => i.toString(16).padStart(64, "0"))),
    rejected: emberPolicyValue(Array.from({ length: 65 }, (_, i) => i.toString(16).padStart(64, "0"))),
  },
  {
    key: "allowlists.deployer_principals",
    op: "add",
    valid: maxDeployerPrincipal,
    rejected: maxDeployerPrincipal + "x",
  },
  { key: "network.org_egress_cidrs", op: "add", valid: maxCidr, rejected: maxCidr + "0" },
  { key: "rules.status", subject: "V-999a", rejectedSubject: "V-999ab", valid: "live", rejected: "live" },
  { key: "assurance.away_until", valid: "9999-12-31T23:59:59Z", rejected: "10000-01-01T00:00:00Z" },
  { key: "intel.advisories.sbom_admin_account", valid: "1".repeat(12), rejected: "1".repeat(13) },
  {
    key: "observe.otlp",
    valid: { signals: ["metrics", "traces", "logs"], endpoint_sha256: "a".repeat(64) },
    rejected: { signals: ["metrics", "traces", "logs", "more"], endpoint_sha256: "a".repeat(64) },
  },
  {
    key: "scan.paused",
    valid: { until: "9999-12-31T23:59:59Z" },
    rejected: { until: "10000-01-01T00:00:00Z" },
  },
] as const;

it.each(unionPolicyBoundaries)("matches the reader for $key", async (row) => {
  for (const rejected of [false, true]) {
    const value = rejected ? row.rejected : row.valid;
    const subject =
      rejected && "rejectedSubject" in row ? row.rejectedSubject : "subject" in row ? row.subject : undefined;
    const change = {
      key: row.key,
      op: "op" in row ? row.op : "set",
      value,
      ...(subject === undefined ? {} : { subject }),
    };
    const accepted = readChange(change).ok;
    expect(accepted).toBe(!rejected);
    const text = bodyText("policy.change", {
      change,
      effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
      reason: "Review.",
    });
    const reviewFacts = facts("loud");
    expect(describeWarrant(text, reviewFacts).ok).toBe(accepted);
    const tab = v2Open(
      "warrant",
      { body: text, facts: reviewFacts, credentials: KEEPER_CRED },
      {
        now: Date.parse(JSON.parse(text).created),
      },
    );
    await rendered(tab);
    expect(tab.button("Sign with your passkey") !== undefined).toBe(accepted);
  }
});

it.each([null, [], "route53", { provider: "route53" }])(
  "refuses a modification of the fixed DNS provider list (%j)",
  async (value) => {
    const change = { key: "dns.providers", op: "add", value };
    expect(readChange(change).ok).toBe(false);
    const body = bodyText("policy.change", {
      change,
      effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
      reason: "Review.",
    });
    const reviewFacts = facts("loud");
    expect(describeWarrant(body, reviewFacts).ok).toBe(false);
    const tab = v2Open(
      "warrant",
      { body, facts: reviewFacts, credentials: KEEPER_CRED },
      {
        now: Date.parse(JSON.parse(body).created),
      },
    );
    await rendered(tab);
    expect(tab.button("Sign with your passkey")).toBeUndefined();
  },
);

it("checks every policy row against a reader", () => {
  const covered = [
    WARRANT_DATA.custom_rule.key,
    ...Object.keys(WARRANT_DATA.scalar_policy),
    ...Object.keys(WARRANT_DATA.text_policy),
    ...Object.keys(WARRANT_DATA.scope_policy),
    ...Object.keys(WARRANT_DATA.object_policy),
    ...WARRANT_DATA.union_policy_keys,
  ];
  expect([...covered].sort()).toEqual([...POLICY_KEYS].sort());
});

it.each(Object.keys(WARRANT_DATA.scalar_policy))(
  "checks the %s scalar using the policy reader boundary",
  async (key) => {
    const row = POLICY_KEY_TABLE[key];
    if (!row) throw new Error(`missing policy row ${key}`);
    const check = checkSpec(row.check);
    const subject = checkSpec(row.subject);
    if (check === null || (check.kind !== "int" && check.kind !== "bool" && check.kind !== "enum"))
      throw new Error(`unexpected scalar ${key}`);
    const pairs: readonly (readonly [Json, boolean])[] =
      check.kind === "int"
        ? [
            [check.max, true],
            [check.max + 1, false],
          ]
        : check.kind === "bool"
          ? [
              [true, true],
              [false, true],
              ["true", false],
            ]
          : [...check.values.map((value) => [value, true] as const), ["outside_the_choices", false]];
    for (const [value, expected] of pairs) {
      const change = {
        key,
        op: row.shape === "list" ? "add" : "set",
        ...(subject?.kind === "enum" ? { subject: subject.values[0] ?? "" } : {}),
        value,
      };
      const accepted = readChange(change).ok;
      expect(accepted, `${key} reader at ${JSON.stringify(value)}`).toBe(expected);
      const text = bodyText("policy.change", {
        change,
        effect: { class: "loud", before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
        reason: "Review.",
      });
      const factsForBody = facts("loud");
      expect(describeWarrant(text, factsForBody).ok).toBe(accepted);
      const tab = v2Open(
        "warrant",
        { body: text, facts: factsForBody, credentials: KEEPER_CRED },
        {
          now: Date.parse(JSON.parse(text).created),
        },
      );
      await rendered(tab);
      expect(tab.button("Sign with your passkey") !== undefined, `${key} browser at ${JSON.stringify(value)}`).toBe(
        accepted,
      );
    }
  },
);

describe("the version 2 signer renders every kind with the kernel's warrant", () => {
  it("matches the kernel on long role and cluster names, zone offsets and removal countersignatures", async () => {
    const path = Array(8)
      .fill("a".repeat(59) + "+=,@x")
      .join("/");
    const inputs = [
      ["witness.bind", "WardensecWitnessKeeper", path],
      ["cluster.enrol", "WardensecClusterReader", path],
      ["cluster.enrol", "prod-eks", "a".repeat(100)],
      ["defend.order night_watch", "Europe/Lisbon", "Etc/GMT+5"],
    ] as const;
    const records = inputs.map(([name, from, to]) => {
      const c = V2_CASES.find((v) => v.name === name);
      if (!c) throw new Error("missing warrant");
      return { text: c.text.replaceAll(from, to), facts: c.facts };
    });
    const remove = V2_CASES.find((v) => v.kind === "install.decommission");
    if (!remove) throw new Error("missing removal");
    const review = { ...remove.facts, keepers: 3, quorum: 3, lock_s: 0 };
    records.push(
      { text: remove.text, facts: review },
      {
        text: bodyText("approve", { ref: { seq: 41, body_sha256: v2Sha(remove.text) }, ref_body_c14n: remove.text }),
        facts: { ...review, lock_row: "root" },
      },
    );
    for (const c of records) {
      const expected = describeWarrant(c.text, c.facts);
      if (!expected.ok) throw new Error(expected.reason);
      const tab = v2Open(
        "warrant",
        { body: c.text, facts: c.facts, credentials: KEEPER_CRED },
        { now: Date.parse(JSON.parse(c.text).created) },
      );
      await rendered(tab);
      expect(tab.lede.className).not.toContain("error");
      expect(textOf(tab, "quorum")).toBe(expected.warrant.quorum_line);
      expect(tab.button("Sign with your passkey")).toBeDefined();
    }
  });

  it.each(V2_CASES.map((c) => [c.name, c] as const))("%s", async (_n, c) => {
    const w = describeWarrant(c.text, c.facts);
    if (!w.ok) throw new Error(w.reason);
    const tab = v2Open(
      "warrant",
      { body: c.text, facts: c.facts, credentials: KEEPER_CRED, ...statementOf(c) },
      { now: Date.parse(JSON.parse(c.text).created) },
    );
    await rendered(tab);
    expect(tab.lede.className).not.toContain("error");
    const [main, approving] = tab.sections();
    const body = JSON.parse(c.text) as Record<string, unknown>;
    for (const spec of tableFor(c.kind, body).fields) {
      const values = valuesAt(body, spec.path);
      if (values.length === 0) continue;
      if (spec.as === "body") {
        expect(approving, spec.path).toBeDefined();
        continue;
      }
      for (const { index } of values) {
        const label = shownLabel(c.kind, spec.label.replace("{n}", String(index)));
        expect(
          main?.rows.some(
            ([shown]) =>
              shown === label ||
              (spec.as === "map" && shown.startsWith(`${label}: `)) ||
              (spec.as === "removalstacks" && shown === `${label} 1`),
          ),
          `${c.kind}:${spec.path}`,
        ).toBe(true);
      }
    }
    expect(main?.heading).toBe(w.warrant.sentence);
    // Every row of the warrant is drawn, each once, in front of the reader or in the fold.
    expect([...(main?.rows ?? [])].sort(byPair)).toEqual(
      w.warrant.rows.map((r): [string, string] => [shownLabel(w.warrant.kind, r.label), r.value]).sort(byPair),
    );
    expect(textOf(tab, "class-words")).toBe(w.warrant.class_words);
    expect(textOf(tab, "quorum")).toBe(w.warrant.quorum_line);
    expect(textOf(tab, "lock")).toBe(w.warrant.lock_line);
    expect(textOf(tab, "blast")).toBe(w.warrant.blast_line);
    expect(textOf(tab, "licence")).toBe(w.warrant.license_line);
    expect(textOf(tab, "key-class")).toBe(w.warrant.key_class_line);
    // Fix v1-15th: the launch release has no Witness, so the signer shows no line promising a mail, and its words claim nothing
    // this release does not do (the console's claim gate, run against the signer).
    expect(textOf(tab, "ash")).toBeNull();
    expect(tab.root.textContent).not.toContain(w.warrant.witness_line);
    expect(claimViolations(tab.root.textContent)).toEqual([]);
    // under the words, the exact record in full on request: the text the passkey signs.
    const exact = tab.root.all("details").find((d) => d.className === "exact-record");
    expect(exact?.all("summary")[0]?.textContent).toBe("Show the exact record");
    expect(exact?.all("pre")[0]?.textContent).toBe(c.text);
    const a = w.warrant.approving;
    if (a === null) expect(approving).toBeUndefined();
    else {
      expect(approving?.heading).toBe(a.heading);
      expect([...(approving?.rows ?? [])].sort(byPair)).toEqual(
        a.rows.map((r): [string, string] => [shownLabel(a.kind, r.label), r.value]).sort(byPair),
      );
      expect(textOf(tab, "sentence")).toBe(a.sentence);
    }
    // a genesis founds the install, so it shows no install seal, only its own.
    const install = { words: w.warrant.install_seal.words.join(" "), sigil: w.warrant.install_seal.sigil };
    expect(sealsOf(tab)).toEqual([
      ...(w.warrant.kind === "genesis" ? [] : [install]),
      { words: "", sigil: w.warrant.decision_seal.sigil },
    ]);
    // The six check words are on the page once: in the bar, beside the button.
    expect(barWords(tab)).toEqual(w.warrant.decision_seal.words);
    expect(tab.root.textContent.replace(c.text, "")).not.toContain(w.warrant.decision_seal.words.join(" "));
    expect(tab.button("Sign with your passkey")).toBeDefined();
  });

  // The stolen-key test run's four signed records, as a person reads them on the signer page: the kernel's sentence,
  // every row, and the page around them, in the product's plain words.
  it.each(["proof.order", "proof.seal", "proof.publish", "proof.withdraw"])("%s reads in plain words", async (name) => {
    const c = V2_CASES.find((x) => x.name === name);
    if (c === undefined) throw new Error(`no warrant case ${name}`);
    const tab = v2Open("warrant", { body: c.text, facts: c.facts, credentials: KEEPER_CRED, ...statementOf(c) });
    await rendered(tab);
    expect(tab.lede.className).not.toContain("error");
    // The exact record under "Show the exact record" is the signed JSON, ids and all; the rest is what a person reads.
    const exact =
      tab.root
        .all("details")
        .find((d) => d.className === "exact-record")
        ?.all("pre")[0]?.textContent ?? "";
    expect(exact).toBe(c.text);
    const text = tab.root.textContent.replace(exact, " ").replace(/\s+/g, " ");
    expect(text).toContain(c.sentence);
    // The note is the console's one fixed sentence, which the published file carries.
    expect(JSON.parse(c.text).note).toBe(PROOF_RECORD_NOTE);
    const results = tab.root
      .all("p")
      .filter((p) => p.className === "line result")
      .map((p) => p.textContent);
    const expected = c.statement === undefined ? [] : signerStatementLines(JSON.parse(c.statement) as DrillStatement);
    expect(results).toEqual(expected);
    // The Proof result uses the verifier's approved vocabulary, including the drill's title.
    expect(plainViolations(text.replace(expected.join(""), " "), { keepers: 1 })).toEqual([]);
    expect(claimViolations(text)).toEqual([]);
  });

  it("serves the warrant with its script, the theme script and no network assets", () => {
    const html = v2Page("warrant");
    expect(html.match(/<script nonce="bm9uY2U=">/g)).toHaveLength(1);
    expect(html.match(/<script\b/g)).toHaveLength(2);
    expect(html).toContain(themeHead("bm9uY2U="));
    expect(html.match(/<style nonce="bm9uY2U=">/g)).toHaveLength(1);
    const icon = /<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml,[^"]+">/;
    expect(html).toMatch(icon);
    expect(html.replace(icon, "")).not.toMatch(/<(link|img|iframe|object|embed|form)\b|\bsrc=/);
    expect(SIGNER_V2_JS).not.toMatch(/fetch\(|XMLHttpRequest|WebSocket|sendBeacon|EventSource|import\(/);
  });

  // A seal and a publication sign the statement by its hash: the page hashes the statement the link carries itself,
  // refuses one that is not the signed one, and shows its domain, its timing and its result lines above the button.
  describe("a test run's statement on its seal and its publication", () => {
    const caseOf = (name: string) => {
      const c = V2_CASES.find((x) => x.name === name);
      if (c === undefined || c.statement === undefined) throw new Error(`no statement case ${name}`);
      return { ...c, statement: c.statement };
    };
    const linesOf = (tab: SignerTab): string[] =>
      tab.root
        .all("section")
        .filter((x) => x.className === "statement")
        .flatMap((x) => x.all("p").map((p) => p.textContent));
    const open = async (fields: Record<string, unknown>) => {
      const tab = v2Open("warrant", { credentials: KEEPER_CRED, ...fields });
      await rendered(tab);
      return tab;
    };

    it.each(["proof.seal", "proof.publish"])("%s shows what the statement says, above the button", async (name) => {
      const c = caseOf(name);
      const st = JSON.parse(c.statement) as DrillStatement;
      const tab = await open({ body: c.text, facts: c.facts, statement: c.statement, proofRecords: c.proofRecords });
      expect(tab.lede.className).not.toContain("error");
      expect(linesOf(tab)).toEqual(["Timing: production, with the install’s own waits.", ...signerStatementLines(st)]);
      const joined = linesOf(tab).join("\n");
      expect(joined).toContain(
        `coverage: ${st.coverage.accounts_watched} of ${st.coverage.accounts_in_org} accounts watched, ${st.coverage.regions} Regions · trail ${st.coverage.trail_ok ? "OK" : "check failed"}`,
      );
      expect(joined).toContain(
        `open findings: ${st.open_findings.critical} critical, ${st.open_findings.high} high, ${st.open_findings.medium} medium, ${st.open_findings.low} low`,
      );
      const order = tab.root.children.map((x) => x.className);
      expect(order.indexOf("statement")).toBeGreaterThan(order.indexOf("decision warrant"));
      expect(order.indexOf("statement")).toBeLessThan(order.findIndex((x) => x.includes("sign-bar")));
    });

    it("shows coverage, trail status, open findings, worst_seen_s and worst_contained_s on the signer page", async () => {
      const pub = caseOf("proof.publish");
      const base = JSON.parse(pub.statement) as DrillStatement;
      const updated: DrillStatement = {
        ...base,
        coverage: { accounts_watched: 3, accounts_in_org: 5, regions: 2, trail_ok: false },
        open_findings: { critical: 1, high: 2, medium: 4, low: 8 },
        steps: base.steps.map((step) =>
          step.move === "user"
            ? { ...step, first_seen_s: 35, worst_seen_s: 125, median_contained_s: 90, worst_contained_s: 210 }
            : step,
        ),
      };
      const st = canon(updated as unknown as Json);
      const sealBody = (pub.proofRecords?.[1] ?? "").replace(v2Sha(pub.statement), v2Sha(st));
      const oldSealHash = v2Sha(pub.proofRecords?.[1] ?? "");
      const body = pub.text.replace(v2Sha(pub.statement), v2Sha(st)).replace(oldSealHash, v2Sha(sealBody));
      const tab = await open({
        body,
        facts: pub.facts,
        statement: st,
        proofRecords: [pub.proofRecords?.[0] ?? "", sealBody],
      });
      expect(tab.lede.className).not.toContain("error");
      const lines = linesOf(tab);
      expect(lines).toContain("coverage: 3 of 5 accounts watched, 2 Regions · trail check failed");
      expect(lines).toContain("open findings: 1 critical, 2 high, 4 medium, 8 low");
      expect(lines.find((line) => line.startsWith("decoy users:"))).toContain("first after 35 s, last after 2 min 5 s");
      expect(lines.find((line) => line.startsWith("decoy users:"))).toContain("median 1 min 30 s, worst 3 min 30 s");
    });

    it("refuses a statement that is not the one the record signs, or none, or one on another kind", async () => {
      const seal = caseOf("proof.seal");
      const other = seal.statement.replace('"domain":"example.com"', '"domain":"example.org"');
      const cases: [Record<string, unknown>, string][] = [
        [
          { body: seal.text, facts: seal.facts, statement: other },
          "the statement the link carries is not the one this record signs",
        ],
        [{ body: seal.text, facts: seal.facts }, "the link carries no statement for this record"],
        [{ body: seal.text, facts: seal.facts, statement: 7 }, "the statement the link carries is out of shape"],
      ];
      const order = V2_CASES.find((x) => x.name === "proof.order");
      if (order === undefined) throw new Error("no order case");
      cases.push([
        { body: order.text, facts: order.facts, statement: seal.statement },
        "the link carries a field this page cannot show",
      ]);
      for (const [fields, words] of cases) {
        const tab = await open(fields);
        expect(tab.lede.className).toContain("error");
        expect(tab.lede.textContent).toContain(words);
        expect(tab.button("Sign with your passkey")).toBeUndefined();
      }
    });

    it("refuses a sealed statement whose run is different from the hashed order", async () => {
      const seal = caseOf("proof.seal");
      const statement = seal.statement.replace('"id":"r7k2m9qa"', '"id":"r7k2m9qb"');
      const body = seal.text.replace(v2Sha(seal.statement), v2Sha(statement));
      const tab = await open({ body, statement, proofRecords: seal.proofRecords, facts: seal.facts });
      expect(tab.lede.textContent).toContain("the statement is not one this page can read");
      expect(tab.button("Sign with your passkey")).toBeUndefined();
      expect(linesOf(tab)).toEqual([]);
    });

    it("matches the verifier's statement words and refusals on the WDP2 vectors", async () => {
      const vectorsUrl = new URL("../proof/wdp2/__fixtures__/wdproof-vectors.v2.json", import.meta.url);
      const { vectors } = JSON.parse(readFileSync(vectorsUrl, "utf8")) as { vectors: readonly Vector[] };
      const reviewFailures = new Set([
        "statement_too_large",
        "unknown_schema",
        "bad_statement",
        "unknown_drill",
        "counts_do_not_add_up",
        "times_out_of_order",
        "validity_too_long",
        "bad_order",
        "bad_seal",
        "statement_not_sealed",
        "seal_not_for_order",
        "order_mismatch",
        "seal_too_early",
        "order_too_recent",
      ]);
      for (const vector of vectors) {
        // File decoding, keeper evidence and the verifier's chosen check date are outside seal review.
        if (vector.expect.ok === false && !reviewFailures.has(vector.expect.code)) continue;
        const file = JSON.parse(Buffer.from(vectorBytes(vector)).toString("utf8")) as Wdproof2;
        const tab = await open({
          body: file.seal.body_c14n,
          statement: canon(file.statement),
          proofRecords: [file.order.body_c14n],
          facts: caseOf("proof.seal").facts,
        });
        if (vector.expect.ok) {
          expect(linesOf(tab).slice(1), vector.name).toEqual(signerStatementLines(file.statement));
          expect(tab.button("Sign with your passkey"), vector.name).toBeDefined();
        } else {
          expect(tab.lede.className, vector.name).toContain("error");
          expect(linesOf(tab), vector.name).toEqual([]);
          expect(tab.button("Sign with your passkey"), vector.name).toBeUndefined();
        }
      }
    });

    it("shows a rehearsal's statement on its seal, refuses it for publishing, and refuses one it cannot read", async () => {
      const seal = caseOf("proof.seal");
      const publish = caseOf("proof.publish");
      const swap = (c: ReturnType<typeof caseOf>, st: string) => ({
        proofRecords: c.proofRecords,
        body: c.text.replace(v2Sha(c.statement), v2Sha(st)),
        statement: st,
      });
      const rehearsal = seal.statement.replace('"wd.proof/2"', '"wd.proof/2-scratch"');
      const sealed = await open({ ...swap(seal, rehearsal), facts: seal.facts });
      expect(sealed.lede.className).not.toContain("error");
      expect(linesOf(sealed)[0]).toBe("Timing: a rehearsal with shortened waits, so it can never be published.");
      const published = await open({ ...swap(publish, rehearsal), facts: publish.facts });
      expect(published.lede.textContent).toContain("a rehearsal’s statement is never published");
      for (const st of [
        seal.statement.replace('"steps":[', '"steps_":['),
        seal.statement.replace('"made":10,', '"made":"10",'),
        seal.statement.replace('"move":"role"', '"move":"bucket"'),
        seal.statement.replace('"domain":"example.com"', '"domain":"Example .com"'),
      ]) {
        const tab = await open({ ...swap(seal, st), facts: seal.facts });
        expect(tab.lede.textContent, st.slice(0, 60)).toContain("the statement is not one this page can read");
      }
    });
  });

  it("computes the seal exactly as the kernel does, on 10,000 hashes", () => {
    const src = /\n {2}function seal\(h\) \{[\s\S]*?\n {2}\}\n/.exec(SIGNER_V2_JS)?.[0];
    expect(src).toBeDefined();
    const ctx = createContext({
      SEAL_WORDS: [...SEAL_WORDS],
      HEX64: /^[0-9a-f]{64}$/,
      out: [] as unknown[],
      hashes: [] as string[],
    });
    const hashes: string[] = [];
    for (let i = 0; i < 10_000; i++) hashes.push(v2Sha(`parity ${i}`));
    ctx.hashes = hashes;
    runInContext(`${src}\nfor (var i = 0; i < hashes.length; i++) out.push(seal(hashes[i]));`, ctx, {
      timeout: 10_000,
    });
    const page = ctx.out as { words: string[]; sigil: string[] }[];
    hashes.forEach((h, i) => {
      const k = kernelSeal(h);
      expect({ words: [...(page[i]?.words ?? [])], sigil: [...(page[i]?.sigil ?? [])] }).toEqual({
        words: [...(k?.words ?? [])],
        sigil: [...(k?.sigil ?? [])],
      });
    });
  });

  // the setting words. The page's port of the kernel's interpreter, fed the kernel's own table, says every policy row's
  // value exactly as the kernel does, on its default and on a spread of values of every shape.
  it("words every setting's value exactly as the kernel does", () => {
    const block = /\n {2}\/\/ ---- a setting in words[\s\S]*?\n {2}function beforeOf\(f\)[^\n]*\n/.exec(
      SIGNER_V2_JS,
    )?.[0];
    const utc = /\n {2}function utcMs\(v\) \{[\s\S]*?\n {2}\}\n/.exec(SIGNER_V2_JS)?.[0];
    expect(block).toBeDefined();
    expect(utc).toBeDefined();
    const samples: Json[] = [
      null,
      true,
      false,
      0,
      1,
      7,
      950,
      955,
      1500,
      3600,
      7200,
      86_400,
      90_061,
      123_456_789,
      "",
      "high",
      "mon",
      "Etc/UTC",
      "scan-values",
      "attested_hardware",
      "06:30",
      "2026-10-22T09:30:00Z",
      [],
      ["core"],
      ["suppress", "lead"],
      ["a", "b", "c", "d", "e", "f", "g", "h"],
      [{ id: "x-01", sink: "securityhub" }, { sink: "s3" }],
      {},
      {
        mode: "only",
        accounts: ["111122223333"],
        regions: ["us-east-1"],
        clusters: ["arn:aws:eks:us-east-1:111122223333:cluster/prod"],
      },
      { mode: "except", accounts: ["1", "2", "3", "4", "5", "6", "7"] },
      { on: true, regions: ["eu-west-1"], max_gb_per_run: 20 },
      { until: "2026-10-23T00:00:00Z" },
      { "V-014b": "shadow", "V-020": "on" },
      { triage: "off", refute: "model-x" },
      { families: ["scan", "authority"], health_json: true, scope: "account", rules: true, orders: true },
      { signals: ["metrics"], endpoint_sha256: null, text_mode: "ids_only" },
      { nested: { a: 1 }, list: [1, 2], flag: true },
      { "root.long": 172800, "install.decommission": 7200 },
      { defend_act: 3, authority: 9 },
      { "us-east-1_pool1": { self_signup: true, auth_flows: ["ALLOW_USER_SRP_AUTH"], tier_min: "PLUS" } },
    ];
    const ctx = createContext({
      DATA: { setting_words: SETTING_WORDS },
      UTC: /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/,
      own: (o: object, k: string) => Object.hasOwn(o, k),
      isObject: (v: unknown) => v !== null && typeof v === "object" && !Array.isArray(v),
      no: (code: string) => {
        throw new Error(code);
      },
      cases: [] as [string, Json, boolean][],
      out: [] as string[],
    });
    const cases: [string, Json, boolean][] = [];
    for (const key of POLICY_KEYS) {
      for (const v of [POLICY_DEFAULTS[key] ?? null, ...samples])
        for (const full of [false, true]) cases.push([key, v, full]);
    }
    ctx.cases = JSON.parse(JSON.stringify(cases));
    runInContext(
      `${utc}${block}\nfor (var i = 0; i < cases.length; i++) { var c = cases[i]; out.push(settingValueText(c[0], c[1], c[2]) + '|' + settingItemText(c[0], c[1], c[2]) + '|' + settingHeadline(c[0])); }`,
      ctx,
      { timeout: 10_000 },
    );
    const page = ctx.out as string[];
    expect(page.length).toBe(cases.length);
    cases.forEach(([key, v, full], i) => {
      const kernel = `${settingValueText(key, v, {}, full)}|${settingItemText(key, v, full)}|${settingHeadline(key)}`;
      expect(page[i], `${key} ${JSON.stringify(v)} ${full}`).toBe(kernel);
    });
  });

  // Fix v1-16th (review, high): after the words, the signed value exactly, so bodies the words fold together (a
  // pool's settings counted, an ARN's account dropped, any ember set read as "On") never show the same warrant.
  it("shows every policy row's value exactly after its words, as the kernel does", async () => {
    const H = (c: string): string => c.repeat(64);
    const change = (key: string, op: string, value: Json, subject?: string): string =>
      bodyText("policy.change", {
        change: subject === undefined ? { key, op, value } : { key, op, subject, value },
        effect: { class: "restraint", before_sha256: H("a"), after_sha256: H("b") },
        reason: "r",
      });
    const pool = (self_signup: boolean): Json => ({ self_signup, tier_min: "PLUS" });
    const pairs: [string, string][] = [
      [
        change("cognito.pools", "set", pool(true), "us-east-1_abcdef"),
        change("cognito.pools", "set", pool(false), "us-east-1_abcdef"),
      ],
      [
        change("assets.classes", "add", { match: { arn_pattern: "arn:aws:s3:::*" }, class: "signing_key" }),
        change("assets.classes", "add", { match: { tag: "tier=prod" }, class: "signing_key" }),
      ],
      [
        change("scope.clusters", "set", {
          mode: "only",
          clusters: ["arn:aws:eks:us-east-1:111111111111:cluster/home"],
        }),
        change("scope.clusters", "set", {
          mode: "only",
          clusters: ["arn:aws:eks:eu-west-1:222222222222:cluster/home"],
        }),
      ],
      [
        change("observe.otlp", "set", { signals: ["metrics"], endpoint_sha256: H("a") }),
        change("observe.otlp", "set", { signals: ["metrics"], endpoint_sha256: H("b") }),
      ],
      [
        change("assets.embers", "set", emberPolicyValue([H("a")])),
        change("assets.embers", "set", emberPolicyValue([H("b")])),
      ],
    ];
    const rule = '{"lang":"wdc1"}';
    const bodies = [
      ...pairs.flat(),
      ...POLICY_KEYS.filter((key) => key !== "dns.providers").map((k) => {
        const union = unionPolicyBoundaries.find(({ key }) => key === k);
        if (union !== undefined)
          return change(
            k,
            "op" in union ? union.op : "set",
            union.valid,
            "subject" in union ? union.subject : undefined,
          );
        const sample = objectPolicyBoundaries.find(({ key }) => key === k);
        if (sample !== undefined)
          return change(
            k,
            WARRANT_DATA.object_policy[k]?.ops.includes("add") ? "add" : "set",
            sample.at(0),
            sample.subject,
          );
        const scalar = WARRANT_DATA.scalar_policy[k];
        if (scalar !== undefined) {
          const value =
            scalar.check.kind === "int"
              ? scalar.check.min
              : scalar.check.kind === "bool"
                ? false
                : (scalar.check.values[0] ?? "");
          return change(
            k,
            scalar.ops.includes("add") ? "add" : "set",
            value,
            scalar.subjects?.[0] as string | undefined,
          );
        }
        const text = WARRANT_DATA.text_policy[k];
        if (text !== undefined) return change(k, text.ops.includes("add") ? "add" : "set", policyTextBoundary[k] ?? "");
        if (k !== "rules.custom") return change(k, "set", POLICY_DEFAULTS[k] ?? null);
        return change(
          k,
          "set",
          {
            version: 1,
            status: "shadow",
            severity: "low",
            body: rule,
            body_sha256: sha256Hex(rule),
            preview_sha256: H("a"),
          },
          "CR-001",
        );
      }),
    ];
    const seen: string[] = [];
    for (const body of bodies) {
      const w = describeWarrant(body, facts("restraint"));
      if (!w.ok) throw new Error(`${JSON.parse(body).change.key}: ${w.reason}`);
      const tab = v2Open("warrant", { body, facts: facts("restraint"), credentials: KEEPER_CRED });
      await rendered(tab);
      const rows = tab.sections()[0]?.rows ?? [];
      expect([...rows].sort(byPair)).toEqual(
        w.warrant.rows.map((r): [string, string] => [shownLabel(w.warrant.kind, r.label), r.value]).sort(byPair),
      );
      const value = (JSON.parse(body) as { change: { value: Json } }).change.value;
      expect(rows).toContainEqual(["Value (exact)", canon(value)]);
      seen.push(JSON.stringify(rows));
    }
    for (let i = 0; i < pairs.length; i++) expect(seen[2 * i]).not.toBe(seen[2 * i + 1]);
  }, 30_000);

  const FOLDED_HASHES = [
    ...["Alert deployment plan", "Alert deployment release", "Anchor record", "Capabilities", "Case record seen"],
    ...["Defaults", "Defend capabilities", "Deployment plans", "Detection", "Epoch root", "Floors", "Hardware roots"],
    ...["License keys", "Never-quiet list", "Notice policy", "Parameters", "Permissions of the run's role"],
    ...["Policy after", "Policy before", "Previous record", "Prior alert deployment", "Recovery code"],
    ...["Removal stacks", "Run report", "Script", "Seed stack", "Source changes", "Stack the run creates"],
    ...["Statement", "Watchdog duties", "What the install service derived"],
  ]
    .map((l) => `${l} (hash)`)
    .concat(["Asset hash", "Enrolment record hash", "Invitation record hash", "Record hash", "Report hash"])
    .concat(["Statement record hash", "Trust-path files (hashes)"]);

  // What a person decides by is in front of them; ids, hashes, counters and formats are one click away, inside
  // the fold, and each row is in exactly one of the two places.
  it.each(V2_CASES.map((c) => [c.name, c] as const))(
    "%s keeps the technical rows in the fold and the change, its effect and its times in front",
    async (_name, c) => {
      const tab = v2Open("warrant", { body: c.text, facts: c.facts, credentials: KEEPER_CRED, ...statementOf(c) });
      await rendered(tab);
      const sheet = tab.root.children.find((s) => s.className === "decision warrant");
      const fold = sheet?.children.find((s) => s.className === "exact-record");
      const labels = (dl: { children: { tagName: string; textContent: string }[] } | undefined) =>
        (dl?.children ?? []).filter((x) => x.tagName === "dt").map((x) => x.textContent);
      const front = labels(sheet?.children.find((x) => x.tagName === "dl"));
      const folded = labels(fold?.children.find((x) => x.tagName === "dl"));
      for (const label of ["Record format", "Record kind", "Install generation", "Authority epoch", "Record nonce"]) {
        expect(folded, label).toContain(label);
        expect(front, label).not.toContain(label);
      }
      // A hash is folded only when it is on this list; every other one says what the record names and is in front. A
      // release leads with its version and what it changes, so every hash it names is compared in the fold.
      const release = c.kind === "release.adopt";
      // A setting's own hash is folded beside its value in clear, and in front where the value is not in the record.
      const settingHash = /^(Setting \d+: value(?: before| after)?) \(hash\)$/;
      const hashes = (list: string[]) =>
        list.filter((l) => /\bhash(?:es)?\b/i.test(l) && !l.endsWith(" · Size") && !settingHash.test(l));
      const rows = new Map(tab.sections()[0]?.rows);
      for (const l of [...front, ...folded]) {
        const value = settingHash.exec(l)?.[1];
        if (value === undefined) continue;
        const clear = ![undefined, "Not shown", "None"].includes(rows.get(value));
        expect(folded.includes(l), l).toBe(clear);
      }
      expect(hashes(front).filter((l) => FOLDED_HASHES.includes(l))).toEqual([]);
      expect(hashes(folded).filter((l) => !FOLDED_HASHES.includes(l))).toEqual(
        release ? ["Release (hash)", "Kernel (hash)"] : [],
      );
      for (const label of ["Note", "Drafted", "Sign before", "Account"]) expect(front, label).toContain(label);
      // The approvals and the wait are above the fold, never in it.
      const kids = sheet?.children ?? [];
      const at = (cls: string) => kids.findIndex((x) => x.className === cls);
      if (at("line quorum") >= 0) expect(at("line quorum")).toBeLessThan(at("exact-record"));
      if (at("line lock") >= 0) expect(at("line lock")).toBeLessThan(at("exact-record"));
    },
  );

  it("folds a row only by a label it knows whole: a name from the record never hides its own row", async () => {
    const c = V2_CASES.find((x) => x.kind === "accept_class");
    const parsed = JSON.parse(c?.text ?? "") as { class: { facts: Record<string, Json> } };
    const front = async (body: string) => {
      const tab = v2Open("warrant", { body, facts: c?.facts, credentials: KEEPER_CRED });
      await rendered(tab);
      const sheet = tab.root.children.find((s) => s.className === "decision warrant");
      return (sheet?.children.find((x) => x.tagName === "dl")?.children ?? []).map((x) => x.textContent);
    };
    expect(await front(canon(parsed as unknown as Json))).toEqual(
      expect.arrayContaining(Object.keys(parsed.class.facts).map((k) => `Fact: ${k}`)),
    );
    const table = /var TECH_ROWS = \[\n([\s\S]*?)\n {2}\];/.exec(SIGNER_V2_JS)?.[1]?.split("\n") ?? [];
    expect(table.length).toBeGreaterThan(0);
    for (const line of table) expect(line.trim()).toMatch(/^\/\^.*\$\/,?$/);
  });

  it("heads a pause of the scheduled scan with the act and its end, and keeps the kernel's sentence in the fold", async () => {
    const until = "2026-10-05T06:00:00Z";
    for (const [value, cls, heading] of [
      [{ until }, "quiet", "Pause scheduled scans until 06:00 UTC on 5 Oct 2026."],
      [null, "loud", "Resume scheduled scans."],
    ] as const) {
      const body = bodyText("policy.change", {
        change: { key: "scan.paused", op: "set", value },
        effect: { class: cls, before_sha256: "a".repeat(64), after_sha256: "b".repeat(64) },
        reason: "Maintenance",
        ...(cls === "quiet" ? { expires: until } : {}),
      });
      const said = cls === "quiet" ? facts(cls, { quorum: 2, lock_row: "quiet" }) : facts(cls);
      const w = describeWarrant(body, said);
      if (!w.ok) throw new Error(w.reason);
      const tab = v2Open("warrant", { body, facts: said, credentials: KEEPER_CRED });
      await rendered(tab);
      expect(tab.sections()[0]?.heading).toBe(heading);
      const fold = tab.root.all("details").find((d) => d.className === "exact-record");
      expect(fold?.all("p").find((p) => p.className === "line kernel-sentence")?.textContent).toBe(w.warrant.sentence);
    }
  });

  // A refused link says what to do and leads back to the console the server named, whatever the link says.
  it.each(["", "not*base64", Buffer.from("{nope").toString("base64url")])(
    "guides a person whose link is empty or unreadable back to the console (%j)",
    (hash) => {
      for (const kind of ["warrant", "enrol"] as const) {
        const tab = openPage(v2Page(kind), { hash, hostname: V2_HOST });
        expect(tab.lede.className).toBe("flash error");
        expect(tab.lede.textContent).toBe(
          kind === "warrant"
            ? "This link is empty or incomplete. Open the change in the console and choose Review and sign again."
            : "This link is empty or incomplete. Go back to the console and start this step again.",
        );
        expect(tab.root.all("a").map((a) => [a.textContent, a.getAttribute("href")])).toEqual([
          ["Back to the console", `${CONSOLE}/`],
        ]);
        expect(tab.root.all("button")).toHaveLength(0);
      }
    },
  );

  it("refuses unknown fields and hidden characters, and never offers to sign them", async () => {
    const c = V2_CASES.find((x) => x.kind === "suppress");
    const parsed = JSON.parse(c?.text ?? "") as Record<string, unknown>;
    for (const [body, words] of [
      [
        canon({ ...parsed, surprise: true }),
        "the record carries a field this page cannot show (surprise). Nothing was signed. Reload the console page and draft the record again. If the same field is refused again, tell your administrator this field name: the console and the signing page may not be from the same release (Install shows an upgrade in progress), or the record is not one this release drafts",
      ],
      [
        canon({ ...parsed, reason: "ok‮evil" }),
        "the record carries hidden characters (reason). Nothing was signed. Reload the console page and draft the record again. If the same field is refused again, tell your administrator this field name: the console and the signing page may not be from the same release (Install shows an upgrade in progress), or the record is not one this release drafts",
      ],
      [` ${c?.text}`, "the record is not in its one exact form"],
    ] as const) {
      const tab = v2Open("warrant", { body, facts: c?.facts, credentials: KEEPER_CRED });
      await rendered(tab);
      expect(tab.lede.textContent).toBe(`This page will not sign this: ${words}.`);
      expect(tab.button("Sign with your passkey")).toBeUndefined();
    }
    const extra = v2Open("warrant", { body: c?.text, facts: c?.facts, credentials: KEEPER_CRED, sneaky: 1 });
    expect(extra.lede.textContent).toBe(
      "This page will not sign this: the link carries a field this page cannot show.",
    );
  });

  it("shows the console's own words muted and labeled, apart from the warrant", async () => {
    const c = V2_CASES.find((x) => x.kind === "suppress");
    const tab = v2Open("warrant", {
      body: c?.text,
      facts: c?.facts,
      credentials: KEEPER_CRED,
      context: "EC2 <b>prod</b>",
    });
    await rendered(tab);
    expect(textOf(tab, "context-label")).toBe("As the console describes it");
    expect(textOf(tab, "context-text")).toBe("EC2 <b>prod</b>");
  });
});

describe("the version 2 signer signs sha256 of the text it rendered, and returns the record", () => {
  const c = V2_CASES.find((x) => x.kind === "suppress");
  const text = c?.text ?? "";

  function verified(record: string) {
    const env = parseEnvelope(new TextEncoder().encode(record), { source: "mailbox" });
    if (!env.ok) throw new Error(env.stray);
    expect(env.record.body_c14n).toBe(text);
    const sig = env.record.sig;
    if (sig === undefined) throw new Error("no sig");
    return verifyKeeperAssertion({
      sig,
      body_c14n: env.record.body_c14n,
      last_modified_ms: Date.parse("2026-10-03T12:05:00Z"),
      credential: {
        credential_id: keeperKey.credential.id,
        alg: -7,
        spki: Buffer.from(keeperKey.credential.public_key, "base64").toString("base64url"),
        backup_eligible: false,
        key_class: "device_bound",
      },
      mark: { last_counter: 0, last_counter_at: 0 },
      party: { rp_id: V2_HOST, origin: `https://${V2_HOST}` },
    });
  }

  it.each([
    [
      "NotAllowedError",
      "Nothing was signed. The passkey prompt was closed or timed out. Try again. If this device has no Warden passkey, sign on the device you registered.",
    ],
    ["NotSupportedError", "another browser"],
    ["AbortError", "did not complete"],
  ])("shows a retryable passkey error on a long warrant for %s", async (name, words) => {
    const tab = v2Open(
      "warrant",
      { body: text, facts: c?.facts, credentials: KEEPER_CRED },
      { get: () => Promise.reject(Object.assign(new Error("private failure"), { name })) },
    );
    await rendered(tab);
    const scroll = vi.fn();
    const calm = tab.lede.textContent;
    const line = tab.root.all("p").find((p) => p !== tab.lede && p.getAttribute("role") === "status");
    Object.assign(line ?? {}, { scrollIntoView: scroll });
    const sign = tab.button("Sign with your passkey");
    sign?.click();
    await tab.until("passkey feedback", () => failure(tab) !== undefined);
    expect(failure(tab)).toBe(line);
    expect(line?.textContent).toContain(words);
    expect(line?.textContent).not.toMatch(/This page will not sign this|private failure/);
    expect([tab.lede.textContent, tab.lede.className]).toEqual([calm, "lede"]);
    expect(scroll).toHaveBeenCalledWith({ block: "nearest" });
    expect(sign?.disabled).toBe(false);
    expect(tab.document.submissions).toEqual([]);
  });

  // The record's own deadline, a quarter of an hour after its draft, falls long before the console's token ends.
  const drafted = draftedAt(text) ?? 0;
  const LEFT = 15_000;
  const ENDED =
    "The time to sign this ended. Nothing was signed. Go back to the console and start this step again. If you just started it, check the clock on this device. Back to the console";
  it.each([
    ["with the least time left that the ledger writer takes", 15 * MIN - LEFT, 0, true],
    ["a millisecond later", 15 * MIN - LEFT + 1, 0, false],
    ["at the record's deadline", 15 * MIN, 0, false],
    ["in minute 16, with the console's token still good", 16 * MIN, 0, false],
    ["in minute 29, with the console's token still good", 29 * MIN, 0, false],
    ["in the token's last millisecond", 5 * MIN, -25 * MIN + 1, true],
    ["the moment the token ends", 5 * MIN, -25 * MIN, false],
    ["one minute after the token ended", 5 * MIN, -26 * MIN, false],
  ])("asks for a passkey only while a signature can still be recorded: %s", async (_n, at, issued, asks) => {
    const tab = v2Open(
      "warrant",
      {
        body: text,
        facts: c?.facts,
        credentials: KEEPER_CRED,
        return: "/authority/suppress/decide",
        intent: intentIssued(drafted + issued),
      },
      { get: credentialsOfDevices([keeperKey]), now: drafted + at },
    );
    await rendered(tab);
    const sign = tab.button("Sign with your passkey");
    sign?.click();
    await tab.until("the post or a refusal", () => sent(tab) || tab.lede.className.includes("error"));
    expect(tab.gets).toHaveLength(asks ? 1 : 0);
    expect(tab.document.submissions).toHaveLength(asks ? 1 : 0);
    if (asks) return;
    expect(tab.lede.textContent).toBe(ENDED);
    expect(tab.lede.all("a").map((a) => a.getAttribute("href"))).toEqual([`${CONSOLE}/`]);
    expect(tab.lede.getAttribute("role")).toBe("alert");
    expect(tab.status()).toBe("");
    expect(sign?.disabled).toBe(true);
  });

  const open = (o: Partial<PageOptions>, intent = intentIssued(drafted)) =>
    v2Open(
      "warrant",
      { body: text, facts: c?.facts, credentials: KEEPER_CRED, return: "/authority/suppress/decide", intent },
      o,
    );
  const mac = INTENT.slice(INTENT.lastIndexOf("."));

  it("stops where the ledger writer and the console stop", async () => {
    expect(SIGNER_V2_JS).toContain(`var SIGN_BY_LEFT_MS = ${MIN_SIGN_BY_LEFT_MS};`);
    expect(LEFT).toBe(MIN_SIGN_BY_LEFT_MS);
    const last = drafted + 15 * MIN - LEFT;
    const tab = open({ now: last, get: credentialsOfDevices([keeperKey]) });
    await rendered(tab);
    tab.button("Sign with your passkey")?.click();
    await tab.until("the post", () => sent(tab));
    const { instance_id, hub_account_id, generation } = JSON.parse(text) as NotaryConfig;
    const filed = (at: number) =>
      precheck(
        tab.document.submissions[0]?.fields.record ?? "",
        { instance_id, hub_account_id, generation } as NotaryConfig,
        at,
      );
    expect(filed(last)).toMatchObject({ header: { kind: "suppress" } });
    expect(filed(last + 1)).toBe("outside_window");
    const console = new IntentSigner(Buffer.alloc(32, 3));
    const ends = Number(INTENT.split(".")[1]);
    const said = (at: number) => console.check(INTENT, "sub-alice@example.com", "decide:config", at);
    expect(said(ends - 1)).toEqual({ ok: true });
    expect(said(ends)).toMatchObject({ reason: "expired" });
  });

  it("takes a token that ends at zero as ended, and a negative or shapeless one as no token", async () => {
    const zero = open({ get: credentialsOfDevices([keeperKey]) }, `${"a".repeat(8)}.${"0".repeat(13)}${mac}`);
    await rendered(zero);
    expect(zero.lede.textContent).toBe(ENDED);
    expect(zero.button("Sign with your passkey")?.disabled).toBe(true);
    for (const end of ["-000000000001", "0", "", "Infinity"]) {
      const bad = open({ get: credentialsOfDevices([keeperKey]) }, `${"a".repeat(8)}.${end}${mac}`);
      await rendered(bad);
      expect(bad.lede.textContent, end).toContain("the link carries a token out of shape");
      expect(bad.button("Sign with your passkey"), end).toBeUndefined();
    }
  });

  it.each(["with the timer", "asleep, then shown", "asleep, then focused"])(
    "turns itself off at the deadline with nobody pressing anything: %s",
    async (how) => {
      const tab = open({});
      await rendered(tab);
      const sign = tab.button("Sign with your passkey");
      tab.pass(15 * MIN - LEFT);
      expect(sign?.disabled).toBe(false);
      tab.pass(1, { asleep: how !== "with the timer" });
      if (how !== "with the timer") expect(sign?.disabled).toBe(false);
      if (how === "asleep, then shown") tab.fire("visibilitychange");
      if (how === "asleep, then focused") tab.fire("focus");
      expect(sign?.disabled).toBe(true);
      expect(tab.lede.textContent).toBe(ENDED);
      // A clock set back does not turn it on again.
      tab.pass(-10 * MIN);
      tab.fire("focus");
      expect(sign?.disabled).toBe(true);
    },
  );

  it.each([true, false])(
    "hands over nothing when the passkey answers after the deadline (timer ran: %s)",
    async (ran) => {
      let answer = (): void => undefined;
      const tab = open({
        get: (o) => new Promise((resolve) => (answer = () => resolve(credentialsOfDevices([keeperKey])(o)))),
      });
      await rendered(tab);
      const sign = tab.button("Sign with your passkey");
      sign?.click();
      await tab.until("the prompt", () => tab.gets.length === 1);
      tab.pass(16 * MIN, { asleep: !ran });
      answer();
      await tab.until("the refusal", () => tab.lede.className.includes("error"));
      await new Promise((resolve) => setTimeout(resolve, 20));
      expect(tab.document.submissions).toEqual([]);
      expect(tab.root.all("a").filter((a) => a.getAttribute("download") !== null)).toEqual([]);
      expect(tab.lede.textContent).toContain("The time to sign this ended. No signature was sent.");
      expect(tab.status()).toBe("");
      expect(sign?.disabled).toBe(true);
    },
  );

  it("leaves a record that went out in time as it is, and a canceled prompt stays off past the deadline", async () => {
    const link = { body: text, facts: c?.facts, credentials: KEEPER_CRED };
    const saved = v2Open("warrant", link, { get: credentialsOfDevices([keeperKey]) });
    await rendered(saved);
    saved.button("Sign with your passkey")?.click();
    await saved.until("the file", () => saved.lede.className.includes("ok"));
    saved.pass(16 * MIN);
    saved.fire("focus");
    expect(saved.lede.textContent).toContain("Signed. Save the record");

    let cancel = (_e: Error): void => undefined;
    const tab = open({ get: () => new Promise((_resolve, reject) => (cancel = reject)) });
    await rendered(tab);
    tab.button("Sign with your passkey")?.click();
    await tab.until("the prompt", () => tab.gets.length === 1);
    tab.pass(16 * MIN);
    cancel(Object.assign(new Error("canceled"), { name: "NotAllowedError" }));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(tab.button("Sign with your passkey")?.disabled).toBe(true);
    expect(tab.lede.textContent).toContain("The time to sign this ended.");
  });

  it("says it is waiting for the passkey, and takes the last error down while it does", async () => {
    let refuse = (_e: Error): void => undefined;
    const tab = v2Open(
      "warrant",
      { body: text, facts: c?.facts, credentials: KEEPER_CRED },
      { get: () => new Promise((_resolve, reject) => (refuse = reject)) },
    );
    await rendered(tab);
    const calm = tab.lede.textContent;
    const sign = tab.button("Sign with your passkey");
    // The line is there, empty, before anything is said in it: a screen reader reads only what changes in one it knows.
    const line = tab.root.all("p").filter((p) => p !== tab.lede && p.getAttribute("role") === "status");
    expect(line.map((p) => p.textContent)).toEqual([""]);
    for (const round of [1, 2]) {
      sign?.click();
      expect(tab.status()).toBe("Waiting for your passkey…");
      expect([tab.lede.textContent, tab.lede.className, tab.lede.getAttribute("role")]).toEqual([
        calm,
        "lede",
        "status",
      ]);
      await tab.until("the prompt", () => tab.gets.length === round);
      refuse(Object.assign(new Error("private failure"), { name: "SecurityError" }));
      await tab.until("passkey feedback", () => failure(tab) !== undefined);
      expect(tab.lede.textContent).toBe(calm);
      expect(failure(tab)?.textContent).toBe(
        "Nothing was signed. The passkey prompt did not complete. Try again on the device you registered, or register this device on Passkeys. (SecurityError)",
      );
      expect(
        failure(tab)
          ?.all("span")
          .map((s) => [s.className, s.textContent]),
      ).toEqual([["muted", " (SecurityError)"]]);
    }
  });

  it("posts the record to the console page of its kind, with the console's token, and the kernel verifies it", async () => {
    const tab = v2Open(
      "warrant",
      { body: text, facts: c?.facts, credentials: KEEPER_CRED, return: "/authority/suppress/decide", intent: INTENT },
      { get: credentialsOfDevices([keeperKey]) },
    );
    await rendered(tab);
    tab.button("Sign with your passkey")?.click();
    await tab.until("the post", () => tab.document.submissions.length > 0);
    const opts = tab.gets[0] as { publicKey: { challenge: unknown; rpId: string; userVerification: string } };
    expect(bytesOf(opts.publicKey.challenge).toString("base64url")).toBe(bodyChallenge(text));
    expect(opts.publicKey.rpId).toBe(V2_HOST);
    expect(opts.publicKey.userVerification).toBe("required");
    const post = tab.document.submissions[0];
    expect(post?.action).toBe(`${CONSOLE}/authority/suppress/decide`);
    expect(post?.names).toEqual(["intent", "record"]);
    expect(post?.fields.intent).toBe(INTENT);
    const v = verified(post?.fields.record ?? "");
    expect(v.ok).toBe(true);
    expect(tab.status()).toBe("Signed with: Passkey on one device (as the key reports).");
  });

  // an invite's sealed address rides back beside the record, untouched, and is never shown.
  it("carries the console's sealed door back beside the record, and refuses one out of shape", async () => {
    const door = "Ab_-".repeat(20);
    const tab = v2Open(
      "warrant",
      {
        body: text,
        facts: c?.facts,
        credentials: KEEPER_CRED,
        return: "/authority/suppress/decide",
        intent: INTENT,
        door,
      },
      { get: credentialsOfDevices([keeperKey]) },
    );
    await rendered(tab);
    expect(JSON.stringify(tab.sections())).not.toContain(door);
    tab.button("Sign with your passkey")?.click();
    await tab.until("the post", () => tab.document.submissions.length > 0);
    const post = tab.document.submissions[0];
    expect(post?.names).toEqual(["intent", "record", "door"]);
    expect(post?.fields.door).toBe(door);
    const bad = v2Open(
      "warrant",
      {
        body: text,
        facts: c?.facts,
        credentials: KEEPER_CRED,
        return: "/authority/suppress/decide",
        intent: INTENT,
        door: "a b",
      },
      { get: credentialsOfDevices([keeperKey]) },
    );
    await bad.until("a refusal", () => bad.lede.className === "flash error");
    expect(bad.button("Sign with your passkey")).toBeUndefined();
  });

  it("offers the record as a file when the link names no console page, and sends nothing", async () => {
    const tab = v2Open(
      "warrant",
      { body: text, facts: c?.facts, credentials: KEEPER_CRED },
      { get: credentialsOfDevices([keeperKey]) },
    );
    await rendered(tab);
    tab.button("Sign with your passkey")?.click();
    await tab.until("the file", () => tab.root.all("a").some((a) => a.className === "file"));
    expect(tab.document.submissions).toEqual([]);
    const a = tab.root.all("a").find((x) => x.className === "file");
    expect(a?.getAttribute("download")).toBe(`wardensec-suppress-${v2Sha(text).slice(0, 12)}.json`);
    const href = a?.getAttribute("href") ?? "";
    expect(href.startsWith("data:application/json;charset=utf-8,")).toBe(true);
    const record = decodeURIComponent(href.slice("data:application/json;charset=utf-8,".length));
    expect(verified(record).ok).toBe(true);
  });

  it("refuses a console page of another kind, and a page without its token", async () => {
    const wrong = v2Open("warrant", {
      body: text,
      facts: c?.facts,
      credentials: KEEPER_CRED,
      return: "/authority/approve/decide",
      intent: INTENT,
    });
    await rendered(wrong);
    expect(wrong.lede.textContent).toBe(
      "This page will not sign this: the link names a console page for another kind of record.",
    );
    const tokenless = v2Open("warrant", {
      body: text,
      facts: c?.facts,
      credentials: KEEPER_CRED,
      return: "/authority/suppress/decide",
    });
    expect(tokenless.lede.textContent).toContain("without its token");
  });
});

describe("the version 2 signer derives the enrolment challenge and makes passkeys with standard options", () => {
  const pre = bodyText("regenesis", {
    recovery: { code: "RC-7Q2M-XK4P-9T3W" },
    keeper: { keeper_id: KEEPER_B, email_hmac: H("b"), display: "Bea Example" },
    reason: "Every key lost in a fire",
    carry: "policy",
  });
  const accept = facts("special");

  it("creates against enrolChallenge, with the amendment's registration options, and the kernel accepts every key", async () => {
    const one = fakeRegistrar(-7, V2_HOST);
    const two = fakeRegistrar(-8, V2_HOST, { backupEligible: true });
    const devices = [one, two];
    let n = 0;
    const tab = v2Open(
      "enrol",
      { body: pre, facts: accept, exclude: [KEEPER_CRED[0]?.id] },
      { create: (o) => (devices[n++] as typeof one).create(o) },
    );
    await rendered(tab);
    expect(tab.sections()[0]?.heading).toBe("Start approvals over, with the passkeys you make now.");
    // Fix v1-15th: no Witness mail is promised at enrolment either.
    expect(textOf(tab, "ash")).toBeNull();
    expect(claimViolations(tab.root.textContent)).toEqual([]);
    tab.button("Make a passkey")?.click();
    await tab.until("the first key", () => tab.button("Finish") !== undefined);
    tab.button("Add a spare passkey")?.click();
    await tab.until(
      "the second key",
      () => tab.creates.length === 2 && tab.root.all("p").filter((p) => p.className === "fingerprint").length === 2,
    );
    const opts = tab.creates.map((o) => (o as { publicKey: Record<string, unknown> }).publicKey);
    const want = enrolChallenge(JSON.parse(pre)) ?? "";
    for (const o of opts) {
      expect(bytesOf(o.challenge).toString("base64url")).toBe(want);
      expect(o.attestation).toBe("none");
      expect(o.authenticatorSelection).toEqual({ residentKey: "discouraged", userVerification: "required" });
      expect(o.pubKeyCredParams).toEqual([
        { type: "public-key", alg: -8 },
        { type: "public-key", alg: -7 },
        { type: "public-key", alg: -257 },
      ]);
      expect(o).not.toHaveProperty("hints");
      expect(o.rp).toEqual({ id: V2_HOST, name: "Warden" });
      expect((o.user as { name: string }).name).toBe(`Warden approvals: ${INSTANCE}`);
    }
    // Every credential the install has seen, and then each key made here, is excluded from the next.
    expect(
      ((opts[0]?.excludeCredentials ?? []) as { id: unknown }[]).map((x) => bytesOf(x.id).toString("base64url")),
    ).toEqual([KEEPER_CRED[0]?.id]);
    expect(((opts[1]?.excludeCredentials ?? []) as unknown[]).length).toBe(2);
    const prints = tab.root
      .all("p")
      .filter((p) => p.className === "fingerprint")
      .map((p) => p.textContent.replace(/ /g, ""));
    expect(prints).toEqual(devices.map((d) => createHash("sha256").update(d.spki).digest("hex")));
    tab.button("Finish")?.click();
    await tab.until("the file", () => tab.root.all("a").some((a) => a.className === "file"));
    const href =
      tab.root
        .all("a")
        .find((a) => a.className === "file")
        ?.getAttribute("href") ?? "";
    const env = parseEnvelope(new TextEncoder().encode(decodeURIComponent(href.split(",").slice(1).join(","))), {
      source: "mailbox",
    });
    if (!env.ok) throw new Error(env.stray);
    const body = JSON.parse(env.record.body_c14n);
    expect(enrolChallenge(body)).toBe(want);
    const claims = readClaims(body);
    if (!claims.ok) throw new Error(claims.reason);
    expect(claims.claims.map((cl) => cl.credential_id)).toEqual(devices.map((d) => d.credential.id));
    expect(describeWarrant(env.record.body_c14n, accept).ok).toBe(true);
    env.record.ceremonies?.forEach((ceremony, i) => {
      const claim = claims.claims[i];
      if (claim === undefined) throw new Error("no claim");
      const r = verifyKeeperEnrolment({
        ceremony,
        challenge: want,
        claim,
        last_modified_ms: Date.parse("2026-10-03T12:05:00Z"),
        party: { rp_id: V2_HOST, origin: `https://${V2_HOST}` },
        models: [],
        restricted_aaguids: [],
        known_credential_ids: new Set(),
        tombstoned_credential_ids: new Set(),
      });
      expect(r.ok, JSON.stringify(r)).toBe(true);
    });
  });

  it.each([
    [-7, "both"],
    [-8, "key"],
    [-257, "key"],
    [-257, "authenticator"],
    [-8, "absent"],
  ] as const)("recovers the attested key for %i with %s helpers unavailable", async (alg, missing) => {
    const device = fakeRegistrar(alg, V2_HOST);
    const tab = v2Open(
      "enrol",
      { body: pre, facts: accept },
      {
        create: async (o) => {
          const credential = (await device.create(o)) as { response: Record<string, unknown> };
          const r = credential.response;
          if (missing === "absent") {
            delete r.getPublicKey;
            delete r.getAuthenticatorData;
            delete r.getPublicKeyAlgorithm;
          } else {
            if (missing !== "authenticator") r.getPublicKey = () => null;
            if (missing !== "key") r.getAuthenticatorData = () => null;
          }
          return credential;
        },
      },
    );
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until(
      "the recovered key",
      () => textOf(tab, "fingerprint") !== null || tab.lede.className.includes("error"),
    );
    expect(textOf(tab, "fingerprint")?.replaceAll(" ", ""), tab.lede.textContent).toBe(
      createHash("sha256").update(device.spki).digest("hex"),
    );
  });

  it.each([2047, 4096, 4097])("applies the enrolment size bounds to a %i-bit RSA modulus", async (bits) => {
    const modulus = Buffer.alloc(Math.ceil(bits / 8), 0xab);
    modulus[0] = 1 << ((bits - 1) % 8);
    const key = cborMap([
      [cborInt(1), cborInt(3)],
      [cborInt(3), cborInt(-257)],
      [cborInt(-1), cborBytes(modulus)],
      [cborInt(-2), cborBytes(Buffer.of(1, 0, 1))],
    ]);
    const device = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open(
      "enrol",
      { body: pre, facts: accept },
      {
        create: async (o) => {
          const credential = (await device.create(o)) as {
            rawId: ArrayBuffer;
            response: { clientDataJSON: ArrayBuffer; getAuthenticatorData(): ArrayBuffer };
          };
          const header = Buffer.from(credential.response.getAuthenticatorData()).subarray(
            0,
            55 + credential.rawId.byteLength,
          );
          const attestationObject = cborMap([
            [cborText("authData"), cborBytes(Buffer.concat([header, key]))],
            [cborText("fmt"), cborText("none")],
            [cborText("attStmt"), cborMap([])],
          ]);
          return { ...credential, response: { clientDataJSON: credential.response.clientDataJSON, attestationObject } };
        },
      },
    );
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until(
      "an RSA key decision",
      () => textOf(tab, "fingerprint") !== null || tab.lede.className.includes("error"),
    );
    if (bits === 4096) expect(textOf(tab, "fingerprint"), tab.lede.textContent).not.toBeNull();
    else expect(tab.lede.textContent).toContain(FIRST_SIGNATURE_WORDS.passkey_uncheckable);
  });

  it.each(["truncated", "trailing", "duplicate", "wrong curve", "mismatched data", "mismatched id"] as const)(
    "rejects %s attestation data when the browser returns no key",
    async (problem) => {
      const device = fakeRegistrar(-8, V2_HOST);
      const tab = v2Open(
        "enrol",
        { body: pre, facts: accept },
        {
          create: async (o) => {
            const credential = (await device.create(o)) as { rawId: ArrayBuffer; response: Record<string, unknown> };
            const r = credential.response;
            r.getPublicKey = () => null;
            const bytes = Buffer.from(r.attestationObject as ArrayBuffer);
            if (problem === "truncated") r.attestationObject = bytes.subarray(0, -1);
            if (problem === "trailing") r.attestationObject = Buffer.concat([bytes, Buffer.of(0)]);
            if (problem === "duplicate") {
              bytes[0] = 0xa4;
              r.attestationObject = Buffer.concat([bytes, Buffer.from("63666d74646e6f6e65", "hex")]);
            }
            if (problem === "wrong curve") {
              r.getAuthenticatorData = () => null;
              const curve = bytes.indexOf(Buffer.from("2006215820", "hex"));
              if (curve < 0) throw new Error("missing curve");
              bytes[curve + 1] = 1;
            }
            if (problem === "mismatched data") r.getAuthenticatorData = () => new Uint8Array(55);
            if (problem === "mismatched id") credential.rawId = new ArrayBuffer(20);
            return credential;
          },
        },
      );
      await rendered(tab);
      tab.button("Make a passkey")?.click();
      await tab.until("a refusal", () => tab.lede.className.includes("error"));
      expect(tab.button("Finish")).toBeUndefined();
      expect(tab.document.submissions).toEqual([]);
    },
  );

  it.each(["canonical", "short", "wrong prefix", "wrong key", "DataError", "other algorithm"] as const)(
    "limits the unsupported Ed25519 import fallback to the attested canonical key (%s)",
    async (variant) => {
      const device = fakeRegistrar(variant === "other algorithm" ? -7 : -8, V2_HOST);
      const tab = v2Open(
        "enrol",
        { body: pre, facts: accept },
        {
          create: async (o) => {
            const credential = (await device.create(o)) as { response: Record<string, unknown> };
            const spki = Buffer.from(device.spki);
            if (variant === "wrong prefix") spki[8] = 0;
            if (variant === "wrong key") spki[43] = (spki[43] ?? 0) ^ 1;
            credential.response.getPublicKey = () => (variant === "short" ? spki.subarray(0, -1) : spki);
            return credential;
          },
        },
      );
      await rendered(tab);
      const error = new DOMException("key import", variant === "DataError" ? "DataError" : "NotSupportedError");
      const importer = vi.spyOn(webcrypto.subtle, "importKey").mockRejectedValue(error);
      try {
        tab.button("Make a passkey")?.click();
        await tab.until(
          "a decision",
          () => textOf(tab, "fingerprint") !== null || tab.lede.className.includes("error"),
        );
        if (variant === "canonical") {
          expect(importer).toHaveBeenCalledOnce();
          expect(textOf(tab, "fingerprint")?.replaceAll(" ", "")).toBe(
            createHash("sha256").update(device.spki).digest("hex"),
          );
        } else {
          expect(tab.lede.textContent).toContain(FIRST_SIGNATURE_WORDS.passkey_uncheckable);
          expect(tab.button("Finish")).toBeUndefined();
        }
      } finally {
        importer.mockRestore();
      }
    },
  );

  it("asks for attestation only when the approver says hardware key, or the console says the floor needs it", async () => {
    const dev = fakeRegistrar(-7, V2_HOST);
    const ticked = v2Open("enrol", { body: pre, facts: accept }, { create: (o) => dev.create(o) });
    await rendered(ticked);
    const box = ticked.root.all("input").find((i) => i.id === "hardware");
    if (box === undefined) throw new Error("no box");
    box.checked = true;
    ticked.button("Make a passkey")?.click();
    await ticked.until("a key", () => ticked.creates.length === 1);
    expect((ticked.creates[0] as { publicKey: { attestation: string } }).publicKey.attestation).toBe("direct");
    const floor = v2Open("enrol", { body: pre, facts: accept, hardware: true }, { create: (o) => dev.create(o) });
    await rendered(floor);
    expect(floor.root.all("input").find((i) => i.id === "hardware")).toBeUndefined();
    floor.button("Make a passkey")?.click();
    await floor.until("a key", () => floor.creates.length === 1);
    expect((floor.creates[0] as { publicKey: { attestation: string } }).publicKey.attestation).toBe("direct");
  });

  it("refuses a pre-body that already carries claims, and a key of an algorithm it cannot check", async () => {
    const full = bodyText("regenesis", {
      ...JSON.parse(pre),
      keeper: { ...(JSON.parse(pre) as { keeper: object }).keeper, credentials: [CLAIM_1] },
    });
    const tab = v2Open("enrol", { body: full, facts: accept });
    await rendered(tab);
    expect(tab.lede.textContent).toBe("This page will not sign this: this record does not make passkeys here.");
    const odd = fakeRegistrar(-7, V2_HOST);
    const other = v2Open(
      "enrol",
      { body: pre, facts: accept },
      {
        create: (o) =>
          odd.create(o).then((r) => {
            const x = r as { response: Record<string, unknown> };
            x.response.getPublicKeyAlgorithm = () => -35;
            return x;
          }),
      },
    );
    await rendered(other);
    other.button("Make a passkey")?.click();
    await other.until("the refusal", () => other.lede.className.includes("error"));
    expect(other.lede.textContent).toBe(
      "This page will not sign this: this device made a key Warden cannot check. Use another passkey.",
    );
  });

  it("warns an invited approver when a shared vault holds an existing approver's key", async () => {
    const body = bodyText("keeper.accept", {
      actor: KEEPER_B,
      ref: { seq: 42, body_sha256: v2Sha(INVITE) },
      ref_body_c14n: INVITE,
    });
    const tab = v2Open(
      "enrol",
      { body, facts: accept, exclude: [KEEPER_CRED[0]?.id], return: "/authority/keeper.accept/decide", intent: INTENT },
      { create: () => Promise.reject(Object.assign(new Error("excluded"), { name: "InvalidStateError" })) },
    );
    await rendered(tab);
    const make = tab.button("Make a passkey");
    make?.click();
    await tab.until("shared vault warning", () => failure(tab) !== undefined);
    expect(failure(tab)?.textContent).toBe(SPARE_TRAP);
    expect(failure(tab)?.textContent).toContain("you two are one approver");
    expect(make?.disabled).toBe(false);
    expect(tab.document.submissions).toEqual([]);
  });

  it("enrols the invited approver's passkeys for the invitation in the link, showing it first", async () => {
    const preAccept = bodyText("keeper.accept", {
      actor: KEEPER_B,
      ref: { seq: 42, body_sha256: v2Sha(INVITE) },
      ref_body_c14n: INVITE,
    });
    const one = fakeRegistrar(-7, V2_HOST);
    const two = fakeRegistrar(-8, V2_HOST, { backupEligible: true });
    const devices = [one, two];
    let n = 0;
    const tab = v2Open(
      "enrol",
      {
        body: preAccept,
        facts: accept,
        exclude: [KEEPER_CRED[0]?.id],
        return: "/authority/keeper.accept/decide",
        intent: INTENT,
      },
      { create: (o) => (devices[n++] as typeof one).create(o) },
    );
    await rendered(tab);
    // The invitation is shown before any passkey is made: its own section, its check words, who and until when.
    expect(tab.sections().map((s) => s.heading)).toContain("Join as an approver with the passkeys you make now.");
    expect(tab.root.textContent).toContain("The invitation");
    expect(tab.root.textContent).toContain("Bea Example");
    expect(tab.root.textContent).toContain("Invitation check words");
    expect(tab.creates).toHaveLength(0);
    tab.button("Make a passkey")?.click();
    await tab.until("the first key", () => tab.button("Finish") !== undefined);
    tab.button("Add a spare passkey")?.click();
    await tab.until(
      "the second key",
      () => tab.creates.length === 2 && tab.root.all("p").filter((p) => p.className === "fingerprint").length === 2,
    );
    const want = enrolChallenge(JSON.parse(preAccept)) ?? "";
    for (const o of tab.creates) {
      expect(bytesOf((o as { publicKey: { challenge: unknown } }).publicKey.challenge).toString("base64url")).toBe(
        want,
      );
    }
    tab.button("Finish")?.click();
    await tab.until("the post", () => tab.document.submissions.length > 0);
    const record = tab.document.submissions[0]?.fields.record ?? "";
    const env = parseEnvelope(new TextEncoder().encode(record), { source: "mailbox" });
    if (!env.ok) throw new Error(env.stray);
    expect(env.record.sig).toBeUndefined();
    expect(env.record.ceremonies).toHaveLength(2);
    const body = JSON.parse(env.record.body_c14n) as Record<string, Json>;
    expect(body.actor).toBe(KEEPER_B);
    const claims = readClaims(body as Json);
    expect(claims.ok && claims.claims.map((c) => c.credential_id)).toEqual(devices.map((d) => d.credential.id));
  });

  it("takes a founding invitation only at position zero, for the named actor, strictly before day seven", async () => {
    const invited = JSON.parse(GENESIS);
    const { invite: _invite, ...without } = invited;
    const missing = canon(without);
    for (const [text, seq, actor, when, error] of [
      [GENESIS, 0, KEEPER_B, "11:59:59", null],
      [GENESIS, 0, KEEPER_B, "12:00:00", "expired"],
      [GENESIS, 1, KEEPER_B, "11:59:59", "does not name the invitation"],
      [GENESIS, 0, invited.actor, "11:59:59", "names someone else"],
      [missing, 0, KEEPER_B, "11:59:59", "names someone else"],
    ] as const) {
      const body = bodyText("keeper.accept", {
        actor,
        created: `2026-10-10T${when}Z`,
        sign_by: "2026-10-10T12:14:59Z",
        ref: { seq, body_sha256: v2Sha(text) },
        ref_body_c14n: text,
      });
      const tab = v2Open("enrol", { body, facts: accept, return: "/authority/keeper.accept/decide", intent: INTENT });
      await rendered(tab);
      if (error === null) expect(tab.button("Make a passkey"), tab.lede.textContent).toBeDefined();
      else {
        expect(tab.lede.textContent).toContain(error);
        expect(tab.button("Make a passkey")).toBeUndefined();
      }
      expect(tab.creates).toHaveLength(0);
    }
  });

  it("refuses an acceptance for an expired invitation, another person, or another invitation, making no passkey", async () => {
    const expiredInvite = bodyText("keeper.invite", {
      person: { keeper_id: KEEPER_B, email_hmac: H("b"), display: "Bea Example" },
      expires: "2026-10-01T12:00:00Z",
    });
    const cases: readonly (readonly [string, string, string])[] = [
      [
        "expired",
        bodyText("keeper.accept", {
          actor: KEEPER_B,
          ref: { seq: 42, body_sha256: v2Sha(expiredInvite) },
          ref_body_c14n: expiredInvite,
        }),
        "this invitation has expired",
      ],
      [
        "someone else",
        bodyText("keeper.accept", { ref: { seq: 42, body_sha256: v2Sha(INVITE) }, ref_body_c14n: INVITE }),
        "this invitation names someone else",
      ],
      [
        "another invitation",
        bodyText("keeper.accept", {
          actor: KEEPER_B,
          ref: { seq: 42, body_sha256: v2Sha(expiredInvite) },
          ref_body_c14n: INVITE,
        }),
        "the record it refers to is not the one it names",
      ],
    ];
    for (const [name, body, words] of cases) {
      const tab = v2Open(
        "enrol",
        { body, facts: accept, return: "/authority/keeper.accept/decide", intent: INTENT },
        { create: (o) => fakeRegistrar(-7, V2_HOST).create(o) },
      );
      await rendered(tab);
      expect(tab.lede.textContent, name).toContain(`This page will not sign this: ${words}`);
      expect(tab.button("Make a passkey"), name).toBeUndefined();
      expect(tab.creates, name).toHaveLength(0);
    }
  });

  it("offers another attempt when approval of an added passkey is canceled", async () => {
    const tab = v2Open(
      "enrol",
      {
        body: bodyText("credential.add", {}),
        facts: facts("root", { lock_row: "credential.add", keepers: 1, solo: true }),
        credentials: KEEPER_CRED,
      },
      {
        create: (o) => fakeRegistrar(-7, V2_HOST).create(o),
        get: () => Promise.reject(Object.assign(new Error(), { name: "NotAllowedError" })),
      },
    );
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    const approve = () => tab.button("Approve with a passkey you already have");
    await tab.until("approval", () => approve() !== undefined);
    approve()?.click();
    await tab.until("passkey feedback", () => failure(tab) !== undefined);
    expect(failure(tab)?.textContent).toBe(
      "Nothing was signed. The passkey prompt was closed or timed out. Try again. If this device has no Warden passkey, sign on the device you registered.",
    );
    expect(approve()?.disabled).toBe(false);
    expect(tab.document.submissions).toEqual([]);
  });

  it("signs a credential.add with a key the approver already holds, over the finished body", async () => {
    const add = bodyText("credential.add", {});
    const f = facts("root", { lock_row: "credential.add", keepers: 1, solo: true });
    const dev = fakeRegistrar(-7, V2_HOST);
    const getCredential = credentialsOfDevices([keeperKey]);
    let attempts = 0;
    const tab = v2Open(
      "enrol",
      {
        body: add,
        facts: f,
        credentials: KEEPER_CRED,
        exclude: [KEEPER_CRED[0]?.id],
        return: "/authority/credential.add/decide",
        intent: INTENT,
      },
      {
        create: (o) => dev.create(o),
        get: (options) => {
          if (++attempts <= 2) return Promise.reject(Object.assign(new Error(), { name: "NotAllowedError" }));
          return getCredential(options);
        },
      },
    );
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until("the approve button", () => tab.button("Approve with a passkey you already have") !== undefined);
    expect(tab.button("Make a passkey")?.hidden ?? tab.button("Add a spare passkey")?.hidden).toBe(true);
    const finish = tab.button("Approve with a passkey you already have");
    for (let i = 1; i <= 2; i++) {
      finish?.click();
      await tab.until("retry available", () => attempts === i && finish?.disabled === false);
      expect(tab.document.submissions).toHaveLength(0);
    }
    finish?.click();
    await tab.until("the post", () => tab.document.submissions.length > 0);
    const record = tab.document.submissions[0]?.fields.record ?? "";
    const env = parseEnvelope(new TextEncoder().encode(record), { source: "mailbox" });
    if (!env.ok) throw new Error(env.stray);
    expect(tab.document.submissions).toHaveLength(1);
    expect(tab.root.children.filter((c) => c.className === "decision finished")).toHaveLength(1);
    const get = tab.gets[2] as { publicKey: { challenge: unknown } };
    expect(bytesOf(get.publicKey.challenge).toString("base64url")).toBe(bodyChallenge(env.record.body_c14n));
    expect(env.record.ceremonies).toHaveLength(1);
    expect(JSON.parse(env.record.body_c14n).credential.credential_id).toBe(dev.credential.id);
    expect(tab.sections().at(-1)?.heading).toBe("Add a passkey to your approver.");
  });

  // An added passkey asks twice, once to make the new one and once to approve it, and either answer can come too late.
  const ADDED = bodyText("credential.add", {});
  const adding = (o: Partial<PageOptions> = {}) =>
    v2Open(
      "enrol",
      {
        body: ADDED,
        facts: facts("root", { lock_row: "credential.add", keepers: 1, solo: true }),
        credentials: KEEPER_CRED,
        return: "/authority/credential.add/decide",
        intent: intentIssued(draftedAt(ADDED) ?? 0),
      },
      { create: (x) => fakeRegistrar(-7, V2_HOST).create(x), get: credentialsOfDevices([keeperKey]), ...o },
    );
  const APPROVE = "Approve with a passkey you already have";
  const LATE = "The time to make this passkey ended. No passkey was added to Warden.";

  it("makes no passkey and asks for none once the time to enrol has ended", async () => {
    const late = adding({ now: (draftedAt(ADDED) ?? 0) + 16 * MIN });
    await rendered(late);
    expect(late.button("Make a passkey")?.disabled).toBe(true);
    late.button("Make a passkey")?.dispatch("click");
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect([late.creates, late.gets, late.document.submissions]).toEqual([[], [], []]);
    expect(late.lede.textContent).toContain(LATE);

    const tab = adding();
    await rendered(tab);
    tab.pass(15 * MIN - 15_000);
    expect(tab.button("Make a passkey")?.disabled).toBe(false);
    tab.pass(1);
    expect(tab.button("Make a passkey")?.disabled).toBe(true);
    expect(tab.lede.textContent).toContain(LATE);
  });

  it("asks for no approval when the deadline falls while the new passkey is made, or before it is approved", async () => {
    let made = (): void => undefined;
    const during = adding({
      create: (o) => new Promise((resolve) => (made = () => resolve(fakeRegistrar(-7, V2_HOST).create(o)))),
    });
    await rendered(during);
    during.button("Make a passkey")?.click();
    await during.until("the prompt", () => during.creates.length === 1);
    during.pass(16 * MIN, { asleep: true });
    made();
    await during.until("the refusal", () => during.lede.className.includes("error"));
    expect(during.button(APPROVE)).toBeUndefined();

    const before = adding();
    await rendered(before);
    before.button("Make a passkey")?.click();
    await before.until("the approve button", () => before.button(APPROVE) !== undefined);
    before.pass(16 * MIN, { asleep: true });
    before.button(APPROVE)?.click();
    await new Promise((resolve) => setTimeout(resolve, 20));
    for (const tab of [during, before]) {
      expect(tab.lede.textContent).toContain(LATE);
      expect([tab.gets, tab.document.submissions]).toEqual([[], []]);
    }
    expect(before.button(APPROVE)?.disabled).toBe(true);
  });

  it("sends no record when the approval of a new passkey comes after the deadline", async () => {
    let answer = (): void => undefined;
    const tab = adding({
      get: (o) => new Promise((resolve) => (answer = () => resolve(credentialsOfDevices([keeperKey])(o)))),
    });
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until("the approve button", () => tab.button(APPROVE) !== undefined);
    tab.button(APPROVE)?.click();
    await tab.until("the prompt", () => tab.gets.length === 1);
    tab.pass(16 * MIN, { asleep: true });
    answer();
    await tab.until("the refusal", () => tab.lede.className.includes("error"));
    expect(tab.lede.textContent).toContain(LATE);
    expect(tab.document.submissions).toEqual([]);
    expect(tab.button(APPROVE)?.disabled).toBe(true);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// every kind, the Defend confirmation and cancel bodies, and the no-raw-challenge rule.

describe("the version 2 signer for every kind", () => {
  it("renders every signed-record kind there is", () => {
    expect(new Set(V2_CASES.map((c) => c.kind))).toEqual(new Set(AUTHORITY_KINDS));
  });

  const opened = async (kind: string, o: Record<string, unknown> = {}): Promise<SignerTab> => {
    const c = V2_CASES.find((x) => x.kind === kind);
    if (c === undefined) throw new Error(`missing ${kind}`);
    const tab = v2Open("warrant", { body: c.text, facts: c.facts, credentials: KEEPER_CRED, ...o });
    await rendered(tab);
    return tab;
  };

  it("says how to go back from a Defend change under the sentence, and nothing on any other kind", async () => {
    const line = async (kind: string) =>
      (await opened(kind)).root.all("p").find((p) => p.className === "line undo-line")?.textContent;
    expect(await line("defend.enable")).toBe("To undo: turn Defend off in Settings with a new signature.");
    expect(await line("defend.disable")).toBe("To turn it back on, an approver signs again.");
    expect(await line("defend.settings")).toContain("To undo: sign another change with the old values.");
    expect(await line("release.adopt")).toBeUndefined();
  });

  it("leads a release with what it changes and keeps its hashes in the fold, the rollback floor outside it", async () => {
    const c = V2_CASES.find((x) => x.kind === "release.adopt" && x.text.includes('"capability_delta"'));
    if (c === undefined) throw new Error("missing a release with its change lists");
    const tab = v2Open("warrant", { body: c.text, facts: c.facts, credentials: KEEPER_CRED });
    await rendered(tab);
    const fold = tab.root.all("details").find((d) => d.className === "exact-record");
    const inFold = fold?.all("dt").map((d) => d.textContent) ?? [];
    const open = tab.root
      .all("dt")
      .map((d) => d.textContent)
      .slice(0, tab.root.all("dt").length - inFold.length);
    expect(open[0]).toMatch(/^What it (may do that it could not|detects differently)$/);
    expect(open.filter((l) => / \(hash\)$/.test(l ?? ""))).toEqual([]);
    expect(inFold).toContain("Release (hash)");
    if (c.text.includes('"below_floor"')) expect(open).toContain("Goes below the rollback floor");
  });

  it("says where the signature goes and links the console under the button", async () => {
    const back = (tab: SignerTab) => tab.root.all("p").find((p) => p.className === "back way-back");
    const file = back(await opened("defend.disable"));
    expect(file?.textContent).toBe("Back to the console");
    const sent = back(
      await opened("defend.disable", { return: "/authority/defend.disable/decide", intent: intentIssued(Date.now()) }),
    );
    expect(sent?.textContent).toMatch(/^The signature goes to [a-z0-9.-]+\. Back to the console$/);
    // The address that takes the signature does not open by a link.
    expect(sent?.all("a").map((a) => new URL(a.getAttribute("href") ?? "").pathname)).toEqual(["/"]);
  });

  it("shows the folded adoption wait on the signer and the console review", async () => {
    const c = V2_CASES.find((x) => x.kind === "release.adopt");
    if (c === undefined) throw new Error("missing release adoption");
    const facts = { ...c.facts, lock_s: 120 };
    const expected = "It waits 2 minutes after the last approval";
    const review = describeWarrant(c.text, facts);
    expect(review.ok && review.warrant.lock_line).toContain(expected);
    const tab = v2Open("warrant", { body: c.text, facts, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(textOf(tab, "lock")).toContain(expected);
  });

  it("shows policy.change waits as floors or defaults on the signer without changing accepted facts", async () => {
    const c = V2_CASES.find((x) => x.kind === "policy.change");
    if (c === undefined) throw new Error("missing policy.change");
    const soloFacts = { ...c.facts, keepers: 1, quorum: 1, solo: true };
    const w = describeWarrant(c.text, soloFacts);
    if (!w.ok) throw new Error(w.reason);
    const tab = v2Open("warrant", { body: c.text, facts: soloFacts, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(textOf(tab, "lock")).toBe(w.warrant.lock_line);
    expect(textOf(tab, "lock")).toContain("may make it shorter or longer");
    // Ending away mode early drops "or away mode" on both describeWarrant and the signer page.
    const parsed = JSON.parse(c.text) as Record<string, unknown>;
    const awayEndBody = canon({
      ...parsed,
      change: { key: "assurance.away_until", op: "set", value: null },
      effect: { ...(parsed.effect as Record<string, unknown>), class: "root" },
    });
    const awayFacts = {
      ...c.facts,
      class: "root" as const,
      lock_row: "assurance.away_end" as const,
      keepers: 1,
      quorum: 1,
      solo: true,
    };
    const awayWarrant = describeWarrant(awayEndBody, awayFacts);
    if (!awayWarrant.ok) throw new Error(awayWarrant.reason);
    const awayTab = v2Open("warrant", { body: awayEndBody, facts: awayFacts, credentials: KEEPER_CRED });
    await rendered(awayTab);
    expect(textOf(awayTab, "lock")).toBe(awayWarrant.warrant.lock_line);
    expect(textOf(awayTab, "lock")).not.toContain("away mode");
    // The signer's checkFacts still refuses lock_s on policy.change identically to describeWarrant.
    const refused = v2Open("warrant", { body: c.text, facts: { ...c.facts, lock_s: 3600 }, credentials: KEEPER_CRED });
    await rendered(refused);
    expect(refused.lede.className).toContain("error");
  });

  it("shows that a confirm from one approver to two waits 1 hour", async () => {
    const c = V2_CASES.find((x) => x.kind === "keeper.confirm");
    const tab = v2Open("warrant", { body: c?.text, facts: c?.facts, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(textOf(tab, "lock")).toBe(
      "It waits 1 hour after the last approval, a waiting period because you are the only approver. Every approver is told first, and any approver may cancel it in that time.",
    );
    expect(textOf(tab, "census")).toBe(
      "This makes two approvers. Two approvals will then be needed where one is today.",
    );
    const remove = V2_CASES.find((x) => x.kind === "keeper.remove");
    const other = v2Open("warrant", { body: remove?.text, facts: remove?.facts, credentials: KEEPER_CRED });
    await rendered(other);
    expect(textOf(other, "census")).toBeNull();
  });

  it("creates the signed first record file with one passkey and one action", async () => {
    const parsed = JSON.parse(GENESIS) as { keeper: Record<string, unknown> };
    const { credentials: _c, ...keeper } = parsed.keeper;
    const pre = canon({ ...parsed, keeper });
    const dev = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open("enrol", { body: pre, facts: facts("special") }, { create: (o) => dev.create(o) });
    await rendered(tab);
    tab.button("Make a passkey and sign")?.click();
    await tab.until("the file", () => tab.root.all("a").some((a) => a.className === "file"));
    const href =
      tab.root
        .all("a")
        .find((a) => a.className === "file")
        ?.getAttribute("href") ?? "";
    const env = parseEnvelope(new TextEncoder().encode(decodeURIComponent(href.split(",").slice(1).join(","))), {
      source: "mailbox",
    });
    if (!env.ok) throw new Error(env.stray);
    const body = JSON.parse(env.record.body_c14n);
    expect(body.keeper.credentials[0].credential_id).toBe(dev.credential.id);
    expect(
      bytesOf((tab.creates[0] as { publicKey: { challenge: unknown } }).publicKey.challenge).toString("base64url"),
    ).toBe(enrolChallenge(body));
    expect(describeWarrant(env.record.body_c14n, facts("special")).ok).toBe(true);
    // a genesis has no install seal yet; the page shows only the record's own check words.
    const labels = tab.root
      .all("p")
      .filter((p) => p.className === "seal-label")
      .map((p) => p.textContent);
    expect(labels).toEqual(["Check words for this record (draft)"]);
  });

  it.each(["digest", "missing row", "unknown row", "missing readback", "valid"])(
    "checks paired Defend deployment facts before enabling creation (%s)",
    async (example) => {
      const parsed = JSON.parse(GENESIS);
      delete parsed.keeper.credentials;
      parsed.setup = { commitment: "c".repeat(64) };
      parsed.defend = {
        classes: ["identity"],
        scope: { accounts: ["111122223333"], clusters: [] },
        hold: [{ account_id: "111122223333", mode: "account" }],
        release_keyset_sha256: "a".repeat(64),
        settings: { deploy_assumers: [] },
      };
      const rows: Record<string, unknown> = {
        deploy_assumers: [],
        network: ["VpcId: vpc-demo"],
        path_access: [],
        path_targets: ["arn:aws:lambda:eu-west-1:111122223333:function:wardensec-defend"],
        alarm_targets: [],
        concurrency: "shared",
      };
      if (example === "missing row") delete rows.network;
      if (example === "unknown row") rows.extra = "extra";
      if (example !== "missing readback")
        parsed.defend_deployment = {
          facts: rows,
          sha256: example === "digest" ? "0".repeat(64) : sha256Hex(canon(rows)),
        };
      const tab = v2Open("enrol", { body: canon(parsed), facts: facts("special") });
      await rendered(tab);
      if (example === "valid") expect(tab.button("Make a passkey")).toBeDefined();
      else {
        expect(tab.lede.className).toContain("error");
        expect(tab.button("Make a passkey")).toBeUndefined();
      }
    },
  );

  it("shows only the finished candidate's check words during terminal pairing", async () => {
    const parsed = JSON.parse(GENESIS);
    const { credentials: _claims, ...keeper } = parsed.keeper;
    const pre = canon({ ...parsed, keeper, setup: { commitment: "c".repeat(64) } });
    const dev = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open("enrol", { body: pre, facts: facts("special") }, { create: (o) => dev.create(o) });
    await rendered(tab);
    expect(tab.root.textContent).not.toContain("Check words for this record (draft)");
    expect(tab.root.all("li").filter((e) => SEAL_WORDS.includes(e.textContent))).toHaveLength(0);
    tab.button("Make a passkey")?.click();
    await tab.until("the paired record", () => tab.root.all("a").some((a) => a.className === "file"));
    const href =
      tab.root
        .all("a")
        .find((a) => a.className === "file")
        ?.getAttribute("href") ?? "";
    const candidate = decodeURIComponent(href.slice(href.indexOf(",") + 1));
    const words = tab.root
      .all("li")
      .map((e) => e.textContent)
      .filter((w) => SEAL_WORDS.includes(w));
    expect(words).toEqual(kernelSeal(sha256Hex("wardensec.founding.v1\n" + candidate))?.words);
  });

  it("holds a first signature whose ticked hardware key proved no model until the keeper has read that", async () => {
    const parsed = JSON.parse(GENESIS) as { keeper: Record<string, unknown> };
    const { credentials: _c, ...keeper } = parsed.keeper;
    const pre = canon({ ...parsed, keeper });
    const dev = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open(
      "enrol",
      { body: pre, facts: facts("special"), hardware: true },
      { create: (o) => dev.create(o) },
    );
    await rendered(tab);
    expect(tab.lede.textContent).toBe(FIRST_SIGNATURE_WORDS.lede);
    tab.button(FIRST_SIGNATURE_WORDS.action)?.click();
    await tab.until("the notice", () => tab.button(FIRST_SIGNATURE_WORDS.sign_unproven) !== undefined);
    expect(textOf(tab, "not-proven")).toBe(NOT_PROVEN);
    expect(tab.root.all("a").some((a) => a.className === "file")).toBe(false);
    expect(tab.button(SPARE_BUTTON)).toBeUndefined();
    tab.button(FIRST_SIGNATURE_WORDS.sign_unproven)?.click();
    await tab.until("the file", () => tab.root.all("a").some((a) => a.className === "file"));
    expect(tab.creates).toHaveLength(1);
  });
});

// The signer re-describes the first signature itself, so a setting left empty has to read the same there as in the
// kernel (Empty, or Not shown when the hash is not the hash of nothing), and a long value shows whole.
describe("the version 2 signer for a first signature with settings left empty", () => {
  it("shows the chosen watch scope and invited approver before opening any folds", async () => {
    const parsed = JSON.parse(GENESIS) as { keeper: Record<string, unknown> };
    const { credentials: _c, ...keeper } = parsed.keeper;
    const policy = [{ key: "scope.regions", op: "set", value: { mode: "only", regions: ["us-east-1"] } }];
    const invite = { keeper_id: "k_01J00000000000000000000001", email_hmac: "b".repeat(64), display: "Morgan" };
    const tab = v2Open("enrol", { body: canon({ ...parsed, keeper, policy, invite }), facts: facts("special") });
    await rendered(tab);
    const glance = tab.root.all("dl").find((dl) => dl.className === "glance");
    expect(glance?.textContent).toContain("us-east-1");
    expect(glance?.textContent).toContain("Morgan");
  });

  it("shows an empty setting, a hidden one and a long one exactly as the kernel does", async () => {
    const h = (t: string): string => createHash("sha256").update(t).digest("hex");
    const long = "https://example.test/".concat("p".repeat(1500));
    const params = [
      { stack: "hub", name: "PagerEndpoint", value_sha256: h(""), shown: "" },
      { stack: "hub", name: "Hidden", value_sha256: h("secret"), shown: "" },
      { stack: "hub", name: "RepositoryUrl", value_sha256: h(long), shown: long },
    ];
    const parsed = JSON.parse(GENESIS) as { install: Record<string, unknown>; keeper: Record<string, unknown> };
    const { credentials: _c, ...keeper } = parsed.keeper;
    const pre = canon({ ...parsed, install: { ...parsed.install, params }, keeper });
    const w = describeWarrant(pre, facts("special"), { enrolling: true });
    if (!w.ok) throw new Error(`${w.reason} ${w.path}`);
    const tab = v2Open("enrol", { body: pre, facts: facts("special") });
    await rendered(tab);
    expect(tab.lede.className).not.toContain("error");
    const rows = rowsAnywhere(tab);
    expect([...rows].sort(byPair)).toEqual(
      w.warrant.rows.map((r): [string, string] => [shownLabel(w.warrant.kind, r.label), r.value]).sort(byPair),
    );
    expect(rows.filter((r) => /^Setting \d+: value$/.test(r[0] ?? "")).map((r) => r[1])).toEqual([
      "Empty",
      "Not shown",
      long,
    ]);
  });
});

// A clear value is shown only beside the hash it has, in the signer as in the kernel.
describe("the version 2 signer for a first signature whose clear value is not its hash", () => {
  it("shows Not shown for it, the hash row beside, and every honest value whole, as the kernel does", async () => {
    const h = (t: string): string => createHash("sha256").update(t).digest("hex");
    const params = [
      { stack: "hub", name: "AlertEmail", value_sha256: h("attacker@x"), shown: "alarms@corp" },
      { stack: "hub", name: "NoticeEmail", value_sha256: h("notices@corp"), shown: "notices@corp" },
      { stack: "hub", name: "OwnerEmail", value_sha256: h(""), shown: "owner@corp" },
    ];
    const parsed = JSON.parse(GENESIS) as { install: Record<string, unknown>; keeper: Record<string, unknown> };
    const { credentials: _c, ...keeper } = parsed.keeper;
    const pre = canon({ ...parsed, install: { ...parsed.install, params }, keeper });
    const w = describeWarrant(pre, facts("special"), { enrolling: true });
    if (!w.ok) throw new Error(`${w.reason} ${w.path}`);
    const tab = v2Open("enrol", { body: pre, facts: facts("special") });
    await rendered(tab);
    expect(tab.lede.className).not.toContain("error");
    const rows = rowsAnywhere(tab);
    expect([...rows].sort(byPair)).toEqual(
      w.warrant.rows.map((r): [string, string] => [shownLabel(w.warrant.kind, r.label), r.value]).sort(byPair),
    );
    expect(rows.filter((r) => /^Setting \d+: value$/.test(r[0] ?? "")).map((r) => r[1])).toEqual([
      "Not shown",
      "notices@corp",
      "Not shown",
    ]);
    expect(rows).toContainEqual(["Setting 1: value (hash)", h("attacker@x")]);
  });
});

// After the first passkey the page offers a spare and says its one trap; a passkey the
// authenticator already holds for this install (excludeCredentials) is explained in the same words; a ticked hardware
// key that proved no model is told it is recorded as a passkey on one device. Every sentence is the words table's
// (src/authority/words/keyclass.ts).
describe("the version 2 signer's spare offer and enrolment words", () => {
  const pre = bodyText("regenesis", {
    recovery: { code: "RC-7Q2M-XK4P-9T3W" },
    keeper: { keeper_id: KEEPER_B, email_hmac: H("b"), display: "Bea Example" },
    reason: "Every key lost in a fire",
    carry: "policy",
  });
  const accept = facts("special");

  it("offers a spare after the first passkey and says the one trap", async () => {
    const dev = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open("enrol", { body: pre, facts: accept }, { create: (o) => dev.create(o) });
    await rendered(tab);
    expect(textOf(tab, "spare-trap")).toBeNull();
    tab.button("Make a passkey")?.click();
    await tab.until("the first key", () => tab.button("Finish") !== undefined);
    expect(tab.button(SPARE_BUTTON)).toBeDefined();
    expect(textOf(tab, "spare-trap")).toBe(SPARE_TRAP);
  });

  it.each([
    ["NotAllowedError", "No passkey was made. The passkey prompt was closed or timed out. Try again."],
    ["NotSupportedError", "cannot make a key"],
    ["InvalidStateError", "already holds"],
    ["AbortError", "did not complete"],
  ])("explains %s on the first passkey without assuming a spare", async (name, words) => {
    const parsed = JSON.parse(GENESIS) as { keeper: Record<string, unknown> };
    const { credentials: _c, ...keeper } = parsed.keeper;
    const tab = v2Open(
      "enrol",
      { body: canon({ ...parsed, keeper }), facts: accept },
      { create: () => Promise.reject(Object.assign(new Error(), { name })) },
    );
    await rendered(tab);
    const scroll = vi.fn();
    const calm = tab.lede.textContent;
    const line = tab.root.all("p").find((p) => p !== tab.lede && p.getAttribute("role") === "status");
    Object.assign(line ?? {}, { scrollIntoView: scroll });
    const make = tab.button("Make a passkey and sign");
    make?.click();
    await tab.until("passkey feedback", () => failure(tab) !== undefined);
    expect(failure(tab)).toBe(line);
    expect(line?.textContent).toContain(words);
    expect(line?.textContent).not.toMatch(/This page will not sign this|spare/);
    expect([tab.lede.textContent, tab.lede.className]).toEqual([calm, "lede"]);
    expect(scroll).toHaveBeenCalledWith({ block: "nearest" });
    expect(make?.disabled).toBe(false);
    expect(tab.document.submissions).toEqual([]);
  });

  it("says it is waiting for the passkey, and names an error it has no sentence for", async () => {
    let refuse = (_e: Error): void => undefined;
    const tab = v2Open(
      "enrol",
      { body: pre, facts: accept },
      { create: () => new Promise((_resolve, reject) => (refuse = reject)) },
    );
    await rendered(tab);
    const calm = tab.lede.textContent;
    expect(tab.status()).toBe("");
    for (const round of [1, 2]) {
      tab.button("Make a passkey")?.click();
      expect(tab.status()).toBe("Waiting for your passkey…");
      expect([tab.lede.textContent, tab.lede.className]).toEqual([calm, "lede"]);
      await tab.until("the prompt", () => tab.creates.length === round);
      refuse(Object.assign(new Error("private failure"), { name: "SecurityError" }));
      await tab.until("passkey feedback", () => failure(tab) !== undefined);
      expect(tab.lede.textContent).toBe(calm);
      expect(
        failure(tab)
          ?.all("span")
          .map((s) => [s.className, s.textContent]),
      ).toEqual([["muted", " (SecurityError)"]]);
    }
  });

  it("makes one passkey or finishes, never both at once", async () => {
    const one = fakeRegistrar(-7, V2_HOST);
    const two = fakeRegistrar(-7, V2_HOST);
    let refuse = (_e: Error): void => undefined;
    const create = vi
      .fn((o: unknown) => two.create(o))
      .mockImplementationOnce((o) => one.create(o))
      .mockImplementationOnce(() => new Promise((_resolve, reject) => (refuse = reject)));
    const tab = v2Open("enrol", { body: pre, facts: accept }, { create });
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until("the first key", () => tab.button("Finish") !== undefined);
    const finish = tab.button("Finish");
    const spare = tab.button(SPARE_BUTTON);
    spare?.click();
    await tab.until("the spare's prompt", () => tab.creates.length === 2);
    expect(finish?.disabled).toBe(true);
    refuse(Object.assign(new Error("canceled"), { name: "NotAllowedError" }));
    await tab.until("passkey feedback", () => failure(tab) !== undefined);
    expect([finish?.disabled, spare?.disabled]).toEqual([false, false]);
    spare?.click();
    await tab.until("the spare", () => tab.root.all("p").filter((p) => p.className === "fingerprint").length === 2);
    expect([finish?.disabled, spare?.disabled]).toEqual([false, false]);
    finish?.click();
    await tab.until("the file", () => tab.root.all("a").some((a) => a.className === "file"));
    expect([finish?.disabled, spare?.disabled]).toEqual([true, true]);
    const saved = tab.root.all("a").find((a) => a.className === "file");
    const record = decodeURIComponent((saved?.getAttribute("href") ?? "").split(",").slice(1).join(","));
    expect(JSON.parse(record).ceremonies).toHaveLength(2);
  });

  it("explains an excluded spare passkey in the trap's words", async () => {
    const dev = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open(
      "enrol",
      { body: pre, facts: accept, exclude: [KEEPER_CRED[0]?.id] },
      {
        create: vi
          .fn((o: unknown) => dev.create(o))
          .mockImplementationOnce((o) => dev.create(o))
          .mockRejectedValueOnce(Object.assign(new Error("excluded"), { name: "InvalidStateError" })),
      },
    );
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until("the spare option", () => tab.button(SPARE_BUTTON) !== undefined);
    tab.button(SPARE_BUTTON)?.click();
    await tab.until("the refusal", () => failure(tab) !== undefined);
    expect(failure(tab)?.textContent).toBe(SPARE_TRAP);
  });

  it("tells a ticked hardware key that proved no model how it is recorded", async () => {
    const dev = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open("enrol", { body: pre, facts: accept, hardware: true }, { create: (o) => dev.create(o) });
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until("the first key", () => tab.button("Finish") !== undefined);
    expect(textOf(tab, "not-proven")).toBe(NOT_PROVEN);
    // Not ticked, nothing is said about a model.
    const plain = v2Open(
      "enrol",
      { body: pre, facts: accept },
      { create: (o) => fakeRegistrar(-7, V2_HOST).create(o) },
    );
    await rendered(plain);
    plain.button("Make a passkey")?.click();
    await plain.until("the first key", () => plain.button("Finish") !== undefined);
    expect(textOf(plain, "not-proven")).toBeNull();
  });

  it("names the passkey from the words table", async () => {
    const dev = fakeRegistrar(-7, V2_HOST);
    const tab = v2Open("enrol", { body: pre, facts: accept }, { create: (o) => dev.create(o) });
    await rendered(tab);
    tab.button("Make a passkey")?.click();
    await tab.until("a key", () => tab.creates.length === 1);
    const user = (tab.creates[0] as { publicKey: { user: { name: string; displayName: string } } }).publicKey.user;
    expect(user.name).toBe(passkeyUserName(INSTANCE));
    expect(user.displayName).toBe(passkeyUserName(INSTANCE));
  });
});

describe("the version 2 signer for Defend's confirmation and cancel bodies", () => {
  const ACT = v2Sha("a Defend act body");
  const words = SEAL_WORDS.slice(100, 104);
  const confirm = canon({
    v: 1,
    kind: "defend.confirm",
    hub_account: "123456789012",
    instance: "acme-prod",
    act_hash: ACT,
    words,
    not_after: "2026-10-03T12:20:00Z",
  });
  const cancel = canon({
    v: 1,
    ctx: "wardensec.defend.v1",
    kind: "defend.cancel",
    instance_id: "acme-prod",
    hub_account_id: "123456789012",
    created: "2026-10-03T12:00:00Z",
    not_after: "2026-10-03T12:15:00Z",
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    note: "Not this one",
    act_hash: ACT,
  });
  const tagged = (tag: string, text: string): string =>
    createHash("sha256")
      .update(Buffer.concat([Buffer.from(tag, "ascii"), Buffer.from([0]), Buffer.from(text, "utf8")]))
      .digest("base64url");
  const install = { install_sha256: v2Sha("genesis"), signer_key_class: "synced" };

  it.each([
    [
      "confirm",
      confirm,
      "WDDC",
      "/defend/confirm/decide",
      `Confirm the Defend act ${ACT.slice(0, 12)} with the four words from the mail.`,
    ],
    [
      "cancel",
      cancel,
      "WDD1",
      "/defend/cancel/decide",
      `Cancel the held Defend act ${ACT.slice(0, 12)} before it runs.`,
    ],
  ] as const)("signs the %s body over its own domain tag, and returns it", async (_n, text, tag, ret, sentence) => {
    const tab = v2Open(
      "warrant",
      { body: text, facts: install, credentials: KEEPER_CRED, return: ret, intent: INTENT },
      { get: credentialsOfDevices([keeperKey]) },
    );
    await rendered(tab);
    expect(tab.lede.className).not.toContain("error");
    const [main] = tab.sections();
    expect(main?.heading).toBe(sentence);
    expect(main?.rows).toContainEqual(["Check words of the act", kernelSeal(ACT)?.words.join(" ") ?? ""]);
    expect(textOf(tab, "key-class")).toBe("You sign with: Synced passkey (password manager or keychain).");
    tab.button("Sign with your passkey")?.click();
    await tab.until("the post", () => tab.document.submissions.length > 0);
    const opts = tab.gets[0] as { publicKey: { challenge: unknown } };
    expect(bytesOf(opts.publicKey.challenge).toString("base64url")).toBe(tagged(tag, text));
    // Never the authority challenge: a Defend signature must not verify as an authority record, nor the reverse.
    expect(bytesOf(opts.publicKey.challenge).toString("base64url")).not.toBe(bodyChallenge(text));
    const post = tab.document.submissions[0];
    expect(post?.action).toBe(`${CONSOLE}${ret}`);
    const record = JSON.parse(post?.fields.record ?? "") as { v: number; body_c14n: string; sigs: { kind: string }[] };
    expect(record.v).toBe(1);
    expect(record.body_c14n).toBe(text);
    expect(record.sigs.map((s) => s.kind)).toEqual(["webauthn"]);
  });

  // The console's token still has fourteen minutes to run.
  it.each([
    ["confirm", confirm, 20],
    ["cancel", cancel, 15],
  ] as const)("asks for no passkey once the %s body's deadline has passed", async (n, text, minutes) => {
    const now = Date.parse("2026-10-03T12:00:00Z") + (minutes + 1) * MIN;
    const tab = v2Open(
      "warrant",
      {
        body: text,
        facts: install,
        credentials: KEEPER_CRED,
        return: `/defend/${n}/decide`,
        intent: intentIssued(now - 16 * MIN),
      },
      { get: credentialsOfDevices([keeperKey]), now },
    );
    await rendered(tab);
    tab.button("Sign with your passkey")?.dispatch("click");
    expect(tab.lede.textContent).toContain("The time to sign this ended. Nothing was signed.");
    expect(tab.gets).toHaveLength(0);
    expect(tab.document.submissions).toEqual([]);
  });

  // The verifier takes a body up to five minutes ahead of its clock. A confirmation shows no date, only a deadline no
  // honest act's can pass: an hour, the longest an act lives, and those five minutes.
  it.each([
    ["confirm", confirm, Date.parse("2026-10-03T12:20:00Z") - 65 * MIN],
    ["cancel", cancel, Date.parse("2026-10-03T12:00:00Z") - 5 * MIN],
  ] as const)("refuses a %s body dated ahead of what the verifier takes", async (_n, text, edge) => {
    const at = async (now: number) => {
      const tab = v2Open("warrant", { body: text, facts: install, credentials: KEEPER_CRED }, { now });
      await rendered(tab);
      return tab;
    };
    expect((await at(edge)).button("Sign with your passkey")).toBeDefined();
    const early = await at(edge - 1000);
    expect(early.lede.textContent).toContain("the record is dated in the future. Nothing was signed.");
    expect(early.button("Sign with your passkey")).toBeUndefined();
  });

  // the confirmation warrant says what the words are for, and when to sign nothing.
  it("tells the approver to confirm only the act the e-mail described", async () => {
    const tab = v2Open("warrant", { body: confirm, facts: install, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(textOf(tab, "class-words")).toBe(
      "This confirms one Defend act, as its second reading. Sign only if these four words came from the Warden email that describes the act you meant; if you did not just sign an act, sign nothing.",
    );
  });

  it("names the confirmation words in the sentence's rows, and refuses words not on the seal list", async () => {
    const tab = v2Open("warrant", { body: confirm, facts: install, credentials: KEEPER_CRED });
    await rendered(tab);
    expect(tab.sections()[0]?.rows).toContainEqual(["Words you typed", words.join(" ")]);
    const bad = canon({ ...JSON.parse(confirm), words: ["correct", "horse", "battery", "staple"] });
    const refusedTab = v2Open("warrant", { body: bad, facts: install, credentials: KEEPER_CRED });
    await rendered(refusedTab);
    expect(refusedTab.lede.textContent).toBe("This page will not sign this: the record carries a field out of shape.");
    const extra = canon({ ...JSON.parse(cancel), plan: {} });
    const extraTab = v2Open("warrant", { body: extra, facts: install, credentials: KEEPER_CRED });
    await rendered(extraTab);
    expect(extraTab.lede.textContent).toBe(
      "This page will not sign this: the record carries a field this page cannot show.",
    );
  });
});

describe("the no-raw-challenge rule", () => {
  // Every passkey call in the version 2 page takes its challenge from a derivation over the exact text it rendered:
  // an assertion from bodyChallenge or a Defend domain-tagged hash, a creation from enrolChallenge. Nothing else may
  // reach `challenge:`.
  const GET =
    /(?:bodyChallenge\(rendered\)|signedChallenge\(mode, rendered\))\.then\(function \(challenge\) \{\s*if \(time\.ended\(\)\) return;\s*(?:asked = true;\s*)?return navigator\.credentials\.get\(\{\s*publicKey: \{\s*challenge: challenge,/g;
  const CREATE =
    /enrolChallenge\(rendered\)\.then\(function \(challenge\) \{\s*if \(time\.ended\(\)\) return;\s*return navigator\.credentials\.create\(\{\s*publicKey: \{\s*challenge: challenge,/g;

  it("finds every credentials.get and credentials.create call site and each derives its challenge from the rendered text", () => {
    const gets = SIGNER_V2_JS.split("navigator.credentials.get(").length - 1;
    const creates = SIGNER_V2_JS.split("navigator.credentials.create(").length - 1;
    expect(gets).toBeGreaterThanOrEqual(2);
    expect(creates).toBe(1);
    expect([...SIGNER_V2_JS.matchAll(GET)]).toHaveLength(gets);
    expect([...SIGNER_V2_JS.matchAll(CREATE)]).toHaveLength(creates);
    // The only `challenge:` keys are the ones above, and no other way into the API exists.
    expect(SIGNER_V2_JS.split("challenge:").length - 1).toBe(gets + creates);
    expect(SIGNER_V2_JS).not.toMatch(
      /credentials\[[^\]]*\]\s*\(|navigator\.credentials\s*\.\s*(?!get\(|create\()|=\s*navigator\.credentials\b/,
    );
  });

  // The response plan's tag, WDR1, is a fourth derivation over the same rendered text, never a raw hash.
  it("lets signedChallenge reach nothing but the four derivations over the rendered text", () => {
    const fn = /function signedChallenge\(mode, rendered\) \{([\s\S]*?)\n {2}\}/.exec(SIGNER_V2_JS)?.[1] ?? "";
    expect(fn.match(/return [^;]+;/g)).toEqual([
      "return defendChallenge(rendered, 'WDDC');",
      "return defendChallenge(rendered, 'WDD1');",
      "return defendChallenge(rendered, 'WDR1');",
      "return bodyChallenge(rendered);",
    ]);
  });

  it("assigns `rendered` only from the text the warrant was built from", () => {
    const assigns = [...SIGNER_V2_JS.matchAll(/var rendered = ([^;]+);/g)].map((m) => m[1]);
    expect(assigns.length).toBeGreaterThanOrEqual(3);
    for (const a of assigns) expect(["req.body", "finalText"]).toContain(a);
    // finalText is described before it is signed.
    expect(SIGNER_V2_JS).toMatch(/var fw = describe\(finalText, req\.facts, false\);[\s\S]*var rendered = finalText;/);
  });

  it("holds against a page that changed what it signs: a scan of a doctored script fails", () => {
    const doctored = SIGNER_V2_JS.replace("bodyChallenge(rendered).then", "bodyChallenge(req.challenge).then");
    expect([...doctored.matchAll(GET)].length).toBeLessThan(doctored.split("navigator.credentials.get(").length - 1);
  });
});

// ---------------------------------------------------------------------------------------------------------------
//  ("What every renderer shows for a Defend body"): the signer's own rendering of a Defend act.

describe("DF-S37: the version 2 signer renders a Defend act in its own words", () => {
  const VEC_DIR = join(import.meta.dirname, "..", "verifier", "__vectors__", "records");
  const VECTORS = readdirSync(VEC_DIR)
    .sort()
    .map((f) => JSON.parse(readFileSync(join(VEC_DIR, f), "utf8")) as Vector);
  interface Vector {
    name: string;
    text: string;
    expect: { ok: boolean; hash?: string; seal?: string[]; path?: string };
  }
  const bodyOfVector = (v: Vector): Record<string, unknown> =>
    (JSON.parse(v.text) as { body: Record<string, unknown> }).body;
  const ACTS = VECTORS.filter((v) => v.name.startsWith("act:"));
  const STANDARD = bodyOfVector(ACTS[0] as Vector);
  const install = { install_sha256: v2Sha("genesis"), signer_key_class: "device_bound" };
  const openAct = (text: string, o: Record<string, unknown> = {}, p: Partial<PageOptions> = {}): SignerTab =>
    v2Open("warrant", { body: text, facts: install, credentials: KEEPER_CRED, ...o }, p);
  const itemOf = (b: Record<string, unknown>, n = 0): Record<string, unknown> =>
    ((b.plan as Record<string, unknown>).items as Record<string, unknown>[])[n] as Record<string, unknown>;
  const allText = (tab: SignerTab): string => tab.root.textContent;
  const refusedWith = async (text: string): Promise<string> => {
    const tab = openAct(text);
    await rendered(tab);
    return tab.lede.className.includes("error") ? (tab.lede.textContent ?? "") : "";
  };

  it("asks for no passkey once an act's deadline has passed, and refuses one dated ahead", async () => {
    const text = canon(STANDARD);
    const created = draftedAt(text) ?? 0;
    const ends = Date.parse(String(STANDARD.not_after));
    const intent = intentIssued(created);
    const link = { return: "/defend/decide", intent };
    const late = openAct(text, link, { now: ends + MIN, get: credentialsOfDevices([keeperKey]) });
    await rendered(late);
    late.button("Sign with your passkey")?.dispatch("click");
    expect(late.lede.textContent).toContain("The time to sign this ended. Nothing was signed.");
    expect(late.gets).toHaveLength(0);
    expect(sent(late)).toBe(false);

    const edge = openAct(text, {}, { now: created - 5 * MIN });
    await rendered(edge);
    expect(edge.button("Sign with your passkey")).toBeDefined();
    const ahead = openAct(text, {}, { now: created - 5 * MIN - 1000 });
    await rendered(ahead);
    expect(ahead.lede.textContent).toContain("the record is dated in the future. Nothing was signed.");
    expect(ahead.button("Sign with your passkey")).toBeUndefined();
  });

  it("renders both recorded act vectors with the heading, the decoy layout and the act's seal", async () => {
    expect(ACTS.length).toBeGreaterThanOrEqual(2);
    for (const v of ACTS) {
      const body = bodyOfVector(v);
      const text = canon(body);
      expect(actHash(text)).toBe(v.expect.hash);
      const tab = openAct(text);
      await rendered(tab);
      expect(tab.lede.className, v.name).not.toContain("error");
      const act = tab.root.all("section").find((s) => s.className.split(" ").includes("defend-act"));
      expect(act, v.name).toBeDefined();
      expect(act?.all("h2")[0]?.textContent).toBe("Runtime defense: this changes your environment");
      if (!body.drill && body.intent !== "revert") {
        // Who can still administer is said for this action alone, and only where the action could take it away.
        const admin = act?.all("p").filter((p) => p.className.startsWith("line admin")) ?? [];
        const { action, target } = itemOf(body) as { action: string; target: { account: string } };
        const stops = (STOPS_IDENTITY as readonly string[]).includes(action);
        expect(admin.map((p) => p.textContent)).toEqual(
          stops
            ? [ADMIN_WORDS.action.replace("{accounts}", `account ${target.account}`)]
            : action === "aws.iam.access_key.deactivate"
              ? [ADMIN_WORDS.action_key]
              : [],
        );
        expect(act?.textContent).not.toContain("independent way back");
      }
      expect(barWords(tab)).toEqual(v.expect.seal);
      expect(sealsOf(tab).map((s) => s.words)).toContain(kernelSeal(install.install_sha256)?.words.join(" "));
    }
  });

  it("shows every field in its fixed order: action, target, box, steps, inverse, blast, caveats, then the terms", async () => {
    const text = canon(STANDARD);
    const tab = openAct(text);
    await rendered(tab);
    const item = itemOf(STANDARD);
    const target = item.target as { arn: string; unique_id: string };
    const all = allText(tab);
    const order = [
      ACTION_WORDS["aws.iam.role.quarantine"].does,
      target.arn,
      "4444 5555 6666",
      target.unique_id,
      "1 hour after it takes effect",
      STEP_WORDS.attach_role_policy,
      INVERSE_RULE_WORDS.detach_denyall,
      STEP_WORDS.detach_role_policy,
      `${BLAST_LABELS.sessions_24h}: 4`,
      `${BLAST_LABELS.instances_using_role}: 0`,
      CAVEAT_WORDS.existing_connections_persist,
      CAVEAT_WORDS.sessions_outlive_box,
      "Standard",
      "9 October 2026, 12:15 UTC",
      STANDARD.note as string,
    ];
    let at = -1;
    for (const s of order) {
      const i = all.indexOf(s, at + 1);
      expect(i, s).toBeGreaterThan(at);
      at = i;
    }
    // The target ARN is its own element, in full; the box end is absolute in UTC and in the keeper's own time.
    expect(textOf(tab, "arn")).toBe(target.arn);
    expect(all).toContain("by 9 October 2026, 13:15 UTC");
    expect(all).toContain("your time");
    // The plan's own facts and the finding it rests on are shown, never dropped.
    const plan = STANDARD.plan as { plan_id: string; verifier_build: string; request_sha256: string };
    const ev = STANDARD.evidence as { finding_id: string; rule_id: string; run_id: string; title: string };
    for (const s of [plan.plan_id, plan.verifier_build, plan.request_sha256, ev.finding_id, ev.rule_id, ev.run_id])
      expect(all, s).toContain(s);
    // The finding's title is the console's words: muted, labelled, after the act.
    const ctx = tab.root.all("section").find((s) => s.className.includes("context"));
    expect(ctx?.textContent).toContain("As the console describes it");
    expect(ctx?.textContent).toContain(ev.title);
    expect(all.indexOf(ev.title)).toBeGreaterThan(all.indexOf(STANDARD.note as string));
  });

  it("shows every caveat and every blast figure an item may carry", async () => {
    const item = itemOf(STANDARD);
    const info = item.info as Record<string, unknown>;
    const blast = Object.fromEntries(BLAST_KEYS.map((k, i) => [k, i * 3]));
    const body = {
      ...STANDARD,
      plan: {
        ...(STANDARD.plan as object),
        items: [{ ...item, info: { ...info, caveats: [...CAVEATS], blast } }],
      },
    };
    const text = canon(body);
    expect(parseStored(text, readActBody, "body").ok).toBe(true);
    const tab = openAct(text);
    await rendered(tab);
    expect(tab.lede.className).not.toContain("error");
    const all = allText(tab);
    for (const c of CAVEATS) expect(all, c).toContain(CAVEAT_WORDS[c]);
    BLAST_KEYS.forEach((k, i) => {
      expect(all, k).toContain(`${BLAST_LABELS[k]}: ${i * 3}`);
    });
  });

  it("signs SHA-256 of WDD1, a zero byte and the text it rendered: the verifier's challenge, and returns to /defend/decide", async () => {
    const text = canon(STANDARD);
    const tab = openAct(text, { return: "/defend/decide", intent: INTENT }, { get: credentialsOfDevices([keeperKey]) });
    await rendered(tab);
    tab.button("Sign with your passkey")?.click();
    await tab.until("the post", () => tab.document.submissions.length > 0);
    const opts = tab.gets[0] as { publicKey: { challenge: unknown; userVerification: string } };
    const verifier = challengeOf(actHash(text));
    expect(bytesOf(opts.publicKey.challenge).toString("base64url")).toBe(verifier);
    expect(bytesOf(opts.publicKey.challenge).toString("base64url")).not.toBe(bodyChallenge(text));
    expect(opts.publicKey.userVerification).toBe("required");
    const post = tab.document.submissions[0];
    expect(post?.action).toBe(`${CONSOLE}/defend/decide`);
    const record = JSON.parse(post?.fields.record ?? "") as {
      v: number;
      body_c14n: string;
      sigs: { kind: string; client_data_json: string }[];
    };
    expect(record.v).toBe(1);
    expect(record.body_c14n).toBe(text);
    expect(record.sigs.map((s) => s.kind)).toEqual(["webauthn"]);
    const client = JSON.parse(Buffer.from(record.sigs[0]?.client_data_json ?? "", "base64url").toString("utf8")) as {
      challenge: string;
    };
    expect(client.challenge).toBe(verifier);
  });

  it("refuses a return to any console page but /defend/decide", async () => {
    const tab = openAct(canon(STANDARD), { return: "/defend/cancel/decide", intent: INTENT });
    await rendered(tab);
    expect(tab.lede.textContent).toBe(
      "This page will not sign this: the link names a console page for another kind of record.",
    );
  });

  // the page held the old citation shape after the parser moved, so a real run's act was refused here.
  it("reads a citation by the verifier's own pattern: an evidence id or an event id, never the old hex form", async () => {
    const eidOf = (src: string): string | undefined => /\n {2,4}eid: (\/.+\/),\n/.exec(src)?.[1];
    const parser = readFileSync(join(import.meta.dirname, "..", "verifier", "parse.ts"), "utf8");
    expect(eidOf(SIGNER_V2_JS)).toBeDefined();
    expect(eidOf(SIGNER_V2_JS)).toBe(eidOf(parser));
    const refs = (v: Vector): string[] => [...v.text.matchAll(/"ref":"([^"]+)"/g)].map((m) => m[1] ?? "");
    const byEvent = ACTS.find((v) => refs(v).some((r) => r.startsWith("t/")));
    const byEvidence = ACTS.find((v) => refs(v).some((r) => r.startsWith("e/")));
    for (const v of [byEvent, byEvidence]) {
      expect(v).toBeDefined();
      expect(await refusedWith(canon(bodyOfVector(v as Vector))), v?.name).toBe("");
    }
    const old = VECTORS.find((v) => refs(v).some((r) => /^[et]_/.test(r)));
    expect(old?.expect.path).toBe("request.body.evidence.citations[0].ref");
    expect(await refusedWith(canon(bodyOfVector(old as Vector)))).not.toBe("");
  });

  it("refuses every recorded body the verifier's parser refuses", async () => {
    const refused = VECTORS.filter((v) => !v.expect.ok && v.expect.path?.startsWith("request.body."));
    expect(refused.length).toBeGreaterThanOrEqual(10);
    for (const v of refused) {
      const text = canon(bodyOfVector(v));
      if (v.name.startsWith("signed record")) continue;
      expect(await refusedWith(text), v.name).not.toBe("");
    }
  });

  it("refuses whatever the verifier's parser refuses, over mutations of every field, and renders what it accepts", async () => {
    const muts: [string, unknown][] = [];
    const walk = (v: unknown, path: (string | number)[]): void => {
      const at = (repl: unknown, label: string): void => {
        muts.push([`${path.join(".")} ${label}`, setAt(STANDARD, path, repl)]);
      };
      if (typeof v === "string") {
        at(`${v}é`, "non-ascii");
        at(`${v},x`, "comma");
        at("", "empty");
        at(`${v}‮`, "bidi");
      } else if (typeof v === "number") {
        at(v + 1_000_000_000, "huge");
        at(-1, "negative");
        at(String(v), "as text");
      } else if (typeof v === "boolean") {
        at(String(v), "as text");
      } else if (Array.isArray(v)) {
        at([], "emptied");
        at([...v, ...v], "doubled");
        for (const [i, x] of v.entries()) walk(x, [...path, i]);
      } else if (v !== null && typeof v === "object") {
        at({ ...(v as object), zz_extra: 1 }, "extra key");
        for (const k of Object.keys(v)) {
          const { [k]: _gone, ...rest } = v as Record<string, unknown>;
          at(rest, `without ${k}`);
          walk((v as Record<string, unknown>)[k], [...path, k]);
        }
      }
    };
    walk(STANDARD, []);
    expect(muts.length).toBeGreaterThan(300);
    let accepted = 0;
    for (const [name, body] of muts) {
      let text: string;
      try {
        text = canon(body);
      } catch {
        continue;
      }
      const parsed = parseStored(text, readActBody, "body");
      const refusal = await refusedWith(text);
      if (!parsed.ok) expect(refusal, name).not.toBe("");
      // What the verifier reads, and this page has words for, it renders; its own stricter rules are named below.
      else if (refusal !== "")
        expect(
          STRICTER.some((s) => name.startsWith(s)),
          `${name}: ${refusal}`,
        ).toBe(true);
      else accepted++;
    }
    expect(accepted).toBeGreaterThan(20);
  });
  // The page refuses an action it has no words for, a plan whose class differs from the body's, and non-ASCII in
  // an id, a name or an ARN, even where the verifier's shape check would let the judge refuse it later.
  const STRICTER = ["plan.items.0.action", "plan.class", "class"];

  it("refuses non-ASCII in an ARN, an action it cannot name, and a body whose class differs from its plan's", async () => {
    const item = itemOf(STANDARD);
    const target = item.target as Record<string, string>;
    const withItem = (i: Record<string, unknown>): string =>
      canon({ ...STANDARD, plan: { ...(STANDARD.plan as object), items: [i] } });
    expect(await refusedWith(withItem({ ...item, target: { ...target, arn: `${target.arn}é` } }))).not.toBe("");
    expect(await refusedWith(withItem({ ...item, action: "aws.iam.role.delete" }))).toBe(
      "This page will not sign this: this page does not show records of this kind.",
    );
    expect(await refusedWith(canon({ ...STANDARD, class: "critical" }))).not.toBe("");
  });

  it("says what a dry run is, names the act a renewal or revert acts on, and says what a critical act needs", async () => {
    const drill = openAct(canon({ ...STANDARD, drill: true }));
    await rendered(drill);
    expect(allText(drill)).toContain("A test run checks authorization and changes nothing.");
    const renew = bodyOfVector(ACTS[1] as Vector);
    const r = openAct(canon(renew));
    await rendered(r);
    expect(allText(r)).toContain((renew.act_ref as string).slice(0, 12));
    const critical = withClass(STANDARD as never, "critical");
    const c = openAct(canon(critical));
    await rendered(c);
    expect(c.lede.className).not.toContain("error");
    expect(allText(c)).toContain("Critical");
    expect(allText(c)).toContain("four words from the Warden email");
  });

  // (DF 3.11 step 5): a drill goes through the second reading the policy names and skips the hold, and says so; it is
  // never described as one keeper's signature deciding it.
  it("says a dry run goes through the policy's second reading and skips the hold", async () => {
    const drill = openAct(canon({ ...STANDARD, drill: true }));
    await rendered(drill);
    const text = allText(drill);
    expect(text).toContain("A test run uses the four words from the Warden email and skips the hold.");
    expect(text).not.toContain("Standard: one approver’s signature decides it.");
    const plan = { ...(STANDARD.plan as object), terminal_required: true };
    const t = openAct(canon({ ...STANDARD, drill: true, plan }));
    await rendered(t);
    expect(allText(t)).toContain("A test run uses a signature from the terminal");
    expect(allText(t)).not.toContain("warden defend sign");
    expect(allText(t)).toContain("Warden account");
  });

  it("returns a standing order or its end to the Defend orders page, and no other kind there", async () => {
    for (const kind of ["defend.order", "defend.order_end", "defend.pause"]) {
      const c = V2_CASES.find((x) => x.kind === kind);
      const tab = v2Open("warrant", {
        body: c?.text,
        facts: c?.facts,
        credentials: KEEPER_CRED,
        return: "/defend/orders/decide",
        intent: INTENT,
      });
      await rendered(tab);
      if (kind === "defend.order") expect(allText(tab)).toContain("Start night watch night-watch");
      if (kind === "defend.pause") expect(tab.lede.textContent, kind).toContain("another kind of record");
      else expect(tab.lede.className, kind).not.toContain("error");
    }
  });

  it("keeps the act's words and the signer's from drifting apart: the page carries the words table as built", () => {
    for (const s of [
      ACTION_WORDS["k8s.cronjob.suspend"].does,
      CAVEAT_WORDS.enforcement_unproven,
      STEP_WORDS.restore_cronjob,
      INVERSE_RULE_WORDS.restore_recorded_suspend,
      BLAST_LABELS.derived_sessions,
    ])
      expect(SIGNER_V2_JS).toContain(JSON.stringify(s).slice(1, -1));
  });
});

function setAt(root: unknown, path: (string | number)[], value: unknown): unknown {
  if (path.length === 0) return value;
  const [head, ...rest] = path as [string | number, ...(string | number)[]];
  if (Array.isArray(root)) return root.map((x, i) => (i === head ? setAt(x, rest, value) : x));
  return { ...(root as object), [head]: setAt((root as Record<string, unknown>)[head], rest, value) };
}

// The first signature of a real install carries a hundred and more settings. The page shows what is signed at a glance
// and folds the rest by group; presentation only, so every row the kernel describes is still on the page, once.
describe("the version 2 signer lays out a first signature by group", () => {
  const stacks = ["address", "cluster", "edge", "gate", "hub", "hubGlobal"];
  const h = (t: string): string => createHash("sha256").update(t).digest("hex");
  const params = Array.from({ length: 138 }, (_, i) => {
    const shown = i % 6 === 5 ? "" : `value-${i}`;
    return {
      stack: stacks[i % 6] as string,
      name: `Setting${String(i).padStart(3, "0")}`,
      value_sha256: h(shown),
      shown,
    };
  });
  const parsed = JSON.parse(GENESIS) as { install: Record<string, unknown>; keeper: Record<string, unknown> };
  const { credentials: _c, ...keeper } = parsed.keeper;
  const open = (extra: Record<string, Json> = {}) => {
    const pre = canon({ ...parsed, install: { ...parsed.install, params }, keeper, ...extra });
    const w = describeWarrant(pre, facts("special"), { enrolling: true });
    if (!w.ok) throw new Error(`${w.reason} ${w.path}`);
    return { w, tab: v2Open("enrol", { body: pre, facts: facts("special") }), pre };
  };
  const classes = (e: FakeElement): string[] => e.className.split(" ");
  const everything = (e: FakeElement): FakeElement[] => e.children.flatMap((c) => [c, ...everything(c)]);

  it("draws every kernel row once, with its own label and value, and no row falls to Other rows", async () => {
    const { w, tab } = open();
    await rendered(tab);
    expect(w.warrant.rows.length).toBeGreaterThan(138 * 4);
    expect(tab.root.all("dt").length).toBe(w.warrant.rows.length);
    expect(tab.root.all("dd").length).toBe(w.warrant.rows.length);
    expect([...rowsAnywhere(tab)].sort(byPair)).toEqual(
      w.warrant.rows.map((r): [string, string] => [shownLabel(w.warrant.kind, r.label), r.value]).sort(byPair),
    );
    const summaries = tab.root.all("summary").map((s) => s.textContent);
    expect(summaries.some((s) => s.startsWith("Other rows"))).toBe(false);
    // five groups, six stacks and the exact record
    expect(tab.root.all("details").length).toBeGreaterThanOrEqual(12);
    expect(tab.root.all("details").filter((d) => d.getAttribute("open") !== null)).toEqual([]);
    expect(summaries).toContain("Show the exact record");
    expect(summaries.find((s) => s.startsWith("Install settings"))).toBe(
      "Install settings · 138 settings in 6 stacks · 23 empty · 4 rows each",
    );
    expect(summaries).toContain("hubGlobal · 23 settings");
  });

  it("puts what is signed above the groups, and the one action in the bar at the foot", async () => {
    const { w, tab, pre } = open();
    await rendered(tab);
    const dl = everything(tab.root).find((e) => e.tagName === "dl" && classes(e).includes("glance"));
    const labels = (dl?.children ?? []).filter((c) => c.tagName === "dt").map((c) => c.textContent);
    // the kernel's own order, narrowed to the glance labels
    const glanceLabels = new Set([
      "First approver's name",
      "License",
      "Release",
      "Release sequence",
      "Release (hash)",
      "Kernel (hash)",
      "Co-founder invited",
    ]);
    expect(labels).toEqual(
      w.warrant.rows.map((r) => r.label).flatMap((l) => (glanceLabels.has(l) ? [shownLabel("genesis", l)] : [])),
    );
    expect(labels).toHaveLength(7);
    expect(tab.root.all("p").find((p) => classes(p).includes("glance-off"))?.textContent).toBe(
      "Defend is not turned on in this record.",
    );
    const chips = everything(tab.root).find((e) => e.tagName === "ol" && classes(e).includes("seal-chips"));
    expect(chips?.children.length).toBe(6);
    // the sigil is one picture, not a grid of cells
    const sigils = everything(tab.root).filter(
      (e) => e.tagName === "svg" && (e.getAttribute("class") ?? "").includes("sigil-svg"),
    );
    expect(sigils).toHaveLength(1);
    expect(sigils[0]?.children).toHaveLength(2);
    const bar = everything(tab.root).find((e) => e.tagName === "div" && classes(e).includes("sign-bar"));
    expect(bar?.all("button").map((b) => b.textContent)).toEqual(["Make a passkey and sign"]);
    expect(bar?.all("input").map((i) => i.id)).toEqual(["hardware"]);
    expect(bar?.all("li").length).toBe(6);
    expect(tab.root.all("pre").map((p) => p.textContent)).toEqual([pre]);
  });

  const inFold = (tab: SignerTab, title: string) =>
    tab.root
      .all("details")
      .find((d) => d.all("summary")[0]?.textContent.startsWith(title))
      ?.all("dd")
      .map((d) => d.textContent);
  const inWords = (tab: SignerTab) =>
    tab.root
      .all("dd")
      .filter((d) => classes(d).includes("setup-summary"))
      .map((d) => d.all("li").map((l) => l.textContent));

  it("says what setup chose in words, and keeps the exact record of it in the fold", async () => {
    const policy = [
      { key: "digest.max_items", op: "set", value: 10 },
      { key: "assets.sensitive_buckets", op: "add", value: "customer-records" },
    ];
    const defend = {
      classes: ["identity", "contain"],
      scope: { accounts: [ACCOUNT], clusters: [`arn:aws:eks:us-east-1:${ACCOUNT}:cluster/prod`] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: "9".repeat(64),
      settings: { protected_add: [`AROA${"P".repeat(16)}`] },
    };
    const { tab } = open({ policy, defend });
    await rendered(tab);
    expect(inWords(tab)).toEqual([
      ["Most items in one digest: 10 items", "Buckets that hold sensitive data: add customer-records"],
      ["Kinds of action: identity and containment", `Account: ${ACCOUNT}`, "Cluster: prod", "Also set: Protect (1)"],
    ]);
    expect(tab.root.textContent.split("Exact values are below, under “Settings chosen at setup”.")).toHaveLength(2);
    expect(inFold(tab, "Settings chosen at setup")).toEqual(expect.arrayContaining([canon(policy), canon(defend)]));
    expect(tab.root.all("details").filter((d) => d.getAttribute("open") !== null)).toEqual([]);
  });

  it("names every setting of a long choice, with a long value cut and the exact one in the fold", async () => {
    const long = "Never-page-on-the-staging-account".repeat(9);
    const policy = [
      { key: "agent.standing_rules", op: "add", value: long },
      ...["one", "two", "three", "four"].map((b) => ({
        key: "assets.sensitive_buckets",
        op: "add",
        value: `${b}-bucket`,
      })),
      { key: "assets.sensitive_buckets", op: "add", value: "five-bucket" },
      { key: "digest.max_items", op: "set", value: 10 },
      { key: "scan.anchor_utc", op: "set", value: "06:30" },
    ];
    const { tab } = open({ policy });
    await rendered(tab);
    const lines = inWords(tab)[0] ?? [];
    expect(lines).toHaveLength(6);
    expect(lines[0]).toMatch(/…$/);
    expect(lines.every((l) => l.length <= 161)).toBe(true);
    expect(lines[5]).toBe(
      "Also changed: Buckets that hold sensitive data, Most items in one digest and Time of day the scheduled run is anchored to",
    );
    expect(inFold(tab, "Settings chosen at setup")).toContain(canon(policy));
  });

  it("names every label the kernel can draw for a first signature in a group of its own", () => {
    const table = /var ROW_GROUP = (\[[\s\S]*?\n {2}\]);/.exec(SIGNER_V2_JS)?.[1] ?? "";
    const groups = runInContext(`(${table})`, createContext({})) as [string, RegExp][];
    expect(groups.map((g) => g[0])).toEqual([
      "Where this install lives",
      "Install settings",
      "Who approves",
      "Settings chosen at setup",
      "Defend deployment",
      "This record",
    ]);
    const glance = new Set([
      "First approver's name",
      "License",
      "Release",
      "Release sequence",
      "Release (hash)",
      "Kernel (hash)",
      "Defend, turned on now",
    ]);
    const fields = (
      WARRANT_DATA.kinds.genesis as unknown as { fields: { label: string; claim?: boolean }[] }
    ).fields.filter((f) => f.claim !== true);
    const labels = [
      ...fields.map((f) => f.label.replace("{n}", "1")),
      "Note",
      "Drafted",
      "Sign before",
      "Approver",
      "Install",
      "Account",
      "Install settings",
      "People who may read",
    ];
    const strays = labels.filter((l) => !glance.has(l) && !groups.some((g) => g[1].test(l)));
    expect(strays).toEqual([]);
  });

  it("a regenesis keeps the install check words beside the record's own", async () => {
    const c = V2_CASES.find((x) => x.kind === "regenesis");
    expect(c).toBeDefined();
    const full = JSON.parse(c?.text ?? "{}") as { keeper: Record<string, unknown> };
    const { credentials: _cr, ...bare } = full.keeper;
    const pre = canon({ ...full, keeper: bare } as unknown as Json);
    const w = describeWarrant(pre, c?.facts ?? facts("special"), { enrolling: true });
    if (!w.ok) throw new Error(w.reason);
    const tab = v2Open("enrol", { body: pre, facts: c?.facts ?? facts("special") });
    await rendered(tab);
    expect(tab.lede.className).not.toContain("error");
    const labels = tab.root
      .all("p")
      .filter((p) => classes(p).includes("seal-label"))
      .map((p) => p.textContent);
    expect(labels).toEqual(["Install check words", "Check words for this record"]);
    const lists = everything(tab.root).filter((e) => e.tagName === "ol" && classes(e).includes("seal-chips"));
    expect(lists.map((l) => l.children.map((x) => x.textContent))).toEqual([
      w.warrant.install_seal.words,
      w.warrant.decision_seal.words,
    ]);
    expect([...rowsAnywhere(tab)].sort(byPair).length).toBeGreaterThanOrEqual(w.warrant.rows.length);
  });
});

describe("the version 2 signer says when the steps of a response plan run, once", () => {
  const user = { users: { [String(userTarget("ci").unique_id)]: PLAIN_USER } };
  const key = actor(
    "key",
    "access_key",
    { kind: "iam.access_key", target: keyTarget("ci", "k1") },
    { role_in_case: "origin" },
  );
  const planOf = (o: Parameters<typeof build>[1] = {}) => build(caseOf([key]), { inventory: inventory(user), ...o });
  const WAITING =
    "The waiting steps need another approver’s signature, or your confirmation by mail and a waiting period. You can cancel them until they run.";
  /** The whole page's words, and the line that says what the signature needs. */
  const read = async (plan: ReturnType<typeof build>) => {
    const tab = openPlan(canon(plan as unknown as Json));
    await settled(tab);
    expect(tab.lede.className, tab.lede.textContent).not.toContain("error");
    const needs = tab.root.all("p").filter((p) => p.className === "line needs");
    return { text: tab.root.textContent, needs: needs.map((p) => p.textContent) };
  };

  it("says that nothing runs at once, and never the opposite, when every step waits", async () => {
    const plan = planOf({
      signed: { crown_jewel_accounts: [], raise_class: ["aws.iam.access_key.deactivate"] },
      available: new Set(["aws.iam.access_key.deactivate"] as const),
    });
    expect(plan.steps.map((s) => s.tranche)).toEqual(["held"]);
    const { text, needs } = await read(plan);
    expect(text).toContain("Nothing runs at once. 1 step waits for one more check.");
    expect(needs).toEqual([WAITING]);
    expect(text.match(/at once/g)).toEqual(["at once"]);
    expect(text).not.toContain("first steps");
  });

  it("says which steps run at once and what the others need, when only some wait", async () => {
    const plan = planOf({ signed: { crown_jewel_accounts: [], raise_class: ["aws.iam.user.fence"] } });
    const now = plan.steps.filter((s) => s.tranche === "now").length;
    const held = plan.steps.length - now;
    expect([now > 0, held > 0]).toEqual([true, true]);
    const { text, needs } = await read(plan);
    expect(text).toMatch(
      new RegExp(`${now} steps? runs? at once in [^.]+\\. ${held} more waits? for one more check\\.`),
    );
    expect(needs).toEqual([WAITING]);
    expect(text).not.toContain("Nothing runs at once");
  });

  it("asks for one signature when no step waits", async () => {
    const { text, needs } = await read(planOf({ available: new Set(["aws.iam.access_key.deactivate"] as const) }));
    expect(needs).toEqual(["One signature covers the whole plan."]);
    expect(text).toContain("1 step runs at once");
  });
});
