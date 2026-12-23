import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { warrantCases } from "../../authority/__fixtures__/warrant.js";
import { type PairingInstall, reviewPairing } from "../../authority/genesis-pairing.js";
import { AUTHORITY_KINDS } from "../../authority/kernel/body.js";
import { fold } from "../../authority/kernel/fold.js";
import { deploymentSha256 } from "../../authority/kernel/genesis-deployment.js";
import { type RemovalStack, removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { MAX_GENESIS_RECORD_BYTES, MAX_RECORD_BYTES, parseEnvelope } from "../../authority/kernel/record.js";
import { MAX_FORM_BYTES, MAX_LINK } from "../../authority/words/registration-limits.js";
import { sha256Hex } from "../../model/primitives.js";
import { storedBytes } from "../../notary/place.js";
import { drawSetupCode } from "../../setup/genesis.js";
import {
  checkFoundingDraft,
  checkOfflineWarrant,
  placeDraftSubmission,
} from "../../signer/__fixtures__/draft-roundtrip.js";
import {
  MAX_GENESIS_RECORD_BYTES as SIGNER_MAX_GENESIS,
  MAX_LINK as SIGNER_MAX_LINK,
  MAX_RECORD_BYTES as SIGNER_MAX_RECORD,
} from "../../signer/limits.js";
import { handleSignerRequest } from "../../signer/server.js";
import { ACCOUNT, BUCKET, INSTANCE, iso, keeperId, Ledger, newKey, RP_ID, T0 } from "../../testing/authority-ledger.js";
import { IntentSigner } from "../intent.js";
import { draftAuthority, signLink } from "./draft.js";
import { draftGenesis, genesisEnrolLink } from "./genesis.js";
import {
  largestListTooLarge,
  linkWithBody,
  MAX_RECORD_CHARS,
  returnFormBytesForKind,
  returnRecordCharsForKind,
  signingLinkChars,
  tooLargeForLink,
  tooLargeSentence,
} from "./limits.js";
import { AUTHORITY_ROUTES } from "./routes.js";

// The drafter's bound is the signable bound: one number, imported by the signer and by every drafter, and a
// record too large for it is refused by the drafter naming the list that does not fit.

describe("the shared signable bound", () => {
  it("is one number in one place, on the signer page and in the drafters alike", () => {
    expect(SIGNER_MAX_LINK).toBe(MAX_LINK);
    expect(SIGNER_MAX_RECORD).toBe(MAX_RECORD_BYTES);
    expect(SIGNER_MAX_GENESIS).toBe(MAX_GENESIS_RECORD_BYTES);
    expect(readFileSync("src/signer/limits.ts", "utf8")).toContain(
      'export { MAX_LINK } from "../authority/words/registration-limits.js"',
    );
    expect(readFileSync("src/signer/limits.ts", "utf8")).toContain('from "../authority/kernel/record.js"');
    expect(readFileSync("src/console/authority/limits.ts", "utf8")).toContain(
      'from "../../authority/words/registration-limits.js"',
    );
    expect(readFileSync("src/signer/page.ts", "utf8")).toContain(
      'import { MAX_GENESIS_RECORD_BYTES, MAX_LINK, MAX_RECORD_BYTES, MAX_STATEMENT_CHARS } from "./limits.js"',
    );
    const page = handleSignerRequest(
      { method: "GET", url: "/warrant", headers: { host: RP_ID } },
      { consoleHostname: "console.wd.example.test", instanceId: INSTANCE, signingHostname: RP_ID, loginOrigin: null },
    );
    expect(page.status).toBe(200);
    expect(page.body).toContain(`var MAX_LINK = ${MAX_LINK};`);
    expect(page.body).toContain(`var MAX_BODY = ${MAX_RECORD_BYTES};`);
    expect(page.body).toContain(`var MAX_GENESIS_BODY = ${MAX_GENESIS_RECORD_BYTES};`);
  });

  it("derives the decide return bound from the kernel envelope cap for founding records and their invitation references", () => {
    const fixed = "intent=".length + 66 + "&record=".length + "&door=".length + 800;
    expect(fixed).toBe(887);
    for (const kind of AUTHORITY_KINDS) {
      const genesisKind = ["genesis", "regenesis", "keeper.accept", "keeper.confirm"].includes(kind);
      expect(returnRecordCharsForKind(kind), kind).toBe(genesisKind ? MAX_GENESIS_RECORD_BYTES : MAX_RECORD_CHARS);
      expect(returnFormBytesForKind(kind), kind).toBe(
        genesisKind ? 3 * MAX_GENESIS_RECORD_BYTES + fixed : MAX_FORM_BYTES,
      );
    }
    expect(returnFormBytesForKind("")).toBe(MAX_FORM_BYTES);
    expect(returnFormBytesForKind("genesis")).toBe(787_319);
    const decide = AUTHORITY_ROUTES.find((route) => route.template === "/authority/:kind/decide");
    if (decide?.maxFormBytes === undefined) throw new Error("the decide route declares no return bound");
    for (const kind of AUTHORITY_KINDS) expect(decide.maxFormBytes({ kind }), kind).toBe(returnFormBytesForKind(kind));
  });

  it("compresses a body whose plain link would not fit, and names the list when even compressed it cannot", () => {
    const compressible = Array.from(
      { length: 3000 },
      (_, i) => `arn:aws:lambda:eu-west-1:111122223333:function:wardensec-target-${String(i).padStart(4, "0")}`,
    );
    const bodyOf = (targets: string[]) =>
      JSON.stringify({ kind: "genesis", defend_deployment: { facts: { path_targets: targets } } });
    const rest = { facts: {}, credentials: [] };
    const compressibleBody = bodyOf(compressible);
    expect(signingLinkChars({ v: 2, body: compressibleBody, ...rest })).toBeGreaterThan(MAX_LINK);
    const compressed = linkWithBody(rest, compressibleBody, "genesis");
    expect(compressed.v).toBe(3);
    expect(compressed.body_sha256).toBe(sha256Hex(compressibleBody));
    expect(signingLinkChars(compressed)).toBeLessThanOrEqual(MAX_LINK);
    expect(tooLargeForLink(compressibleBody, compressed)).toBeNull();

    const incompressible = Array.from(
      { length: 4000 },
      (_, i) => `arn:aws:lambda:eu-west-1:111122223333:function:${sha256Hex(String(i))}`,
    );
    const body = bodyOf(incompressible);
    const link = linkWithBody(rest, body, "genesis");
    expect(signingLinkChars(link)).toBeGreaterThan(MAX_LINK);
    const detail = tooLargeForLink(body, link);
    if (detail === null) throw new Error("expected a too-large detail");
    expect(detail.field).toBe("path_targets");
    expect(detail.count).toBe(4000);
    expect(detail.max).toBeLessThan(4000);
    expect(
      signingLinkChars(linkWithBody(rest, bodyOf(incompressible.slice(0, detail.max)), "genesis")),
    ).toBeLessThanOrEqual(MAX_LINK);
    expect(
      signingLinkChars(linkWithBody(rest, bodyOf(incompressible.slice(0, detail.max + 1)), "genesis")),
    ).toBeGreaterThan(MAX_LINK);
    expect(tooLargeSentence(detail)).toContain("deployment targets");
    expect(tooLargeSentence(detail)).toContain("4,000");
  });

  it("names only a measured fitting count when size does not grow with the list", () => {
    // A bound that fits at 15 entries but not at 11-14 (the shape a compressed size can take): the search by
    // halves cannot know the largest fitting count, so the detail names a count measured to fit and the
    // sentence claims no maximum.
    const items = Array.from({ length: 20 }, (_, i) => `target-${i}`);
    const body = JSON.stringify({ targets: items });
    const fits = (candidate: string): boolean => {
      const n = (JSON.parse(candidate) as { targets: string[] }).targets.length;
      return n <= 10 || n === 15;
    };
    const detail = largestListTooLarge(body, fits);
    if (detail === null) throw new Error("expected a too-large detail");
    expect(detail.count).toBe(20);
    expect(detail.maxVerified).toBe(true);
    expect(fits(JSON.stringify({ targets: items.slice(0, detail.max) }))).toBe(true);
    const sentence = tooLargeSentence(detail);
    expect(sentence).toContain("20 targets");
    expect(sentence).not.toContain("at most");
    expect(sentence).toContain(`The first ${detail.max} fit in one record.`);
  });

  it("opens every kind's warrant case inside the bound", () => {
    const cases = warrantCases(sha256Hex);
    const kinds = new Set(cases.map((c) => c.kind));
    expect([...kinds].sort()).toEqual([...AUTHORITY_KINDS].sort());
    for (const c of cases) {
      const link = {
        v: 2,
        body: c.text,
        facts: c.facts,
        credentials: [{ id: "c".repeat(43), key_class: "synced" }],
        ...(c.statement === undefined ? {} : { statement: c.statement, proofRecords: c.proofRecords }),
      };
      expect(signingLinkChars(link), c.name).toBeLessThanOrEqual(MAX_LINK);
      expect(tooLargeForLink(c.text, link), c.name).toBeNull();
    }
    process.stdout.write(
      `Link bound: warrant cases inside ${MAX_LINK} for ${kinds.size} of ${AUTHORITY_KINDS.length} kinds.\n`,
    );
  });
});

const OWNER = "owner@example.com";
const drawn = drawSetupCode((n) => new Uint8Array(n).fill(17), OWNER);
const release = {
  version: "1.0.0",
  release_sha256: "a".repeat(64),
  kernel_sha256: "b".repeat(64),
  seq: 1,
  fold_rules: [],
};
const pairingAt: PairingInstall = {
  instanceId: INSTANCE,
  account: ACCOUNT,
  bucket: BUCKET,
  generation: 1,
  commitment: drawn.commitment,
  owner: OWNER,
  consoleOrigin: "https://console.wd.example.test",
  signingOrigin: `https://${RP_ID}`,
  releaseSha256: release.release_sha256,
  kernelSha256: release.kernel_sha256,
  deadline: T0 + 60_000,
};

function genesisWithTargets(targets: readonly string[], cluster?: string | null) {
  const facts = {
    deploy_assumers: [],
    path_access: [],
    path_targets: [...targets],
    alarm_targets: [],
    concurrency: "shared" as const,
    network: ["VpcId: vpc-demo"],
  };
  return draftGenesis(
    {
      pairedCommitment: pairingAt.commitment,
      display: "Owner",
      emailHmac: "c".repeat(64),
      instanceId: INSTANCE,
      signingHostname: RP_ID,
      consoleOrigin: pairingAt.consoleOrigin,
      install: {
        founderEmail: OWNER,
        hubAccountId: ACCOUNT,
        ...(cluster === undefined
          ? {}
          : { hub: { account_id: ACCOUNT, home_region: "us-east-1", install_id: INSTANCE, cluster_arn: cluster } }),
        authorityBucket: BUCKET,
        generation: 1,
        release,
        params: [],
        acceptedGaps: [],
      },
      carry: {
        license: null,
        defend: {
          classes: ["contain"],
          scope: { accounts: [ACCOUNT], clusters: [] },
          hold: [{ account_id: ACCOUNT, mode: "account" }],
          release_keyset_sha256: "9".repeat(64),
          settings: { breakglass: [{ arn: `arn:aws:iam::${ACCOUNT}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
        },
        defendDeployment: { facts, sha256: deploymentSha256(facts) },
      },
    } as Parameters<typeof draftGenesis>[0],
    new Date(T0),
  );
}

it("always signs the known hub even with no boundary change at setup", () => {
  for (const cluster of [`arn:aws:eks:us-east-1:${ACCOUNT}:cluster/home`, null]) {
    const outcome = genesisWithTargets([targetArn(1)], cluster);
    expect(outcome.ok, outcome.ok ? "" : JSON.stringify({ cluster, ...outcome })).toBe(true);
    if (outcome.ok)
      expect(JSON.parse(outcome.draft.text).install.hub).toEqual({
        account_id: ACCOUNT,
        home_region: "us-east-1",
        install_id: INSTANCE,
        cluster_arn: cluster,
      });
  }
});

const targetArn = (i: number, pad = 0): string =>
  `arn:aws:lambda:eu-west-1:111122223333:function:wardensec-target-${String(i).padStart(4, "0")}${pad === 0 ? "" : `-${"x".repeat(pad)}`}`;

describe("the genesis drafter at the deployment-target boundary", () => {
  it("signs a genesis at the kernel reader's 2,048 targets in the browser and folds it at position 0", async () => {
    const targets = Array.from({ length: 2048 }, (_, i) => targetArn(i));
    const made = genesisWithTargets(targets);
    if (!made.ok) throw new Error(made.refusal);
    const draft = made.draft;
    const intent = new IntentSigner(Buffer.alloc(32, 8)).issue("founder", "first-signature", T0);
    const link = genesisEnrolLink(RP_ID, draft, intent);
    const fragment = link.slice(link.indexOf("#") + 1);
    expect(fragment.length).toBeLessThanOrEqual(MAX_LINK);
    const linkParsed = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8")) as { v?: number };
    expect(linkParsed.v, "the 2,048-target link travels compressed").toBe(3);
    process.stdout.write(
      `Link bound: 2,048-target genesis compressed link ${fragment.length} chars (body ${draft.text.length}).\n`,
    );
    const submitted = await checkFoundingDraft(
      { status: 200, headers: {}, body: `<a href="${link}">Sign</a>` },
      T0 + 1,
      "console.wd.example.test",
    );
    const reviewed = reviewPairing(Buffer.from(submitted.record), pairingAt, drawn.code, T0 + 1, draft.challenge);
    if (reviewed === null) throw new Error("the terminal refused the largest draftable genesis");
    const L = new Ledger(ACCOUNT, INSTANCE);
    L.genesisCommitment = pairingAt.commitment;
    const raw = Buffer.from(reviewed.record);
    const parsed = parseEnvelope(raw, { source: "mailbox" });
    if (!parsed.ok) throw new Error(parsed.stray);
    const persisted = storedBytes(parsed.record, 0);
    L.drain(
      {
        seq: null,
        lm: T0,
        body: JSON.parse(reviewed.body),
        body_c14n: reviewed.body,
        body_sha256: sha256Hex(reviewed.body),
        hash: sha256Hex(raw),
        raw,
      },
      T0 + 2,
    );
    const zero = L.hub[0];
    if (zero === undefined) throw new Error("missing first record");
    L.hub[0] = { ...zero, bytes: persisted };
    const state = fold(L.input(), L.now());
    expect(state.status).toBe("folded");
    expect(state.degraded).toBeNull();
    expect(state.head?.hash).toBe(sha256Hex(persisted));
  });

  it("refuses a target list past the genesis envelope at the drafter, naming the field and both counts", () => {
    const targets = Array.from({ length: 2048 }, (_, i) => targetArn(i, 140));
    const made = genesisWithTargets(targets);
    if (made.ok) throw new Error("the drafter issued a genesis past its envelope");
    expect(made.refusal).toBe("too_large");
    if (made.tooLarge === undefined) throw new Error("the refusal names no field");
    expect(made.tooLarge.field).toBe("path_targets");
    expect(made.tooLarge.count).toBe(2048);
    expect(made.why).toContain("deployment targets");
    // The named largest count really is the boundary of the drafter's bound.
    expect(genesisWithTargets(targets.slice(0, made.tooLarge.max)).ok).toBe(true);
    expect(genesisWithTargets(targets.slice(0, made.tooLarge.max + 1)).ok).toBe(false);
    process.stdout.write(
      `Link bound: long-ARN deployment targets draftable to ${made.tooLarge.max} of 2048 (envelope).\n`,
    );
  });
});

describe("the removal drafter at the kernel's stack boundary", () => {
  const K1 = keeperId(1);
  const REGIONS = [
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "eu-central-1",
    "eu-north-1",
    "eu-south-1",
    "ap-south-1",
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-southeast-1",
    "ap-southeast-2",
    "sa-east-1",
  ] as const;

  function stacks(n: number): RemovalStack[] {
    return Array.from({ length: n }, (_, i) => {
      const region = REGIONS[i % REGIONS.length] as string;
      const name = `wardensec-member-audit-${region}-${String(i).padStart(3, "0")}`;
      const arn = `arn:aws:cloudformation:${region}:111122223333:stack/${name}/00000000-0000-4000-8000-000000000001`;
      return [name, region, "administrator", arn] as const;
    }).sort((a, b) => (a[0] < b[0] ? -1 : 1));
  }

  function fieldsFor(rows: RemovalStack[], t: number): string {
    return JSON.stringify({
      release_sha256: "a".repeat(64),
      reason: "retire",
      stack_targets: rows,
      stack_digest: removalStackDigest(rows),
      not_before: iso(t),
      expires: iso(t + 3 * 86_400_000),
    });
  }

  it("signs a removal listing the kernel's 84 stacks in the browser and folds it", async () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const state = fold(L.input(), L.now());
    const out = draftAuthority(
      state,
      {
        kind: "install.decommission",
        cls: "root",
        fields: fieldsFor(stacks(84), L.t),
        note: "Remove Warden.",
        actor: K1,
      },
      new Date(L.t),
    );
    if (!out.ok) throw new Error(out.refusal);
    const href = signLink(RP_ID, out.draft, null);
    expect(href.length - href.indexOf("#") - 1).toBeLessThanOrEqual(MAX_LINK);
    const signed = await checkOfflineWarrant("install.decommission", href, L.t, a, "console.wd.example.test");
    placeDraftSubmission(L, signed);
    const folded = fold(L.input(), L.now());
    expect(folded.degraded).toBeNull();
    expect(folded.refused.find(({ body_sha256 }) => body_sha256 === sha256Hex(signed.text))).toBeUndefined();
    expect(folded.decisions.find(({ body_sha256 }) => body_sha256 === sha256Hex(signed.text))).toBeDefined();
    process.stdout.write("Link bound: largest draftable removal stacks 84 (the kernel cap; 16 regions need 31).\n");
  });

  it("refuses a stack list too large to sign at the drafter, naming the field and both counts", () => {
    const L = new Ledger();
    const a = newKey(K1);
    L.genesis([a]);
    const state = fold(L.input(), L.now());
    const rows = stacks(300);
    const draft = (n: number) =>
      draftAuthority(
        state,
        {
          kind: "install.decommission",
          cls: "root",
          fields: fieldsFor(rows.slice(0, n), L.t),
          note: "Remove Warden.",
          actor: K1,
        },
        new Date(L.t),
      );
    const out = draft(300);
    if (out.ok) throw new Error("the drafter issued a removal the signer cannot be handed");
    expect(out.refusal).toBe("too_large");
    if (out.tooLarge === undefined) throw new Error("the refusal names no field");
    expect(out.tooLarge.field).toBe("stack_targets");
    expect(out.tooLarge.count).toBe(300);
    expect(out.tooLarge.max).toBeGreaterThan(84);
    expect(tooLargeSentence(out.tooLarge)).toContain("stacks to remove");
    // The named largest count really is the boundary of the drafter's length bound.
    expect(draft(out.tooLarge.max).ok).toBe(true);
    expect(draft(out.tooLarge.max + 1).ok).toBe(false);
  });
});
