import { describe, expect, it, vi } from "vitest";
import { draftGenesis, genesisEnrolLink } from "../console/authority/genesis.js";
import { IntentSigner } from "../console/intent.js";
import { sha256Hex } from "../model/primitives.js";
import { MIN_SIGN_BY_LEFT_MS, storedBytes } from "../notary/place.js";
import { pairFirstSignature } from "../setup/first-signature.js";
import { eksFoundingSnapshot, issueFoundingDraft } from "../setup/founding-draft.js";
import { drawSetupCode } from "../setup/genesis.js";
import { checkFoundingDraft, registerPairedFoundingWalk } from "../signer/__fixtures__/draft-roundtrip.js";
import {
  ACCOUNT,
  BUCKET,
  ceremonyFor,
  claimOf,
  INSTANCE,
  Ledger,
  newKey,
  ORIGIN,
  RP_ID,
  T0,
} from "../testing/authority-ledger.js";
import { type PairingInstall, pairingWords, reviewPairing } from "./genesis-pairing.js";
import { canon } from "./kernel/canon.js";
import { describeWarrant } from "./kernel/describe.js";
import { enrolChallenge } from "./kernel/enrol.js";
import { fold } from "./kernel/fold.js";
import { foundingTranscript } from "./kernel/founding-transcript.js";
import { readGenesis } from "./kernel/genesis.js";
import { deploymentSha256 } from "./kernel/genesis-deployment.js";
import { parseEnvelope } from "./kernel/record.js";
import type { Json } from "./kernel/strictjson.js";

const OWNER = "owner@example.com";
const drawn = drawSetupCode((n) => new Uint8Array(n).fill(17), OWNER);
const release = {
  version: "1.0.0",
  release_sha256: "a".repeat(64),
  kernel_sha256: "b".repeat(64),
  seq: 1,
  fold_rules: ["cap_unattested", "last_credential", "model_target_v1"],
};
const at: PairingInstall = {
  instanceId: INSTANCE,
  account: ACCOUNT,
  bucket: BUCKET,
  generation: 1,
  commitment: drawn.commitment,
  owner: OWNER,
  consoleOrigin: "https://console.wd.example.test",
  signingOrigin: ORIGIN,
  releaseSha256: release.release_sha256,
  kernelSha256: release.kernel_sha256,
  deadline: T0 + 60_000,
};

function candidate(carry?: Parameters<typeof draftGenesis>[0]["carry"]) {
  const made = draftGenesis(
    {
      ...(carry === undefined ? {} : { carry }),
      pairedCommitment: at.commitment,
      display: "Owner",
      emailHmac: "c".repeat(64),
      instanceId: INSTANCE,
      signingHostname: RP_ID,
      consoleOrigin: at.consoleOrigin,
      install: {
        founderEmail: OWNER,
        hubAccountId: ACCOUNT,
        authorityBucket: BUCKET,
        generation: 1,
        release,
        params: [],
        acceptedGaps: [],
      },
    },
    new Date(T0),
  );
  if (!made.ok) throw new Error(made.refusal);
  const d = made.draft;
  const body = JSON.parse(d.text) as { keeper: Record<string, Json> } & Record<string, Json>;
  const key = newKey(d.keeperId);
  const record = (k: typeof key) => ({
    v: 2 as const,
    body_c14n: canon({ ...body, keeper: { ...body.keeper, credentials: [claimOf(k)] } }),
    ceremonies: [ceremonyFor(k, d.challenge)],
  });
  return { body, key, record, d };
}

describe("paired first signature", () => {
  it("holds the opening until the exact reviewed ceremony is ready", () => {
    const { d, key, record } = candidate();
    const pending = record(key);
    const raw = canon(pending);
    expect(raw).not.toContain(drawn.code);
    expect(readGenesis(pending.body_c14n).ok).toBe(false);
    const approved = reviewPairing(Buffer.from(raw), at, drawn.code, T0 + 1, d.challenge);
    expect(approved).not.toBeNull();
    if (approved === null) return;
    expect(approved.reading.join("\n")).toContain(
      `public key SHA-256 ${sha256Hex(Buffer.from(key.spki, "base64url"))}`,
    );
    expect(approved.words.split(" ")).toHaveLength(6);
    expect(pairingWords(pending)).toBe(approved.words);
    const publicEnvelope = canon({ ceremonies: pending.ceremonies, body_c14n: pending.body_c14n, v: 2 });
    expect(approved.digest).toBe(sha256Hex(`wardensec.founding.v1\n${publicEnvelope}`));
    expect(approved.digest).not.toBe(sha256Hex(publicEnvelope));
    const openedRecord = parseEnvelope(Buffer.from(approved.record), { source: "mailbox" });
    if (!openedRecord.ok) throw new Error("invalid opened record");
    expect(foundingTranscript(openedRecord.record)).toEqual({ digest: approved.digest, confirmation: approved.digest });

    const opened = JSON.parse(approved.record) as { body_c14n: string };
    expect(readGenesis(opened.body_c14n).ok).toBe(true);
    const warrant = describeWarrant(opened.body_c14n, d.facts);
    expect(warrant.ok && warrant.warrant.rows).toContainEqual({
      label: "Setup confirmation (hash)",
      value: approved.digest,
    });
    expect(enrolChallenge(JSON.parse(opened.body_c14n))).toBe(d.challenge);
  });

  it("binds the deployment digest and the effective role protections into paired genesis", () => {
    const facts = {
      deploy_assumers: [],
      path_access: [],
      path_targets: ["arn:aws:lambda:eu-west-1:111122223333:function:wardensec-defend"],
      alarm_targets: [],
      concurrency: "shared" as const,
      network: ["VpcId: vpc-demo"],
    };
    const digest = "e12383fd7764d77207c864449b865f5d116755c461fd795b240a99c0e559f805";
    expect(deploymentSha256(facts)).toBe(digest);
    expect(
      enrolChallenge({
        ctx: "wardensec.authority.v2",
        kind: "genesis",
        keeper: {},
        setup: { commitment: "c".repeat(64) },
        defend_deployment: { facts, sha256: digest },
      }),
    ).toBe("bA51JP_b044JRp0rRl1-2z2T2BzjkTGVaPQF3nggrI8");
    const { key, record, d } = candidate({
      license: null,
      defend: {
        classes: ["contain"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: { breakglass: [{ arn: `arn:aws:iam::${ACCOUNT}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE01" }] },
      },
      defendDeployment: { facts, sha256: deploymentSha256(facts) },
    });
    const reviewed = reviewPairing(Buffer.from(canon(record(key))), at, drawn.code, T0 + 1, d.challenge);
    if (reviewed === null) throw new Error("expected valid deployment");
    const body = JSON.parse(reviewed.body);
    expect(enrolChallenge(body)).toBe(d.challenge);
    expect(readGenesis(canon({ ...body, setup: { code: body.setup.code, owner_fp: body.setup.owner_fp } })).ok).toBe(
      false,
    );
    const { defend_deployment: deployment, ...missing } = body;
    expect(readGenesis(canon(missing)).ok).toBe(false);
    expect(enrolChallenge(missing)).not.toBe(d.challenge);
    expect(readGenesis(canon({ ...body, defend_deployment: { ...deployment, sha256: "0".repeat(64) } })).ok).toBe(
      false,
    );
    expect(readGenesis(canon({ ...body, defend: { ...body.defend, settings: {} } })).ok).toBe(false);
    const changed = { ...facts, concurrency: "reserved" as const };
    expect(
      enrolChallenge({ ...body, defend_deployment: { facts: changed, sha256: deploymentSha256(changed) } }),
    ).not.toBe(d.challenge);
  });

  it("names the signed deployment role from the pairing header's own account", () => {
    const facts = {
      deploy_assumers: [
        { arn: `arn:aws:iam::${ACCOUNT}:role/Wardensec-DeployV2`, unique_id: "AROAEXAMPLEEXAMPLE01" },
        { arn: "arn:aws:iam::000000000007:role/Wardensec-Deploy", unique_id: "AROAEXAMPLEEXAMPLE02" },
      ],
      path_access: [],
      path_targets: [`arn:aws:lambda:eu-west-1:${ACCOUNT}:function:wardensec-defend`],
      alarm_targets: [],
      concurrency: "shared" as const,
      network: ["VpcId: vpc-demo"],
    };
    const { key, record, d } = candidate({
      license: null,
      defend: {
        classes: ["contain"],
        scope: { accounts: [ACCOUNT], clusters: [] },
        hold: [{ account_id: ACCOUNT, mode: "account" }],
        release_keyset_sha256: "9".repeat(64),
        settings: { breakglass: [{ arn: `arn:aws:iam::${ACCOUNT}:role/Admin`, unique_id: "AROAEXAMPLEEXAMPLE03" }] },
      },
      defendDeployment: { facts, sha256: deploymentSha256(facts) },
    });
    const reviewed = reviewPairing(Buffer.from(canon(record(key))), at, drawn.code, T0 + 1, d.challenge);
    expect(reviewed?.reading.join("\n")).toContain(
      "Defend never acts on: the account root user, Wardensec-DeployV2, roles that may assume it, and the break-glass identities",
    );
  });

  it("reconstructs the EKS chart snapshot only from the pinned manifest and settled install stacks", async () => {
    const names = ["cluster", "hub", "hub-global", "gate", "address", "edge"];
    const manifest = Buffer.from(
      JSON.stringify({
        v: 1,
        widening: [],
        time_boxed: [],
        never_replace: [],
        templates: Object.fromEntries(
          names.map((n) => [
            `wardensec-${n}.yaml`,
            n === "gate"
              ? { GateBootstrap: { class: "derived", effect: "neutral", because: "bootstrap", public: true } }
              : {},
          ]),
        ),
      }),
    );
    const call = vi.fn((_svc: string, _op: string, params: Record<string, unknown>) =>
      Promise.resolve({
        Stacks: [
          {
            StackName: params.StackName,
            StackStatus: "CREATE_COMPLETE",
            Parameters:
              params.StackName === "wardensec-gate" ? [{ ParameterKey: "GateBootstrap", ParameterValue: "yes" }] : [],
          },
        ],
      }),
    );
    const reader = { call } as unknown as Parameters<typeof eksFoundingSnapshot>[2];
    expect(await eksFoundingSnapshot(manifest, "0".repeat(64), reader)).toBeNull();
    expect(call).not.toHaveBeenCalled();
    expect(await eksFoundingSnapshot(manifest, sha256Hex(manifest), reader)).toBe(
      sha256Hex(JSON.stringify([{ stack: "gate", name: "GateBootstrap", value_sha256: sha256Hex("no"), shown: "no" }])),
    );
    expect(call).toHaveBeenCalledTimes(6);
  });

  it("issues fresh terminal-owned terms before credential creation and checks the install snapshot", async () => {
    const input = {
      display: "Founder",
      emailHmac: "c".repeat(64),
      pairedCommitment: at.commitment,
      install: { founderEmail: OWNER, params: [], acceptedGaps: [] },
      carry: { license: null },
    };
    const publishDraft = vi.fn(() => Promise.resolve());
    const port = { publishDraft, candidate: () => Promise.resolve(Buffer.from(JSON.stringify(input))) };
    const issue = (pin: string) =>
      issueFoundingDraft(at, { release: "v1.0.0", seq: 1 }, pin, null, null, port, () => T0);
    expect(await issue("0".repeat(64))).toBeNull();
    const first = await issue(sha256Hex("[]"));
    const second = await issue(sha256Hex("[]"));
    if (!first || !second) throw new Error("issuer refused");
    expect(publishDraft).toHaveBeenCalledTimes(2);
    expect(first.challenge).not.toBe(second.challenge);
    expect(Date.parse(JSON.parse(first.text).sign_by)).toBe(at.deadline);
    expect(JSON.parse(first.text)).toMatchObject({
      instance_id: at.instanceId,
      install: { release },
      keeper: { display: "Founder" },
    });
    expect(first.text).not.toContain(drawn.code);
  });

  it("folds the browser ceremony issued and confirmed by terminal pairing", async () => {
    const inputs = {
      display: "Founder",
      emailHmac: "c".repeat(64),
      pairedCommitment: at.commitment,
      install: { founderEmail: OWNER, params: [], acceptedGaps: [] },
      carry: { license: null },
    };
    const draft = await issueFoundingDraft(
      at,
      { release: `v${release.version}`, seq: release.seq },
      sha256Hex("[]"),
      null,
      null,
      { publishDraft: () => Promise.resolve(), candidate: () => Promise.resolve(Buffer.from(JSON.stringify(inputs))) },
      () => T0,
    );
    if (!draft) throw new Error("issuer refused");
    const intent = new IntentSigner(Buffer.alloc(32, 8)).issue("founder", "first-signature", T0);
    const link = genesisEnrolLink(RP_ID, draft, intent);
    const submitted = await checkFoundingDraft(
      { status: 200, headers: {}, body: `<a href="${link}">Sign</a>` },
      T0 + 1,
      "console.wd.example.test",
    );
    const L = new Ledger(at.account, at.instanceId);
    L.genesisCommitment = at.commitment;
    let head: string | null = null;
    const confirmed = await pairFirstSignature(at, drawn.code, {
      challenge: draft.challenge,
      candidate: async () => Buffer.from(submitted.record),
      confirm: (_words, _deadline, reading) => {
        expect(reading.join(" ")).toContain("Founder");
        return Promise.resolve(true);
      },
      submit: (record, text) => {
        const raw = Buffer.from(record);
        const submitted = parseEnvelope(raw, { source: "mailbox" });
        if (!submitted.ok) throw new Error(submitted.stray);
        const persisted = storedBytes(submitted.record, 0);
        L.drain(
          {
            seq: null,
            lm: T0,
            body: JSON.parse(text),
            body_c14n: text,
            body_sha256: sha256Hex(text),
            hash: sha256Hex(raw),
            raw,
          },
          T0 + 2,
        );
        const zero = L.hub[0];
        if (zero === undefined) throw new Error("missing first record");
        L.hub[0] = { ...zero, bytes: persisted };
        head = sha256Hex(persisted);
        return Promise.resolve("landed");
      },
      recordedHash: () => Promise.resolve(head),
      sleep: () => Promise.resolve(),
      now: () => T0 + 1,
    });
    expect(confirmed).toBe("landed");
    const state = fold(L.input(), L.now());
    expect(state.status).toBe("folded");
    expect(state.degraded).toBeNull();
    expect(state.head?.hash).toBe(head);
    const landed = L.hub[0];
    if (!landed?.bytes) throw new Error("missing the stored position-zero record");
    registerPairedFoundingWalk(submitted, { key: landed.key, bytes: landed.bytes }, state);
  });

  it("rejects a stored receipt whose transcript hash differs even when the ceremony still matches", () => {
    const { key, record, d } = candidate();
    const reviewed = reviewPairing(Buffer.from(canon(record(key))), at, drawn.code, T0 + 1, d.challenge);
    if (!reviewed) throw new Error("issuer refused");
    const p = parseEnvelope(Buffer.from(reviewed.record), { source: "mailbox" });
    if (!p.ok) throw new Error("bad fixture");
    const L = new Ledger();
    L.genesisCommitment = at.commitment;
    L.genesis([key]);
    const zero = L.hub[0];
    if (!zero) throw new Error("no position zero");
    const check = (body: string) => {
      L.hub[0] = { ...zero, lm: T0 + 1, bytes: storedBytes({ ...p.record, body_c14n: body }, 0) };
      return fold(L.input(), L.now());
    };
    expect(check(reviewed.body).status).toBe("folded");
    const body = JSON.parse(reviewed.body);
    const { confirmed: _confirmed, ...withoutConfirmation } = body.setup;
    expect(check(canon({ ...body, setup: withoutConfirmation })).degraded).not.toBeNull();
    expect(
      check(canon({ ...body, setup: { code: body.setup.code, owner_fp: body.setup.owner_fp } })).degraded,
    ).not.toBeNull();
    body.setup.confirmed = "f".repeat(64);
    expect(check(canon(body)).degraded).not.toBeNull();
  });

  it("rejects another installation, expired requests and a different capability", () => {
    const { key, record, d } = candidate();
    const raw = Buffer.from(canon(record(key)));
    expect(reviewPairing(raw, { ...at, generation: 2 }, drawn.code, T0 + 1, d.challenge)).toBeNull();
    expect(
      reviewPairing(raw, { ...at, signingOrigin: "https://other.example.test" }, drawn.code, T0 + 1, d.challenge),
    ).toBeNull();
    expect(reviewPairing(raw, at, drawn.code, at.deadline, d.challenge)).toBeNull();
    expect(reviewPairing(raw, at, "A".repeat(24), T0 + 1, d.challenge)).toBeNull();
  });

  it("binds the check words to the passkey and refuses a substituted signed choice", () => {
    const { key, record, body, d } = candidate();
    const first = record(key);
    const replacement = record(newKey(key.keeper));
    expect(pairingWords(first)).not.toBe(pairingWords(replacement));
    const modified = { ...first, body_c14n: canon({ ...JSON.parse(first.body_c14n), note: "Different terms." }) };
    expect(reviewPairing(Buffer.from(canon(modified)), at, drawn.code, T0 + 1, d.challenge)).toBeNull();
    const altered = JSON.parse(first.body_c14n);
    altered.keeper.display = "Other approver";
    expect(
      reviewPairing(Buffer.from(canon({ ...first, body_c14n: canon(altered) })), at, drawn.code, T0 + 1, d.challenge),
    ).toBeNull();
    expect(reviewPairing(Buffer.from(canon(first)), at, drawn.code, T0 + 1, candidate().d.challenge)).toBeNull();
    expect(body.setup).toEqual({ commitment: at.commitment });
  });

  it.each(["landed", "lost reply"] as const)("checks the frozen submission against storage after %s", async (reply) => {
    const { key, record, d } = candidate();
    const first = Buffer.from(canon(record(key)));
    const other = Buffer.from(canon(record(newKey(key.keeper))));
    const submitted = vi.fn(() => {
      if (reply === "lost reply") return Promise.reject(new Error("response unavailable"));
      return Promise.resolve("landed" as const);
    });
    const port = {
      challenge: d.challenge,
      candidate: vi.fn().mockResolvedValueOnce(first).mockResolvedValue(other),
      confirm: vi.fn(async () => true),
      submit: submitted,
      recordedHash: async () => null,
      sleep: () => Promise.resolve(),
      now: () => T0 + 1,
    };
    const expected = reviewPairing(first, at, drawn.code, T0 + 1, d.challenge);
    const parsed = parseEnvelope(Buffer.from(expected?.record ?? ""), { source: "mailbox" });
    if (!parsed.ok) throw new Error("expected a reviewed record");
    const hash = sha256Hex(storedBytes(parsed.record, 0));
    const recordedHash = vi.fn().mockResolvedValueOnce(null).mockResolvedValue(hash);
    expect(await pairFirstSignature(at, drawn.code, { ...port, recordedHash })).toBe("landed");
    expect(port.candidate).toHaveBeenCalledTimes(1);
    expect(port.confirm).toHaveBeenCalledExactlyOnceWith(
      expected?.words,
      (expected?.signBy ?? 0) - MIN_SIGN_BY_LEFT_MS,
      expected?.reading,
    );
    expect(submitted).toHaveBeenCalledExactlyOnceWith(expected?.record, expected?.body, expected?.digest);
  });

  it("refuses to attribute a competing terminal's record to an uncertain submission", async () => {
    const { key, record, d } = candidate();
    const raw = Buffer.from(canon(record(key)));
    const submit = vi.fn(async () => "unread" as const);
    const recordedHash = vi.fn().mockResolvedValueOnce(null).mockResolvedValue("e".repeat(64));
    expect(
      await pairFirstSignature(at, drawn.code, {
        challenge: d.challenge,
        candidate: async () => raw,
        confirm: async () => true,
        submit,
        recordedHash,
        now: () => T0 + 1,
        sleep: () => Promise.resolve(),
      }),
    ).toBe("occupied");
    expect(submit).toHaveBeenCalledTimes(1);
  });

  it("does not release the capability after refusal, timeout or a replay after position zero", async () => {
    const { key, record, d } = candidate();
    let clock = T0 + 1;
    const submit = vi.fn(async () => "landed" as const);
    const port = {
      challenge: d.challenge,
      candidate: async () => Buffer.from(canon(record(key))),
      confirm: async () => false,
      submit,
      recordedHash: async () => null,
      sleep: () => Promise.resolve(),
      now: () => clock,
    };
    expect(await pairFirstSignature(at, drawn.code, port)).toBe("closed");
    const late = () => {
      clock = at.deadline;
      return Promise.resolve(true);
    };
    expect(await pairFirstSignature(at, drawn.code, { ...port, confirm: late })).toBe("closed");
    clock = T0 + 1;
    expect(await pairFirstSignature(at, drawn.code, { ...port, recordedHash: async () => "f".repeat(64) })).toBe(
      "occupied",
    );
    expect(submit).not.toHaveBeenCalled();
  });
});
