import { describe, expect, it, vi } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { GENESIS_TAG } from "../authority/read.js";
import { makeEstate } from "../config/__fixtures__/estate.js";
import { createObsLogger } from "../log.js";
import type { LoadedConfig } from "../model/config.js";
import { ExitCode } from "../model/exit.js";
import { ACCOUNT, INSTANCE, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import { estate, foldNow, K1, K2 } from "../testing/defend-authority.js";
import type { Roster } from "../verifier/judge/quorum.js";
import { sealEntry } from "../verifier/ledger.js";
import { keeper, passkey, roster } from "../verifier/testing/judge.js";
import { ANCHOR, defendLedger, ROLE_ARN } from "./__fixtures__/defend-ledger.js";
import { parseArgv } from "./args.js";
import { COMMANDS } from "./commands.js";
import { dispatch } from "./dispatch.js";
import { makeVerifyCommand } from "./verify.js";
import {
  ANCHOR_LAG_MS,
  type AnchorJudge,
  anchorJudgeFrom,
  readDefendTexts,
  renderDefendVerification,
  verifyDefendCommand,
  verifyDefendEntries,
} from "./verify-defend.js";
import { DEFEND_VERIFY_UNREAD } from "./words.js";

// Defend needs a Defend licence in the kernel: the test key stands in for the shipped list.
vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

// (.8): `warden verify --defend` walks the undo ledger from seq 0, recomputes every hash and link, re-verifies
// every signature in every accepted entry against the keeper set at its anchor, and prints each act's effect and
// revert. Exit 0 only when all of that holds, or the ledger is empty.

const CONFIG = { config: { instance_id: "prod", state: { bucket: "wd-state" } } } as unknown as LoadedConfig;
const log = createObsLogger({ level: "silent" });

/** The anchor judge that gives this keeper set for every anchor (or reads nothing, for null). */
const held =
  (r: Roster | null): AnchorJudge =>
  () =>
    r === null ? { kind: "unread" } : { kind: "roster", roster: r };

async function run(w: { store: unknown }, judge: AnchorJudge) {
  const out: string[] = [];
  const res = await verifyDefendCommand(
    { command: { name: "verify", defend: true }, config: CONFIG, log, stdout: (t) => void out.push(t) },
    { store: () => w.store as never, anchors: () => Promise.resolve(judge) },
  );
  return { code: res.kind === "exit" ? res.code : -1, text: out.join("") };
}

describe("verify --defend: the walk", () => {
  it("verifies a ledger whose act is signed by an approver at its anchor, and prints its effect and revert", async () => {
    const w = await defendLedger();
    const read = await readDefendTexts(w.store);
    if (!read.ok) throw new Error(read.reason);
    let asked: unknown = null;
    const v = verifyDefendEntries(read.texts, (a) => {
      asked = a;
      return { kind: "roster", roster: w.roster };
    });
    expect(asked).toMatchObject({ seq: ANCHOR.seq, hash: ANCHOR.hash });
    expect(v.verdict).toBe("verified");
    expect(v.entries).toBe(read.texts.length);
    const act = v.acts[0];
    expect(act).toMatchObject({ act12: w.act12, cls: "standard", intent: "apply", drill: false, live: true });
    expect(act?.signatures).toEqual([{ keeper: "k_alice", result: "verified" }]);
    const text = renderDefendVerification(v);
    expect(text).toContain(`action ${w.act12} standard apply`);
    expect(text).toContain("signatures: 1 of 1 verified (k_alice)");
    expect(text).toContain(`effect: Contain role on ${ROLE_ARN}`);
    expect(text).toContain("step applied (item 0)");
    expect(text).toContain("revert: ends by itself at 2026-10-09T13:00:00Z");
    expect(text).toContain(
      "Verified: every hash and link holds and every signature verified against the approvers at its anchor.",
    );
    // After the revert, the act is not in force and its undo is printed.
    await w.revert();
    const again = await readDefendTexts(w.store);
    if (!again.ok) throw new Error(again.reason);
    const after = verifyDefendEntries(again.texts, held(w.roster));
    expect(after.verdict).toBe("verified");
    expect(after.acts[0]?.live).toBe(false);
    expect(renderDefendVerification(after)).toContain("undone");
  });

  it("counts unchecked plans once across tranches and reports standing actions separately", async () => {
    const w = await defendLedger();
    const entries = w.entries();
    const ctx = { at: "2026-10-09T12:10:00Z", authority_anchor: ANCHOR, verifier_build: "b".repeat(64) };
    const render = () =>
      renderDefendVerification(
        verifyDefendEntries(
          entries.map((e) => canon(e)),
          held(w.roster),
        ),
      );
    for (const tranche of ["now", "held"]) {
      entries.push(
        sealEntry(
          {
            kind: "plan_accepted",
            act_hash: "a".repeat(64),
            expires_at: "2026-10-09T13:00:00Z",
            plan: {
              plan_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
              case_id: "c".repeat(64),
              tranche,
              steps: [tranche === "now" ? 1 : 2],
              apply_at: ctx.at,
            },
          },
          entries.at(-1) ?? null,
          ctx,
        ),
      );
    }
    expect(render()).toContain("1 response plan and 0 standing-order actions");
    expect(render()).not.toContain("every signature verified");
    const firing = sealEntry(
      {
        kind: "standing_fired",
        event: {
          account: "444455556666",
          region: "eu-west-1",
          event_id: "0f0e0d0c-0b0a-4908-8706-05040302abcd",
          event_time: ctx.at,
          sha256: "e".repeat(64),
        },
      },
      entries.at(-1) ?? null,
      ctx,
    );
    entries.push(firing);
    const text = render();
    expect(text).toContain("signatures: 1 of 1 verified (k_alice)");
    expect(text).toContain("1 response plan and 1 standing-order action");
    expect(text).toContain("signatures were not checked by this command");
    expect(text).toContain("Verified: every hash and link holds.");
    expect(text).not.toContain("every signature verified");
  });

  it("fails a signature by a key the approver set at the anchor did not hold, or one that does not verify", async () => {
    const w = await defendLedger();
    const read = await readDefendTexts(w.store);
    if (!read.ok) throw new Error(read.reason);
    const other = roster([keeper("k_alice", [passkey("k_alice")])]);
    const v = verifyDefendEntries(read.texts, held(other));
    expect(v.verdict).toBe("unverified");
    expect(v.acts[0]?.signatures[0]?.result).toBe("unknown_key");
    // The same credential id with another public key: the signature does not verify.
    const impostor = passkey("k_alice", { credential_id: w.key.cred.credential_id });
    const bad = verifyDefendEntries(read.texts, held(roster([keeper("k_alice", [impostor])])));
    expect(bad.acts[0]?.signatures[0]?.result).toBe("failed");
    expect(renderDefendVerification(bad)).toContain("signature 1 did not verify");
    // The authority ledger could not be folded: unread, never a signature-verification failure.
    const none = verifyDefendEntries(read.texts, held(null));
    expect(none.verdict).toBe("unread");
    expect(renderDefendVerification(none)).toContain("the ledger could not be read or folded");
    expect(renderDefendVerification(none)).not.toContain("a signature did not verify");
    // an anchor the scanner's judge splits is refused here, never checked against an older keeper set.
    const stale = verifyDefendEntries(read.texts, () => ({ kind: "split" }));
    expect(stale.verdict).toBe("unverified");
    expect(stale.acts[0]?.signatures[0]?.result).toBe("stale_anchor");
  });

  it("stops at the first entry whose hash or link does not hold", async () => {
    const w = await defendLedger();
    const read = await readDefendTexts(w.store);
    if (!read.ok) throw new Error(read.reason);
    const texts = [...read.texts];
    texts[1] = (texts[1] ?? "").replace('"intent"', '"applied"');
    const v = verifyDefendEntries(texts, held(w.roster));
    expect(v.verdict).toBe("broken");
    expect(v.broken).toMatchObject({ seq: 1 });
    expect(renderDefendVerification(v)).toContain("The chain breaks at seq 1");
    // A missing entry is a broken link too.
    const gap = verifyDefendEntries([texts[0] ?? "", ...read.texts.slice(2)], held(w.roster));
    expect(gap.verdict).toBe("broken");
  });

  it("says a dry run changed nothing", async () => {
    const w = await defendLedger({ drill: true });
    const read = await readDefendTexts(w.store);
    if (!read.ok) throw new Error(read.reason);
    const v = verifyDefendEntries(read.texts, held(w.roster));
    expect(v.verdict).toBe("verified");
    expect(renderDefendVerification(v)).toContain("revert: none needed, a test run changes nothing");
  });

  it("is empty, and exit 0, when the ledger holds nothing and authority was read, and unread when authority was not", () => {
    const empty = verifyDefendEntries([], held(roster([])));
    expect(empty.verdict).toBe("empty");
    expect(renderDefendVerification(empty)).toContain("the Defend ledger is empty");
    const unread = verifyDefendEntries([], held(null));
    expect(unread.verdict).toBe("unread");
    expect(renderDefendVerification(unread)).not.toContain("Verified: the Defend ledger is empty.");
  });
});

describe("verify --defend: the command", () => {
  it("exits 0 on a verified ledger, 1 when a signature does not verify, and prints DEFEND_VERIFY_UNREAD when unread without IAM refusal", async () => {
    const w = await defendLedger();
    const ok = await run(w, held(w.roster));
    expect(ok.code).toBe(ExitCode.OK);
    expect(ok.text).toContain("Verified:");
    const other = roster([keeper("k_alice", [passkey("k_alice")])]);
    const bad = await run(w, held(other));
    expect(bad.code).toBe(ExitCode.FAILED);
    expect(bad.text).toContain("Not verified:");
    const unread = await run(w, held(null));
    expect(unread.code).toBe(ExitCode.FAILED);
    expect(unread.text).toContain(DEFEND_VERIFY_UNREAD);
    expect(unread.text).not.toContain("AWS denied");
    // Even an empty Defend ledger prints DEFEND_VERIFY_UNREAD and never "Verified: the Defend ledger is empty."
    const emptyOut: string[] = [];
    const emptyStore = {
      readHead: async () => ({ state: "absent" as const }),
      scan: async () => ({ tampered: [], keys: [] }),
      read: async () => ({ state: "absent" as const }),
    };
    const emptyUnread = await verifyDefendCommand(
      { command: { name: "verify", defend: true }, config: CONFIG, log, stdout: (t) => void emptyOut.push(t) },
      { store: () => emptyStore as never, anchors: () => Promise.resolve(held(null)) },
    );
    expect(emptyUnread).toEqual({ kind: "exit", code: ExitCode.FAILED });
    expect(emptyOut.join("")).toContain(DEFEND_VERIFY_UNREAD);
    expect(emptyOut.join("")).not.toContain("Verified: the Defend ledger is empty.");
  });

  it("prints DEFEND_VERIFY_UNREAD with the fold reason on awaiting_genesis, degraded fold and 500, and STATE_READ_REFUSED only on real AccessDenied", async () => {
    const emptyStore = {
      readHead: async () => ({ state: "absent" as const }),
      scan: async () => ({ tampered: [], keys: [] }),
      read: async () => ({ state: "absent" as const }),
    };
    const paths = makeEstate();
    async function runDispatched(open: NonNullable<Parameters<typeof verifyDefendCommand>[1]>["authority"]) {
      const out: string[] = [];
      const err: string[] = [];
      const code = await dispatch(["verify", "--defend"], {
        paths,
        env: {},
        log,
        stdout: (t) => void out.push(t),
        stderr: (t) => void err.push(t),
        commands: {
          ...COMMANDS,
          verify: makeVerifyCommand({
            defend: {
              store: () => emptyStore as never,
              ...(open === undefined ? {} : { authority: open }),
            },
          }),
        },
      });
      return { code, out: out.join(""), err: err.join("") };
    }

    // 1. awaiting_genesis (empty signed-records bucket, no first signature yet)
    const awaiting = await runDispatched({
      open: async () => ({
        account: ACCOUNT,
        close: () => undefined,
        sources: () => ({
          hub: {
            listVersions: async () => ({ objects: [], next: null }),
            getObject: () => Promise.reject(new Error("unused")),
          },
          mailbox: null,
          tags: { roleTags: async () => ({}) },
          checkpoint: null,
        }),
      }),
    });
    expect(awaiting.code).toBe(ExitCode.FAILED);
    expect(awaiting.out).toContain(DEFEND_VERIFY_UNREAD);
    expect(awaiting.out).toContain("awaiting the first signature");
    expect(awaiting.err).toBe("");
    expect(`${awaiting.out}${awaiting.err}`).not.toContain("AWS denied");
    expect(`${awaiting.out}${awaiting.err}`).not.toContain("STATE_READ_REFUSED");

    // 2. Degraded fold (genesis_mismatch: commitment tag does not match first signature)
    const L = new Ledger(ACCOUNT, INSTANCE);
    L.genesis([newKey(keeperId(1))]);
    const degraded = await runDispatched({
      open: async () => ({
        account: ACCOUNT,
        close: () => undefined,
        sources: (_b, signal) => {
          const base = ledgerSources(L)(signal);
          return { ...base, tags: { roleTags: async () => ({ [GENESIS_TAG]: "0".repeat(64) }) } };
        },
      }),
    });
    expect(degraded.code).toBe(ExitCode.FAILED);
    expect(degraded.out).toContain(DEFEND_VERIFY_UNREAD);
    expect(degraded.out).toContain("genesis_mismatch");
    expect(degraded.err).toBe("");
    expect(`${degraded.out}${degraded.err}`).not.toContain("AWS denied");
    expect(`${degraded.out}${degraded.err}`).not.toContain("STATE_READ_REFUSED");

    // 3. 500 read error (InternalError, non-IAM fault)
    const err500 = Object.assign(new Error("InternalError"), {
      name: "InternalError",
      $metadata: { httpStatusCode: 500 },
    });
    const serverErr = await runDispatched({
      open: async () => ({
        account: ACCOUNT,
        close: () => undefined,
        sources: () => ({
          hub: { listVersions: () => Promise.reject(err500), getObject: () => Promise.reject(err500) },
          mailbox: null,
          tags: { roleTags: async () => ({}) },
          checkpoint: null,
        }),
      }),
    });
    expect(serverErr.code).toBe(ExitCode.FAILED);
    expect(serverErr.out).toContain(DEFEND_VERIFY_UNREAD);
    expect(serverErr.out).toContain("InternalError");
    expect(serverErr.err).toBe("");
    expect(`${serverErr.out}${serverErr.err}`).not.toContain("AWS denied");
    expect(`${serverErr.out}${serverErr.err}`).not.toContain("STATE_READ_REFUSED");

    // 4. Real AWS AccessDenied prints STATE_READ_REFUSED on stderr and nothing on stdout.
    const denied = Object.assign(new Error("AccessDenied"), {
      name: "AccessDenied",
      $metadata: { httpStatusCode: 403 },
    });
    const refused = await runDispatched({
      open: async () => ({
        account: ACCOUNT,
        close: () => undefined,
        sources: () => ({
          hub: { listVersions: () => Promise.reject(denied), getObject: () => Promise.reject(denied) },
          mailbox: null,
          tags: { roleTags: async () => ({}) },
          checkpoint: null,
        }),
      }),
    });
    expect(refused.code).toBe(ExitCode.FAILED);
    expect(refused.out).toBe("");
    expect(refused.err).toContain("STATE_READ_REFUSED");
    expect(refused.err).toContain("AWS denied");
  });

  it("propagates an authority session or IAM refusal from readLedger without printing empty or not-verified", async () => {
    const emptyStore = {
      readHead: async () => ({ state: "absent" as const }),
      scan: async () => ({ tampered: [], keys: [] }),
      read: async () => ({ state: "absent" as const }),
    };
    const cfg = {
      config: { instance_id: "prod", state: { bucket: "wd-state" }, authority: { generation: 1 } },
    } as unknown as LoadedConfig;
    for (const [errName] of [["ExpiredToken"], ["AccessDenied"]] as const) {
      const err = Object.assign(new Error(errName), { name: errName, $metadata: { httpStatusCode: 403 } });
      const out: string[] = [];
      await expect(
        verifyDefendCommand(
          { command: { name: "verify", defend: true }, config: cfg, log, stdout: (t) => void out.push(t) },
          {
            store: () => emptyStore as never,
            authority: {
              open: async () => ({
                account: "123456789012",
                close: () => undefined,
                sources: () => ({
                  hub: {
                    listVersions: () => Promise.reject(err),
                    getObject: () => Promise.reject(err),
                  },
                  mailbox: null,
                  tags: { roleTags: () => Promise.reject(err) },
                  checkpoint: null,
                }),
              }),
            },
          },
        ),
      ).rejects.toMatchObject({ name: errName });
      expect(out).toEqual([]);
    }
  });

  it("exits 1 when an entry has a second version (tampered)", async () => {
    const w = await defendLedger();
    const key = w.bucket.objects.find((o) => o.key.endsWith("/defend/ledger/000000000001.json"));
    if (key === undefined) throw new Error("no entry");
    w.bucket.objects.push({ ...key, versionId: "v-extra", isLatest: false } as never);
    const res = await run(w, held(w.roster));
    expect(res.code).toBe(ExitCode.FAILED);
    expect(res.text).toContain("tampered");
  });

  it("is what verify does with --defend, and the flag parses alone", async () => {
    expect(parseArgv(["verify", "--defend"])).toEqual({ name: "verify", defend: true });
    expect(() => parseArgv(["verify", "--defend", "--ledger"])).toThrow(/no other flag/);
    expect(() => parseArgv(["verify", "--defend=yes"])).toThrow(/no value/);
    const w = await defendLedger();
    const out: string[] = [];
    const cmd = makeVerifyCommand({ defend: { store: () => w.store, anchors: () => Promise.resolve(held(w.roster)) } });
    const res = await cmd({
      command: { name: "verify", defend: true },
      config: CONFIG,
      log,
      stdout: (t) => void out.push(t),
    });
    expect(res).toEqual({ kind: "exit", code: 0 });
    expect(out.join("")).toContain(`action ${w.act12}`);
    expect(COMMANDS.verify).toBeDefined();
  });
});

describe("the approver set at an anchor", () => {
  // the CLI's reader is the scanner's judge (rostersFrom, which walked back to any older head, is gone).
  it("folds the ledger at the entry's time and answers only for the anchor's head", () => {
    const { L } = estate(true);
    const now = L.now();
    const st = foldNow(L);
    const head = st.head;
    if (head === null) throw new Error("no head");
    const at = anchorJudgeFrom({ input: L.input(), now, aws_answers: 0 });
    const r = at({ seq: head.seq, hash: head.hash, at_ms: now.early });
    expect(r.kind === "roster" ? r.roster.keepers.map((k) => k.keeper_id) : r.kind).toEqual([K1]);
    expect(at({ seq: head.seq, hash: "0".repeat(64), at_ms: now.early })).toEqual({ kind: "split" });
    expect(at({ seq: head.seq + 1, hash: head.hash, at_ms: now.early })).toEqual({ kind: "split" });
  });
});

// review: the recompute's anchor judge. The whole fold's chain says whether an anchor is a real record; a real one must
// be the head the verifier could have folded within its lag before the entry's time.
describe("the anchor judge", () => {
  it("gives the approver set for the head the verifier folded, and splits a made-up, future or stale anchor", () => {
    const { L } = estate(false);
    const now = L.now();
    const st = foldNow(L);
    const head = st.head;
    if (head === null) throw new Error("no head");
    const judge = anchorJudgeFrom({ input: L.input(), now, aws_answers: 0 });
    const honest = judge({ seq: head.seq, hash: head.hash, at_ms: now.early });
    expect(honest.kind).toBe("roster");
    if (honest.kind === "roster") expect(honest.roster.keepers.map((k) => k.keeper_id).sort()).toEqual([K1, K2].sort());
    // A real seq with the wrong hash, and a seq past the head.
    expect(judge({ seq: head.seq, hash: "0".repeat(64), at_ms: now.early })).toEqual({ kind: "split" });
    expect(judge({ seq: head.seq + 1, hash: head.hash, at_ms: now.early })).toEqual({ kind: "split" });
    // A real record, but one the authority had moved past days before the entry: the keeper set from before the
    // change (here, before the second keeper joined) does not verify again.
    const first = Math.min(...st.chain.keys());
    const old = judge({ seq: first, hash: st.chain.get(first) as string, at_ms: now.early });
    expect(old).toEqual({ kind: "split" });
    // The head written just before the entry, within the verifier's lag, is still its anchor.
    expect(judge({ seq: head.seq, hash: head.hash, at_ms: now.early + ANCHOR_LAG_MS - 1_000 }).kind).toBe("roster");
  });

  it("judges nothing from a ledger it could not read: every anchor is unread, never a split", () => {
    const { L } = estate(true);
    const judge = anchorJudgeFrom({ input: { ...L.input(), hub: null }, now: L.now(), aws_answers: 0 });
    expect(judge({ seq: 0, hash: "0".repeat(64), at_ms: L.now().early })).toEqual({ kind: "unread" });
  });
});
