import { describe, expect, it } from "vitest";
import {
  FIXTURE_GUARDS,
  FIXTURE_KERNEL,
  FIXTURE_PARAMS_SHA,
  fixtureLedger,
  fixtureObjects,
  foundedLedger,
  trustOutcome,
} from "../authority/__fixtures__/trust-release.js";
import { evidenceOf } from "../authority/evidence.js";
import type { FoldInput } from "../authority/kernel/fold.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { ownTrust, trustHashes } from "../authority/kernel/trust.js";
import { manifestText } from "../release/manifest.js";
import { releaseText } from "../release/text.js";
import { DAY, hex, type Key, keeperId, type Ledger, MIN, type Placed } from "../testing/authority-ledger.js";
import { keeperReleaseApprovals, keeperReleaseDeployment } from "./keeper-deployments.js";
import { ledgerFolder } from "./ledger-fold.js";

// The gate folds as the adopted release. A setting signed on an earlier release is still judged by that release's own
// params.json, which only its release.txt names: genesis and the console's adoption sign no params hash.

const K1 = keeperId(1);
const COMMITMENT = "7".repeat(64);

function world(ledger: { L: Ledger; key: Key; params?: Placed } = fixtureLedger()) {
  const { L, key, params } = ledger;
  const settle = () => L.wait(3 * DAY + 10 * MIN);
  // No derivation is held: the bucket has only the releases themselves.
  const { store, release } = fixtureObjects({ derived: false });
  settle();

  /** Stocks a later release with the same params.json and signs its adoption in the console's form. */
  const adopt = (version: string, mark: string) => {
    const manifest = { ...release.manifest, commit: mark.repeat(40), guards: FIXTURE_GUARDS };
    const text = new Uint8Array(Buffer.from(releaseText(manifestText(manifest)), "latin1"));
    const json = new Uint8Array(Buffer.from(JSON.stringify(manifest)));
    const sha = hex(text);
    store
      .put(`sha256/${sha}`, text)
      .put(`sha256/${hex(json)}`, json)
      .put(`stock/${sha}.txt`, Buffer.from(`json sha256:${hex(json)}\n`));
    const body: Record<string, Json> = {
      version,
      release_sha256: sha,
      kernel_sha256: FIXTURE_KERNEL,
      guards: { ...FIXTURE_GUARDS },
      trust: trustHashes(ownTrust()) as Record<string, Json>,
      deployment_intents_sha256: COMMITMENT,
    };
    const placed = L.put("release.adopt", K1, body, { key });
    return { sha, placed };
  };

  /** Signs AlertEmail's next value on `release_sha256`. */
  const set = (release_sha256: string, before: string, after: string) =>
    L.put(
      "install.params",
      K1,
      {
        release_sha256,
        changes: [
          {
            stack: "hub",
            name: "AlertEmail",
            before_sha256: before.repeat(64),
            after_sha256: after.repeat(64),
            shown: null,
            effect: "widens",
          },
        ],
        expires: null,
      },
      { key },
    );

  const folded = async () => {
    let input: FoldInput | undefined;
    const state = await ledgerFolder({
      authority: {
        read: () => {
          const { hub, mailbox, commitments, checkpoint } = L.input();
          return Promise.resolve({ hub, mailbox, commitments, checkpoint });
        },
      },
      objects: store,
      authorityBucket: L.bucket,
      account: L.account,
      now: () => L.now().late,
      onRead: (read) => {
        input = read;
      },
    })();
    return { state, input: input as unknown as FoldInput };
  };
  return { params, store, release, settle, adopt, set, folded };
}

describe("ledgerFolder", () => {
  it("requests the new release's deployment when a setting was signed on the founding release", async () => {
    const w = world();
    const next = w.adopt("1.4.3", "1");
    w.settle();
    const { state, input } = await w.folded();
    expect(evidenceOf(state)).toEqual([]);
    expect(state.degraded).toBeNull();
    expect(trustOutcome(state, w.params as Placed).refused).toBeNull();
    expect(keeperReleaseDeployment(state, input)).toEqual({
      releaseSha256: next.sha,
      approvalSha256: next.placed.body_sha256,
      commitment: COMMITMENT,
    });
  });

  it("runs a plan signed again under its newest approval, unless an earlier one finished it", async () => {
    const w = world();
    const first = w.adopt("1.4.3", "1").placed.body_sha256;
    w.settle();
    const again = w.adopt("1.4.3", "1").placed.body_sha256;
    w.settle();
    expect(again).not.toBe(first);
    const { state, input } = await w.folded();
    const approval = (finished?: string) => keeperReleaseDeployment(state, input, finished)?.approvalSha256;
    expect(approval()).toBe(again);
    expect(approval(first)).toBe(first);
    expect(approval(again)).toBe(again);
  });

  // With two approvers, an adoption signed first can be applied last.
  it("reads the approvals of a plan in the order the fold applied them, and ends them at another release", async () => {
    const w = world();
    const sign = (name: string, mark = "1") => {
      const { body_sha256 } = w.adopt(name, mark).placed;
      w.settle();
      return body_sha256;
    };
    const [first, again, between, last] = [sign("1.4.3"), sign("1.4.3"), sign("1.4.4", "2"), sign("1.4.3")];
    const { state, input } = await w.folded();
    const approvals = (...order: string[]) => {
      const { install_records } = state;
      const place = (sha: string | null) => (sha === null ? -1 : order.indexOf(sha));
      const adoptions = [...install_records.adoptions].sort((a, b) => place(a.body_sha256) - place(b.body_sha256));
      return keeperReleaseApprovals({ ...state, install_records: { ...install_records, adoptions } }, input).map(
        ({ approvalSha256 }) => approvalSha256,
      );
    };
    expect(approvals(first, again, between, last)).toEqual([last]);
    // The other release ran after `last` and before `first`, wherever their records stand in the ledger.
    expect(approvals(again, last, between, first)).toEqual([first]);
    expect(approvals(between, last, first, again)).toEqual([again, first, last]);
  });

  it("requests it when settings were signed on the founding release and on the new one", async () => {
    const w = world();
    const next = w.adopt("1.4.3", "1");
    w.settle();
    const params = w.set(next.sha, "1", "2");
    w.settle();
    const { state, input } = await w.folded();
    expect(evidenceOf(state)).toEqual([]);
    expect(state.degraded).toBeNull();
    expect(trustOutcome(state, params).refused).toBeNull();
    expect(state.install_records.params.find((p) => p.name === "AlertEmail")?.value_sha256).toBe("2".repeat(64));
    expect(keeperReleaseDeployment(state, input)?.releaseSha256).toBe(next.sha);
  });

  it("requests it when a founding-release setting was signed while the adoption waited out its lock", async () => {
    const w = world(foundedLedger());
    const next = w.adopt("1.4.3", "1");
    const params = w.set(w.release.release_sha256, "0", "2");
    w.settle();
    const { state, input } = await w.folded();
    expect(evidenceOf(state)).toEqual([]);
    expect(state.degraded).toBeNull();
    expect(trustOutcome(state, params).refused).toBeNull();
    expect(keeperReleaseDeployment(state, input)?.releaseSha256).toBe(next.sha);
  });

  it("still reads a setting signed on a release adopted between the founding one and the current one", async () => {
    const w = world();
    const between = w.adopt("1.4.3", "1");
    w.settle();
    const params = w.set(between.sha, "1", "2");
    w.settle();
    const next = w.adopt("1.4.4", "2");
    w.settle();
    const { state } = await w.folded();
    expect(state.degraded).toBeNull();
    expect(state.trust.adopted?.release_sha256).toBe(next.sha);
    expect(trustOutcome(state, params).refused).toBeNull();
  });

  it("reads no conclusion while the founding release's params.json is missing", async () => {
    const w = world();
    w.adopt("1.4.3", "1");
    w.settle();
    w.store.objects.delete(`sha256/${FIXTURE_PARAMS_SHA}`);
    const { state, input } = await w.folded();
    expect(state.degraded).toBe("unread");
    expect(keeperReleaseDeployment(state, input)).toBeNull();
  });
});
