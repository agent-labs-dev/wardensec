import { describe, expect, it } from "vitest";
import { fromLastModified } from "../authority/kernel/clock.js";
import { type ExceptionView, type FoldState, fold } from "../authority/kernel/fold.js";
import { finding } from "../model/__fixtures__/samples.js";
import type { Finding, LoadedConfig } from "../model/index.js";
import { applyClassAcceptances } from "../policy/bind.js";
import { kernelExceptions } from "../policy/effective.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import type { AuthorityRun } from "./authority.js";
import { runQuiet } from "./quiet.js";

// A class pass quiets only the findings it names. A basis cut at the list limit counts more findings than it names,
// and a new resource can match a pass that never saw it: each such match stays loud by itself, while the named
// findings stay quiet. The configuration the run hands detection carries that list.

const f = (id: string): Finding => ({
  ...finding(),
  state: "PERSISTING",
  finding_id: `f/${id}` as Finding["finding_id"],
  fingerprint: id.padEnd(64, "0"),
  severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
});

function world() {
  const L = new Ledger();
  L.genesis([newKey(keeperId(1))]);
  const now = L.now();
  const at = fromLastModified(now.late);
  const sample = finding();
  const pass: ExceptionView = {
    seq: 5,
    kind: "accept_class",
    body_sha256: "a".repeat(64),
    cls: "quiet",
    author: keeperId(1),
    signers: [keeperId(1)],
    effective_at: at - 1000,
    expires_ms: at + 30 * 86_400_000,
    accept: { rule_id: sample.rule_id, facts: { ...sample.facts }, max_severity: "high" },
    // Signed against three matches, of which the basis could name one.
    ceiling: 3,
    quiets: ["aaaaaaaaaa"],
    basis_run_id: "run-2026-10-08",
  };
  const state: FoldState = { ...fold(L.input(), now), exceptions: [pass] };
  const board = [f("aaaaaaaaaa"), f("bbbbbbbbbb"), f("cccccccccc")];
  const config = {
    suppressions: [],
    class_acceptances: [...kernelExceptions(state, at).classes],
  } as unknown as LoadedConfig;
  const detect = (c: LoadedConfig): readonly Finding[] =>
    applyClassAcceptances(board, c.class_acceptances ?? [], new Date(at).toISOString()).findings;
  return { state, now, config, detect };
}

describe("runQuiet: a class pass quiets what it names", () => {
  it("keeps the named findings quiet and leaves a counted, unnamed match loud", () => {
    const { state, now, config, detect } = world();
    const out = runQuiet({
      authority: { state, held: state, now } as unknown as AuthorityRun,
      config,
      base: config,
      account: "111122223333",
      detect,
    });
    expect(out.held).toEqual([]);
    expect(out.config.class_acceptances?.map((c) => [c.id, c.only])).toEqual([["K-5", ["aaaaaaaaaa"]]]);
    expect(detect(out.config).map((x) => [x.finding_id, x.state])).toEqual([
      ["f/aaaaaaaaaa", "SUPPRESSED"],
      ["f/bbbbbbbbbb", "PERSISTING"],
      ["f/cccccccccc", "PERSISTING"],
    ]);
  });

  it("while the fold is degraded, marks only what the last known good's pass names as quieted by it", () => {
    const { state, now, config, detect } = world();
    const degraded: FoldState = { ...state, degraded: "unread" as unknown as FoldState["degraded"], exceptions: [] };
    const loud = { ...config, class_acceptances: [] } as unknown as LoadedConfig;
    const out = runQuiet({
      authority: { state: degraded, held: state, now } as unknown as AuthorityRun,
      config: loud,
      base: loud,
      account: "111122223333",
      detect,
    });
    expect(out.unverified.map((m) => [m.finding_id, m.held_by])).toEqual([["f/aaaaaaaaaa", 5]]);
  });
});
