import { describe, expect, it } from "vitest";
import { actBody } from "../../verifier/testing/judge.js";
import { ACT_STATE_WORDS } from "../words/defend-page.js";
import { SOLO_DEFEND_APPROVAL } from "./__fixtures__/console.js";
import { type DefendStatus, renderDefendStatus } from "./defend.js";
import { type ActView, actStateOf, renderActPage } from "./defend-act.js";

// the act's only step was refused, nothing was applied, and /defend said "In force... Revert
// overdue". An item is in force only once its effect was read back after its write; a failed one reads as failed.

const MIN = 60_000;
const SIGNED = Date.UTC(2026, 10, 8, 2, 18, 25);
const ACCEPTED = Date.UTC(2026, 10, 8, 2, 35, 10);
const EXPIRES = Date.UTC(2026, 10, 8, 3, 35, 0);
const NOW = Date.UTC(2026, 10, 8, 3, 58, 0);
const ACT12 = "e6c37639f8cb";
const kinds = (...k: string[]) => k.map((kind, seq) => ({ kind, at_ms: ACCEPTED + seq * 1000, seq }));

const REFUSED = kinds("accepted", "intent", "step_failed", "revert_intent", "revert_intent");
const REFUSED_ENDED = kinds("accepted", "intent", "step_failed", "revert_intent", "applied", "compensated");
const ACTED = kinds("accepted", "intent", "applied", "read_back_ok");

describe("what an accepted action is now", () => {
  it("is in force only once its effect was read back after the write", () => {
    expect(actStateOf(ACTED).state).toBe("in_force");
    expect(actStateOf(kinds("accepted", "intent", "applied")).state).toBe("applying");
    expect(actStateOf(kinds("accepted", "intent", "applied", "read_back_failed")).state).toBe("applying");
    expect(actStateOf(kinds("accepted", "intent")).state).toBe("applying");
  });

  it("reads a refused only step as failed with nothing to undo, an undo's own `applied` notwithstanding", () => {
    expect(actStateOf(REFUSED).state).toBe("failed_nothing");
    expect(actStateOf(REFUSED_ENDED).state).toBe("failed_nothing");
    // Newest first, as the console walks the ledger: the order is the entries' own.
    expect(actStateOf([...REFUSED_ENDED].reverse()).state).toBe("failed_nothing");
  });

  const at = (seq: number, kind: string, step: number, op: string, item = 0) => ({
    kind,
    seq,
    item,
    step,
    op,
    at_ms: ACCEPTED + seq * 1000,
  });

  it("reads a later step's refusal as failed with its earlier step to put back", () => {
    const undone = [
      at(1, "intent", 0, "attach_role_policy"),
      at(2, "applied", 0, "attach_role_policy"),
      at(3, "intent", 1, "tag_role"),
      at(4, "step_failed", 1, "tag_role"),
      at(5, "revert_intent", 0, "detach_role_policy"),
    ];
    expect(actStateOf(undone).state).toBe("failed_undone");
  });

  it("keeps an item in force when a re-assertion on its applied step is refused", () => {
    const contested = [
      at(1, "intent", 0, "attach_role_policy"),
      at(2, "applied", 0, "attach_role_policy"),
      at(3, "read_back_ok", 0, "attach_role_policy"),
      at(4, "intent", 0, "attach_role_policy"),
      at(5, "step_failed", 0, "attach_role_policy"),
    ];
    expect(actStateOf(contested).state).toBe("in_force");
    const html = renderActPage(view(contested, EXPIRES), ACCEPTED + MIN, null, { undo: "u", renew: "r" });
    expect(html).toContain("Undo now");
    expect(html).not.toContain(ACT_STATE_WORDS.failed_undone);
  });

  it("keeps an act in force while one of its items is, though another item failed", () => {
    const mixed = [
      at(1, "intent", 0, "attach_role_policy", 0),
      at(2, "applied", 0, "attach_role_policy", 0),
      at(3, "read_back_ok", 0, "attach_role_policy", 0),
      at(4, "intent", 0, "attach_role_policy", 1),
      at(5, "step_failed", 0, "attach_role_policy", 1),
    ];
    expect(actStateOf(mixed).state).toBe("in_force");
    expect(actStateOf(mixed.filter((e) => e.item === 1)).state).toBe("failed_nothing");
  });
});

const view = (entries: ActView["entries"], expires_ms: number | null): ActView => ({
  act12: ACT12,
  seal: "four seal words here",
  body: actBody(),
  signatures: 1,
  signed_ms: SIGNED,
  not_after_ms: SIGNED + 30 * MIN,
  verdict: { verdict: "accepted", why: null, at_ms: ACCEPTED },
  entries,
  timeline_complete: true,
  expires_ms,
  second: "mail",
  solo: true,
});

describe("the act page", () => {
  it("names a refused step as failed with nothing applied, and offers no end, renewal or early undo", () => {
    const html = renderActPage(view(REFUSED, EXPIRES), NOW, null, { undo: "u", renew: "r" });
    expect(html).toContain(ACT_STATE_WORDS.failed_nothing);
    expect(html).not.toContain("Ends by itself");
    expect(html).not.toContain("Undo now");
  });

  it("keeps the countdown and the ending controls of an act in force", () => {
    const html = renderActPage(view(ACTED, EXPIRES), ACCEPTED + MIN, null, { undo: "u", renew: "r" });
    expect(html).toContain("Ends by itself");
    expect(html).toContain("Undo now");
    expect(html).not.toContain(ACT_STATE_WORDS.failed_nothing);
  });
});

describe("/defend", () => {
  const base: DefendStatus = {
    on: true,
    approval: SOLO_DEFEND_APPROVAL,
    paused: null,
    tick_ms: null,
    probed: true,
    live: [],
    pending: [],
    pending_complete: true,
    budget: { cap: 24, used: 1 },
  };
  const row = { act12: ACT12, action: "aws.iam.role.quarantine", cls: "critical", expires_ms: EXPIRES };

  it("never counts a failed act in force, nor its revert overdue", () => {
    const html = renderDefendStatus(
      { ...base, live: [{ ...row, state: "failed_nothing" }] },
      NOW,
      () => "Contain role",
    );
    expect(html).not.toContain("Revert overdue");
    expect(html).toContain("Nothing Defend did is in force now.");
    expect(html).toContain(ACT_STATE_WORDS.not_in_force);
    expect(html).toContain(ACT_STATE_WORDS.failed_nothing);
    expect(html).toContain("0 blocks in force");
  });

  it("shows an overdue revert only for a verified effect", () => {
    const html = renderDefendStatus({ ...base, live: [{ ...row, state: "in_force" }] }, NOW, () => "Contain role");
    expect(html).toContain("Revert overdue since 03:35 UTC");
    const unread = renderDefendStatus({ ...base, live: [row] }, NOW, () => "Contain role");
    expect(unread).toContain(ACT_STATE_WORDS.unread);
    expect(unread).not.toContain("Revert overdue");
    // A pending write has no verified effect to time.
    const applying = renderDefendStatus({ ...base, live: [{ ...row, state: "applying" }] }, NOW, () => "Contain role");
    expect(applying).not.toContain("Revert overdue");
  });
});
