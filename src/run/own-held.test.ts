import { describe, expect, it } from "vitest";
import { fnd } from "../diff/__fixtures__/records.js";
import { diffEvidence } from "../diff/evidence.js";
import { computeLifecycle } from "../diff/lifecycle.js";
import type { Finding } from "../model/index.js";
import { holdUnobservedEdge } from "../selfcheck/console-edge.js";
import { authorityReceipts, holdsWaiting, waitingReceipts } from "./authority.js";
import { fullSelfHeld, fullSelfHeldOn } from "./full-announced.js";

// A change check holds the full scan's open self codes it answers: its own read then resolves one whose condition is
// gone (the subscription confirmed, the record past its lock), and a read that was not whole holds it UNOBSERVED.

const NOW = "2026-09-08T06:00:00Z";

function self(code: string, state: Finding["state"] = "BASELINE", subject = "s"): Finding {
  const f = fnd("V-025", [{ ref: `self/${code}/${subject}`, fields: ["material.code"] }], { mode: "meta", state });
  return { ...f, facts: { code, subject } };
}

function check(current: readonly Finding[], held: readonly Finding[], bootstrap: boolean) {
  const diff = diffEvidence({ current: [], baseline: [], receipts: [] });
  return computeLifecycle({ now: NOW, diff, receipts: [], current, baseline: bootstrap ? null : [], held });
}

describe("the full scan's self codes a change check answers", () => {
  it("takes only the open ones of the codes it reads whole", () => {
    const board = [
      self("DEADMAN_UNSUBSCRIBED"),
      self("DEFEND_CONFIRM_UNSUBSCRIBED", "PERSISTING"),
      self("AUTHORITY_PENDING_LOCKED", "UNOBSERVED"),
      self("AUTHORITY_SOLO_PENDING", "RESOLVED"),
      self("ORG_DELEGATION_MISSING"),
    ];
    expect(fullSelfHeldOn(board).map((f) => f.facts.code)).toEqual([
      "DEADMAN_UNSUBSCRIBED",
      "DEFEND_CONFIRM_UNSUBSCRIBED",
      "AUTHORITY_PENDING_LOCKED",
    ]);
  });

  it("reads nothing from a board of another run or another install, and says it could not", async () => {
    const findings = [self("DEFEND_CONFIRM_UNSUBSCRIBED")];
    const reader = (run_id: string, instance_id: string) => ({
      getFindings: () => Promise.resolve({ run_id, instance_id, findings }) as never,
    });
    const RUN = "01M79H0A5H8ARXRC53P6SA4KZX" as never;
    expect(await fullSelfHeld(reader(RUN, "wardensec"), RUN, "wardensec")).toHaveLength(1);
    expect(await fullSelfHeld(reader(RUN, "another"), RUN, "wardensec")).toBeNull();
    expect(await fullSelfHeld(reader("01M79H0A5H8ARXRC53P6SA4KZY", "wardensec"), RUN, "wardensec")).toBeNull();
    expect(await fullSelfHeld(reader(RUN, "wardensec"), null, "wardensec")).toEqual([]);
  });

  it("resolves a held code the check no longer raises, on its chain's first run as on any other", () => {
    for (const bootstrap of [true, false]) {
      const out = check([], [self("AUTHORITY_PENDING_LOCKED")], bootstrap);
      expect(out.findings.map((f) => f.state)).toEqual(["RESOLVED"]);
      expect(out.counts.bootstrap).toBe(bootstrap);
    }
  });

  it("keeps a held code the check raises again, with the full scan's first sighting", () => {
    const held = { ...self("DEADMAN_UNSUBSCRIBED"), first_seen: "2026-09-08T04:00:00Z" };
    const out = check([self("DEADMAN_UNSUBSCRIBED", "NEW")], [held], false);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0]).toMatchObject({ state: "PERSISTING", first_seen: "2026-09-08T04:00:00Z" });
  });

  it("holds a code UNOBSERVED when the check could not read it whole", () => {
    const out = check([], [self("DEADMAN_UNSUBSCRIBED")], false);
    const held = holdUnobservedEdge(out, [
      { code: "DEADMAN_UNSUBSCRIBED", status: "unobserved", sentence: "not read" },
    ]);
    expect(held.findings.map((f) => f.state)).toEqual(["UNOBSERVED"]);
  });
});

describe("whether a run's fold answers the records waiting out a lock", () => {
  const folded = (degraded: string | null) =>
    ({ state: { degraded } }) as unknown as Parameters<typeof authorityReceipts>[0];

  it("a clean fold answers; no fold and a degraded fold do not", () => {
    expect(authorityReceipts(folded(null)).map((r) => r.status)).toEqual(["complete", "complete"]);
    expect(authorityReceipts(null).map((r) => r.status)).toEqual(["unobserved", "unobserved"]);
    expect(authorityReceipts(folded("unreadable")).map((r) => r.status)).toEqual(["unobserved", "unobserved"]);
  });

  it("files them where a fold ran or a waiting record is held, and nowhere else", () => {
    expect(waitingReceipts(folded(null), [])).toHaveLength(2);
    expect(waitingReceipts(null, [self("AUTHORITY_PENDING_LOCKED")]).map((r) => r.status)).toEqual([
      "unobserved",
      "unobserved",
    ]);
    expect(waitingReceipts(null, [self("DEFEND_CONFIRM_UNSUBSCRIBED")])).toEqual([]);
  });

  it("a board holds a waiting record only while one is open", () => {
    expect(holdsWaiting([self("AUTHORITY_PENDING_LOCKED")])).toBe(true);
    expect(holdsWaiting([self("AUTHORITY_PENDING_LOCKED", "RESOLVED")])).toBe(false);
    expect(holdsWaiting([self("DEADMAN_UNSUBSCRIBED")])).toBe(false);
  });
});
