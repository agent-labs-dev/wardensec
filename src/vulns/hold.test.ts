import { describe, expect, it } from "vitest";
import { measureSurge } from "../advisories/surge.js";
import { match } from "./__fixtures__/rank.js";
import { corroborated, effectsOf, type HeldItem, holdState, mayOpenCase, releaseHold } from "./hold.js";

// surge holds and case corroboration.

const SURGE_HEAD = { seq: 120, sha256: "f".repeat(64) };
const CALM_HEAD = { seq: 119, sha256: "e".repeat(64) };

// A forged all-versions malicious record for a ubiquitous package: every image matches it by name.
const forged = Array.from({ length: 400 }, (_, i) =>
  match({ resource: `img-${i}`, advisory: "MAL-2026-0666", basis: "malicious_name_only", confidence: "name_only" }),
);

describe("surge holds", () => {
  const surge = measureSurge({
    head: SURGE_HEAD,
    added: forged.map((m) => ({
      resource: m.resource,
      advisory: m.advisory,
      severity: "high",
      kind: "malicious",
      curated_active: false,
    })),
    running: 1_000,
  });
  const holds = holdState([], surge);
  const item = (m: (typeof forged)[number], band: HeldItem["band"] = "this_week"): HeldItem => ({
    match: m,
    band,
    head: SURGE_HEAD.sha256,
    corroborated: false,
  });

  it("a forged ubiquitous malicious record is held with one notice", () => {
    expect(surge.surge).toBe(true);
    expect(surge.notice?.code).toBe("ADVISORIES_SURGE");
    const effects = forged.map((m) => effectsOf(item(m, "fix_now"), holds));
    // The band stays on the page; nothing else happens.
    expect(effects.every((e) => e.held && e.shown && !e.notify && !e.case_seed && !e.fix_now_card)).toBe(true);
    // One notice: the surge's own.
    expect(effects.filter((e) => e.notify)).toHaveLength(0);
  });

  it("a real worm Inspector corroborates is not held", () => {
    const worm = match({
      resource: "img-1",
      advisory: "MAL-2026-0777",
      basis: "malicious_artefact_hash",
      source: "sbom",
    });
    const ok = corroborated(worm, { scannerReports: () => true, headHeld: true });
    expect(ok).toBe(true);
    const e = effectsOf({ match: worm, band: "fix_now", head: SURGE_HEAD.sha256, corroborated: ok }, holds);
    expect(e).toMatchObject({ held: false, notify: true, fix_now_card: true });
  });

  it("release restores notices, case seeds and Fix-now cards, recorded as one keeper's disposition", () => {
    const released = releaseHold(holds, SURGE_HEAD.sha256, {
      keeper: "kp-1",
      record: "rec-1",
      at: "2026-03-10T00:00:00Z",
    });
    const e = effectsOf(item(forged[0] as (typeof forged)[number], "fix_now"), released);
    expect(e).toMatchObject({ held: false, notify: true, fix_now_card: true });
    expect(released.find((h) => h.head === SURGE_HEAD.sha256)?.released).toEqual({
      keeper: "kp-1",
      record: "rec-1",
      at: "2026-03-10T00:00:00Z",
    });
    // Releasing a head that is not held changes nothing.
    expect(
      releaseHold(holds, CALM_HEAD.sha256, { keeper: "kp-1", record: "rec-2", at: "2026-03-10T00:00:00Z" }),
    ).toEqual(holds);
  });

  it("held matches never reach standing orders or night watch, and neither do released ones", () => {
    for (const hs of [
      holds,
      releaseHold(holds, SURGE_HEAD.sha256, { keeper: "kp", record: "r", at: "2026-03-10T00:00:00Z" }),
    ]) {
      const e = effectsOf(item(forged[0] as (typeof forged)[number], "fix_now"), hs);
      expect(e.standing_order).toBe(false);
      expect(e.night_watch).toBe(false);
      expect(e.under_attack).toBe(false);
    }
  });

  it("a match from a calm head is never held", () => {
    const e = effectsOf(
      { match: forged[0] as (typeof forged)[number], band: "fix_now", head: CALM_HEAD.sha256, corroborated: false },
      holds,
    );
    expect(e).toMatchObject({ held: false, notify: true, fix_now_card: true });
  });
});

describe("case corroboration for MALICIOUS_PACKAGE", () => {
  const art = match({
    advisory: "MAL-2026-0001",
    basis: "malicious_artefact_hash",
    source: "sbom",
    confidence: "confirmed",
  });
  it("Inspector reporting the same id on that resource corroborates", () => {
    expect(
      corroborated(art, { scannerReports: (r, id) => r === "i-1" && id === "MAL-2026-0001", headHeld: false }),
    ).toBe(true);
    expect(corroborated(art, { scannerReports: (r) => r === "other", headHeld: true })).toBe(false);
  });
  it("an SBOM hash equal to a listed artifact corroborates only in a head not held", () => {
    expect(corroborated(art, { scannerReports: () => false, headHeld: false })).toBe(true);
    expect(corroborated(art, { scannerReports: () => false, headHeld: true })).toBe(false);
    const reg = match({ advisory: "MAL-2026-0001", basis: "malicious_registry", source: "sbom" });
    expect(corroborated(reg, { scannerReports: () => false, headHeld: false })).toBe(false);
    const ssm = match({
      advisory: "MAL-2026-0001",
      basis: "malicious_artefact_hash",
      source: "ssm",
      reported_by: "instance",
    });
    expect(corroborated(ssm, { scannerReports: () => false, headHeld: false })).toBe(false);
  });
  it("feed facts alone never open a case; corroboration seeds Suspected and never Under attack", () => {
    expect(mayOpenCase(art, { corroborated: false, held: false })).toBe("none");
    expect(mayOpenCase(art, { corroborated: true, held: false })).toBe("suspected");
    expect(mayOpenCase(art, { corroborated: true, held: true })).toBe("none");
    expect(mayOpenCase(match({ basis: "ecosystem_advisory" }), { corroborated: true, held: false })).toBe("none");
  });
});
