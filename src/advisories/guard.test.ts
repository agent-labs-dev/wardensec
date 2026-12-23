import { describe, expect, it } from "vitest";
import { advisory } from "./__fixtures__/feed.js";
import { type Advisory, identityOf, type RecordLine, recordKey } from "./format.js";
import { changesOf, emptyGuard, guard, MAX_RECORDS, snapshotChanges } from "./guard.js";

const rec = (i: number, o: Partial<Advisory> = {}): RecordLine => {
  const a = advisory({
    id: `CVE-2026-${String(10000 + i)}`,
    affects: [
      { target: { purl: `pkg:npm/p${i}` }, ranges: [{ introduced: "0", fixed: "2.0.0" }], fixed_sources: ["osv"] },
    ],
    ...o,
  });
  return { identity: identityOf((a.affects[0] as Advisory["affects"][number]).target), advisory: a };
};
const held = (n: number) => Array.from({ length: n }, (_, i) => rec(i));
function holding(lines: RecordLine[]) {
  const m = new Map(lines.map((l) => [recordKey(l), l]));
  return { map: m, get: (k: string) => m.get(k)?.advisory };
}
const estate = (n: number) => ({ estateIdentities: n, inEstate: (id: string) => /^purl:pkg:npm\/p\d+$/.test(id) });
const withdrawn = (l: RecordLine): RecordLine => ({
  ...l,
  advisory: { ...l.advisory, withdrawn: "2026-10-22T00:00:00Z" },
});
const narrowed = (l: RecordLine): RecordLine => ({
  ...l,
  advisory: { ...l.advisory, narrowed: { by: "osv", at: "2026-10-22T00:00:00Z" } },
});

describe("the diff guard", () => {
  it("applies additions, updates and a small withdrawal", () => {
    const now = held(10);
    const h = holding(now);
    const lines = [withdrawn(now[0] as RecordLine), narrowed(now[1] as RecordLine), rec(50)];
    const r = guard(emptyGuard(), changesOf(lines, h.get), { kind: "delta", label: "seq 101", ...estate(10_000) });
    expect(r.apply).toHaveLength(3);
    expect(r.held).toEqual([]);
    expect(r.notice).toBe(null);
  });

  it("holds a delta that withdraws more than 500 records, and applies its additions", () => {
    const now = held(MAX_RECORDS + 1);
    const h = holding(now);
    const lines = [...now.map(withdrawn), rec(9999)];
    const r = guard(emptyGuard(), changesOf(lines, h.get), { kind: "delta", label: "seq 101", ...estate(1_000_000) });
    expect(r.held).toHaveLength(MAX_RECORDS + 1);
    expect(r.apply.map((c) => c.key)).toEqual([recordKey(rec(9999))]);
    expect(r.notice).toEqual({ code: "ADVISORIES_DIFF_HELD", held: MAX_RECORDS + 1, volume: true, exploited: 0 });
    // Exactly 500 is allowed.
    const ok = guard(emptyGuard(), changesOf(now.slice(0, MAX_RECORDS).map(withdrawn), h.get), {
      kind: "delta",
      label: "seq 101",
      ...estate(1_000_000),
    });
    expect(ok.held).toEqual([]);
  });

  it("holds a narrowing that touches more than 2% of this estate's identities", () => {
    const now = held(30);
    const h = holding(now);
    const r = guard(emptyGuard(), changesOf(now.slice(0, 21).map(narrowed), h.get), {
      kind: "catchup",
      label: "through 120",
      ...estate(1000),
    });
    expect(r.held).toHaveLength(21);
    const under = guard(emptyGuard(), changesOf(now.slice(0, 20).map(narrowed), h.get), {
      kind: "catchup",
      label: "through 120",
      ...estate(1000),
    });
    expect(under.held).toEqual([]);
  });

  it("holds any withdrawal or narrowing of a KEV, curated or exploited advisory, whatever the volume", () => {
    const kev = rec(1, { exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] } });
    const poc = rec(2, { exploitation: { refs: [{ source: "metasploit", date: "2026-10-01" }] } });
    const h = holding([kev, poc, rec(3)]);
    const r = guard(emptyGuard(), changesOf([narrowed(kev), withdrawn(poc), withdrawn(rec(3))], h.get), {
      kind: "delta",
      label: "seq 101",
      ...estate(10_000),
    });
    expect(r.held.map((x) => [x.key, x.reason])).toEqual([
      [recordKey(kev), "exploited"],
      [recordKey(poc), "exploited"],
    ]);
    expect(r.apply.map((c) => c.key)).toEqual([recordKey(rec(3))]);
    expect(r.notice?.exploited).toBe(2);
  });

  it("holds a snapshot that wipes knowledge, and applies it when the next snapshot repeats it", () => {
    const now = held(600);
    const h = holding(now);
    const wipe = guard(emptyGuard(), snapshotChanges(now.slice(0, 50), h.map), {
      kind: "snapshot",
      label: "serial 4",
      ...estate(10_000),
    });
    expect(wipe.held).toHaveLength(550);
    expect(wipe.held.every((x) => x.next === null && x.reason === "volume")).toBe(true);
    expect(wipe.apply).toHaveLength(50);
    // A delta does not release a held change; the next snapshot that leaves the same records out does.
    const delta = guard(wipe.state, changesOf([rec(9999)], h.get), {
      kind: "delta",
      label: "seq 200",
      ...estate(10_000),
    });
    expect(delta.released).toEqual([]);
    expect(delta.state.held.size).toBe(550);
    // The same snapshot read again (a later run rebuilding its view) holds the same changes without a second notice.
    const reread = guard(wipe.state, snapshotChanges(now.slice(0, 50), h.map), {
      kind: "delta",
      label: "serial 4 again",
      ...estate(10_000),
    });
    expect(reread.held).toHaveLength(550);
    expect(reread.notice).toBe(null);
    expect(reread.held[0]?.since).toBe("serial 4");
    const again = guard(delta.state, snapshotChanges(now.slice(0, 50), h.map), {
      kind: "snapshot",
      label: "serial 5",
      ...estate(10_000),
    });
    expect(again.released).toHaveLength(550);
    expect(again.held).toEqual([]);
    expect(again.state.held.size).toBe(0);
  });

  it("keeps a held change held when the next snapshot does not repeat it, and clears it when the source restores it", () => {
    const kev = rec(1, { exploitation: { kev: { added: "2026-10-01", ransomware: true }, refs: [] } });
    const h = holding([kev]);
    const first = guard(emptyGuard(), changesOf([withdrawn(kev)], h.get), {
      kind: "delta",
      label: "seq 101",
      ...estate(10),
    });
    expect(first.state.held.size).toBe(1);
    const restored = guard(first.state, snapshotChanges([kev], h.map), {
      kind: "snapshot",
      label: "serial 4",
      ...estate(10),
    });
    expect(restored.released).toEqual([]);
    expect(restored.state.held.size).toBe(0);
    const repeated = guard(first.state, snapshotChanges([withdrawn(kev)], h.map), {
      kind: "snapshot",
      label: "serial 4",
      ...estate(10),
    });
    expect(repeated.released).toHaveLength(1);
    expect(repeated.apply.map((c) => c.next?.withdrawn)).toEqual(["2026-10-22T00:00:00Z"]);
  });

  it("works out a narrowing from the content: rewritten KEV ranges with no marker are held, whatever the volume", () => {
    const kevs = Array.from({ length: 20 }, (_, i) =>
      rec(i, { exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] } }),
    );
    const h = holding(kevs);
    // Every range rewritten to exclude the estate's versions, `narrowed` left unset.
    const rewritten = kevs.map((l) => ({
      ...l,
      advisory: {
        ...l.advisory,
        affects: l.advisory.affects.map((f) => ({ ...f, ranges: [{ introduced: "99.0.0", fixed: "99.0.1" }] })),
      },
    }));
    const r = guard(emptyGuard(), changesOf(rewritten, h.get), { kind: "delta", label: "seq 101", ...estate(10_000) });
    expect(r.apply).toEqual([]);
    expect(r.held).toHaveLength(20);
    expect(r.held.every((x) => x.reason === "exploited")).toBe(true);
    // A dropped target (an affect gone) narrows too; an added range alone does not.
    const dropped = rec(30, {
      affects: [
        { target: { purl: "pkg:npm/p30" }, ranges: [{ introduced: "0", fixed: "2.0.0" }], fixed_sources: ["osv"] },
        { target: { purl: "pkg:npm/p30" }, ranges: [{ introduced: "3.0.0" }], fixed_sources: ["osv"] },
      ],
      exploitation: { kev: { added: "2026-10-01", ransomware: false }, refs: [] },
    });
    const one = { ...dropped, advisory: { ...dropped.advisory, affects: dropped.advisory.affects.slice(0, 1) } };
    const wider = {
      ...dropped,
      advisory: {
        ...dropped.advisory,
        affects: dropped.advisory.affects.map((f) => ({ ...f, ranges: [...f.ranges, { introduced: "5.0.0" }] })),
      },
    };
    const h2 = holding([dropped]);
    const r2 = guard(emptyGuard(), changesOf([one], h2.get), { kind: "delta", label: "seq 102", ...estate(10_000) });
    expect(r2.held.map((x) => x.reason)).toEqual(["exploited"]);
    const r3 = guard(emptyGuard(), changesOf([wider], h2.get), { kind: "delta", label: "seq 102", ...estate(10_000) });
    expect(r3.held).toEqual([]);
    expect(r3.apply).toHaveLength(1);
  });

  it("counts a content narrowing of plain records toward the volume hold", () => {
    const now = held(600);
    const h = holding(now);
    const rewritten = now.map((l) => ({
      ...l,
      advisory: { ...l.advisory, affects: l.advisory.affects.map((f) => ({ ...f, versions: [], ranges: [] })) },
    }));
    const r = guard(emptyGuard(), changesOf(rewritten, h.get), { kind: "delta", label: "seq 101", ...estate(10_000) });
    expect(r.apply).toEqual([]);
    expect(r.held).toHaveLength(600);
    expect(r.notice?.volume).toBe(true);
  });

  it("treats losing exploitation facts as a removal, so a strip-then-withdraw cannot walk past the hold", () => {
    const kev = rec(1, {
      exploitation: {
        kev: { added: "2026-10-01", ransomware: true },
        refs: [{ source: "nuclei", date: "2026-10-02" }],
      },
    });
    const h = holding([kev]);
    const stripped = { ...kev, advisory: { ...kev.advisory, exploitation: { refs: [] } } };
    // Delta N strips the KEV and exploit facts: held, as an exploited record.
    const n = guard(emptyGuard(), changesOf([stripped], h.get), { kind: "delta", label: "seq 101", ...estate(10) });
    expect(n.apply).toEqual([]);
    expect(n.held.map((x) => x.reason)).toEqual(["exploited"]);
    // The install still holds the exploited record, so delta N+1's withdrawal is held as exploited too.
    const n1 = guard(n.state, changesOf([withdrawn(stripped)], h.get), {
      kind: "delta",
      label: "seq 102",
      ...estate(10),
    });
    expect(n1.apply).toEqual([]);
    expect(n1.held.map((x) => x.reason)).toEqual(["exploited"]);
    // Losing one exploit ref alone, or the KEV entry alone, is a removal as well.
    for (const x of [{ kev: kev.advisory.exploitation.kev, refs: [] }, { refs: kev.advisory.exploitation.refs }]) {
      const c = { ...kev, advisory: { ...kev.advisory, exploitation: x } };
      const r = guard(emptyGuard(), changesOf([c], h.get), { kind: "delta", label: "seq 103", ...estate(10) });
      expect(r.held.map((y) => y.reason)).toEqual(["exploited"]);
    }
    // A snapshot that repeats the strip releases it; one that carries a different record does not.
    const rep = guard(n.state, snapshotChanges([stripped], h.map), {
      kind: "snapshot",
      label: "serial 4",
      ...estate(10),
    });
    expect(rep.released).toHaveLength(1);
  });
});
