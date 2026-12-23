import { describe, expect, it } from "vitest";
import { aged, checkpoint, observed, witnessFixture } from "../release/__fixtures__/witness.js";
import { loadReleaseDir } from "./release-dir.js";

type Fixture = ReturnType<typeof witnessFixture>;

function load(
  fixture: Fixture,
  proof: ReadonlyMap<string, Uint8Array>,
  options: { now?: number; earlyRelease?: string; pin?: Fixture["pin"] } = {},
) {
  const files = new Map([...fixture.files, ...proof]);
  const io = {
    read: (path: string) => files.get(path.slice(1)) ?? null,
    list: (dir: string) => {
      const prefix = dir === "/" ? "" : `${dir.slice(1)}/`;
      return [...files.keys()]
        .filter((name) => name.startsWith(prefix))
        .map((name) => name.slice(prefix.length))
        .filter((name) => !name.includes("/"));
    },
  };
  const trust = {
    builtInRoot: fixture.builtInRoot,
    witness: { pin: options.pin ?? fixture.pin, now: options.now ?? aged, earlyRelease: options.earlyRelease },
  };
  return loadReleaseDir(io, "/", trust);
}

describe("release witness before setup can use a release directory", () => {
  it("accepts the exact witnessed release at the independent age floor", () => {
    const fixture = witnessFixture();
    const result = load(fixture, fixture.proof(fixture.rows));
    expect(result.ok).toBe(true);
  });

  it.each([
    ["backdated line", "release inclusion"],
    ["forked log", "checkpoint consistency"],
    ["missing entry", "release inclusion"],
    ["truncated proof", "journal format"],
  ])("refuses a %s with the catalogue next step", (kind, detail) => {
    const fixture = witnessFixture({
      ...(kind === "backdated line"
        ? { signedDate: "2027-04-04T00:00:01Z", witnessedDate: "2027-04-04T00:00:02Z" }
        : {}),
    });
    const rows =
      kind === "forked log"
        ? fixture.rows.map((row) => (row.startsWith("release ") ? row.replace(observed, "2027-04-04T00:00:59Z") : row))
        : kind === "missing entry"
          ? fixture.rows.filter((row) => !row.startsWith("release "))
          : fixture.rows;
    const proof = fixture.proof(rows);
    if (kind === "truncated proof") {
      const journal = proof.get("witness/journal.txt");
      if (journal === undefined) throw new Error("fixture journal missing");
      proof.set("witness/journal.txt", journal.subarray(0, -4));
    }
    const pin = kind === "forked log" ? { ...fixture.pin, checkpoint: checkpoint(fixture.rows) } : fixture.pin;
    expect(load(fixture, proof, { pin })).toMatchObject({
      ok: false,
      why: expect.stringContaining(`WITNESS_REQUIRED: ${detail}`),
    });
    expect(load(fixture, proof, { pin })).toMatchObject({ why: expect.stringContaining("warden help verify") });
  });

  it.each([
    [
      "an absent index",
      (rows: readonly string[]) => rows.filter((row) => !row.startsWith("index ")),
      "index inclusion",
    ],
    [
      "a replayed index",
      (rows: readonly string[]) => [...rows, `index ${observed} 2 ${"a".repeat(64)}`],
      "index inclusion",
    ],
    [
      "a repeated release",
      (rows: readonly string[]) => [...rows, ...rows.filter((row) => row.startsWith("release "))],
      "journal format",
    ],
    [
      "future observation",
      (rows: readonly string[]) => rows.map((row) => row.replace(observed, "2027-05-01T00:00:00Z")),
      "observation time",
    ],
  ] as const)("refuses %s even under a signed checkpoint", (_label, alter, reason) => {
    const fixture = witnessFixture();
    expect(load(fixture, fixture.proof(alter(fixture.rows)), { earlyRelease: "v1.4.2" })).toMatchObject({
      ok: false,
      why: expect.stringContaining(`WITNESS_REQUIRED: ${reason}`),
    });
  });

  it("refuses when any one proof file cannot be read", () => {
    const fixture = witnessFixture();
    const complete = fixture.proof(fixture.rows);
    for (const name of complete.keys()) {
      const proof = new Map(complete);
      proof.delete(name);
      expect(load(fixture, proof, { earlyRelease: "v1.4.2" }), name).toMatchObject({
        ok: false,
        why: expect.stringContaining("WITNESS_REQUIRED"),
      });
    }
  });

  it("holds a newly witnessed release even when the mirror dates it earlier", () => {
    const fixture = witnessFixture();
    fixture.files.set("publication.txt", Buffer.from("2027-04-03T00:00:00Z\n"));
    expect(load(fixture, fixture.proof(fixture.rows), { now: aged - 1 })).toMatchObject({
      ok: false,
      why: expect.stringContaining("RELEASE_TOO_YOUNG"),
    });
    expect(load(fixture, fixture.proof(fixture.rows), { now: aged - 1, earlyRelease: "v1.4.2" }).ok).toBe(true);
    expect(load(fixture, fixture.proof(fixture.rows), { now: aged - 1, earlyRelease: "v1.4.3" })).toMatchObject({
      ok: false,
      why: expect.stringContaining("RELEASE_TOO_YOUNG"),
    });
    expect(load(fixture, new Map(), { now: aged - 1, earlyRelease: "v1.4.2" })).toMatchObject({
      ok: false,
      why: expect.stringContaining("WITNESS_REQUIRED"),
    });
  });
});
