import { cpSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { formatCycle, measureCycle, measurementRecord } from "./cycle-measure.js";

const candidate = "1".repeat(40);

function records(): string {
  const dir = makeTempDir("cycle");
  cpSync(fileURLToPath(new URL("./__fixtures__/cycle-measure/", import.meta.url)), dir, { recursive: true });
  return dir;
}

describe("cycle evidence", () => {
  it("reports the finished windows, sources, and observed clock differences", () => {
    const report = measureCycle(join(records(), "inputs.json"));
    const text = formatCycle(report);
    expect(text).toContain("| Hosted CI build | 2m 5s");
    expect(text).toContain("jobs.json (run 101, attempt 1)");
    expect(text).toContain("| Candidate cut | 5m 0s");
    expect(text).toContain("cut.txt:1");
    expect(text).toContain("2026-01-02T10:05:00Z");
    expect(text).toContain("Narrator completion, cut.txt:2, 2026-01-02T10:04:00Z");
    expect(text).toContain("wall time under box load");
    expect(text).toContain("| ECS install | 8m 0s");
    expect(text).toContain("| ECS removal | 9m (minute precision)");
    expect(text).toContain("| Upgrade | not recorded");
  });

  it.each([
    ["jobs.json", "build"],
    ["cut.txt", "cut"],
    ["install.txt", "installEcs"],
    ["removal.txt", "removeEcs"],
  ] as const)("reports a missing %s as not recorded", (file, phase) => {
    const dir = records();
    unlinkSync(join(dir, file));
    const report = measureCycle(join(dir, "inputs.json"));
    expect(report.rows.find((row) => row.phase === phase)?.alpha4).toMatchObject({ status: "not recorded" });
  });

  it("shows a start with no end without supplying a duration", () => {
    const dir = records();
    writeFileSync(
      join(dir, "cut.txt"),
      "2026-01-02T10:00:00Z first cut action\n2026-01-02T10:04:00Z cut command done\n",
    );
    const measurement = measureCycle(join(dir, "inputs.json")).rows.find((row) => row.phase === "cut")?.alpha4;
    expect(measurement).toMatchObject({ status: "not recorded", start: { at: "2026-01-02T10:00:00Z" } });
    expect(measurement).toMatchObject({ alternatives: [{ at: "2026-01-02T10:04:00Z" }] });
    expect(measurement).not.toHaveProperty("seconds");
  });

  it("uses the rehearsed figure provisionally while keeping the sitting gate pending", () => {
    const report = measureCycle(join(records(), "inputs.json"));
    expect(report.rows.at(-1)?.alpha5).toMatchObject({ status: "measured", mode: "rehearsal", seconds: 1200 });
    expect(report.publicationGate).toEqual({ status: "pending", limitSeconds: 3600 });
    expect(formatCycle(report)).toContain("20m 0s (rehearsal)");
  });

  it.each([
    ["2026-01-03T20:59:59Z", "pass"],
    ["2026-01-03T21:00:00Z", "fail"],
  ] as const)("checks a live publication readback of %s against a strict limit", (publishedReadbackAt, status) => {
    const dir = records();
    writeFileSync(
      join(dir, "sitting.json"),
      JSON.stringify({
        version: 1,
        release: "alpha.5",
        mode: "live",
        candidate,
        ownerWordAt: "2026-01-03T20:00:00Z",
        publishedReadbackAt,
      }),
    );
    const report = measureCycle(join(dir, "inputs.json"));
    expect(report.rows.at(-1)?.alpha5).toMatchObject({ status: "measured", mode: "live" });
    expect(report.publicationGate).toMatchObject({ status, source: "sitting.json" });
    const text = formatCycle(report);
    expect(text).toContain("| Phase | alpha.4 | alpha.5 |");
    expect(text).toContain(`Live alpha.5 publication under one hour: ${status}.`);
  });

  it.each(["v0.1.0", "v0.1.0-alpha.5"] as const)(
    "accepts %s sitting records and renders the release name in the header and publication line",
    (release) => {
      const dir = records();
      writeFileSync(
        join(dir, "sitting.json"),
        JSON.stringify({
          version: 1,
          release,
          mode: "live",
          candidate,
          ownerWordAt: "2026-01-03T20:00:00Z",
          publishedReadbackAt: "2026-01-03T20:42:00Z",
        }),
      );
      const report = measureCycle(join(dir, "inputs.json"));
      expect(report.release).toBe(release);
      expect(report.publicationGate).toMatchObject({ status: "pass", seconds: 2520, source: "sitting.json" });
      const text = formatCycle(report);
      expect(text).toContain(`| Phase | alpha.4 | ${release} |`);
      expect(text).toContain(`Live ${release} publication under one hour: pass.`);
      expect(text).not.toContain("| Phase | alpha.4 | alpha.5 |");
      expect(text).not.toContain("Live alpha.5 publication under one hour:");
    },
  );

  it("renders v0.1.0 from a rehearsal sitting when no live sitting exists yet", () => {
    const dir = records();
    writeFileSync(
      join(dir, "rehearsal.json"),
      JSON.stringify({
        version: 1,
        release: "v0.1.0",
        mode: "rehearsal",
        candidate,
        ownerWordAt: "2026-01-03T12:00:00Z",
        publishedReadbackAt: "2026-01-03T12:20:00Z",
      }),
    );
    const report = measureCycle(join(dir, "inputs.json"));
    expect(report.release).toBe("v0.1.0");
    expect(report.publicationGate).toEqual({ status: "pending", limitSeconds: 3600 });
    const text = formatCycle(report);
    expect(text).toContain("| Phase | alpha.4 | v0.1.0 |");
    expect(text).toContain("Live v0.1.0 publication under one hour: pending.");
  });

  it.each([
    ["mode", "rehearsal"],
    ["release", "alpha.4"],
    ["candidate", "2".repeat(40)],
  ])("rejects a sitting record whose %s is wrong", (key, value) => {
    const dir = records();
    const live = { version: 1, release: "alpha.5", mode: "live", candidate, ownerWordAt: "2026-01-03T20:00:00Z" };
    writeFileSync(join(dir, "sitting.json"), JSON.stringify({ ...live, [key]: value }));
    expect(() => measureCycle(join(dir, "inputs.json"))).toThrow("sitting.json");
  });

  it("keeps an incomplete sitting pending and continues to show the rehearsal", () => {
    const dir = records();
    writeFileSync(
      join(dir, "sitting.json"),
      JSON.stringify({
        version: 1,
        release: "alpha.5",
        mode: "live",
        candidate,
        ownerWordAt: "2026-01-03T20:00:00Z",
      }),
    );
    const report = measureCycle(join(dir, "inputs.json"));
    expect(report.rows.at(-1)?.alpha5).toMatchObject({ status: "measured", mode: "rehearsal", seconds: 1200 });
    expect(report.publicationGate.status).toBe("pending");
  });

  it("rejects a partial hosted jobs export", () => {
    const dir = records();
    const file = join(dir, "jobs.json");
    const raw = readFileSync(file, "utf8");
    writeFileSync(file, raw.replace('"total_count": 4', '"total_count": 5'));
    expect(() => measureCycle(join(dir, "inputs.json"))).toThrow("Incomplete hosted jobs");
  });

  it("uses the dated heading with a time-only stamp and preserves minute precision", () => {
    const report = measureCycle(join(records(), "inputs.json"));
    const removal = report.rows.find((row) => row.phase === "removeEcs")?.alpha4;
    expect(removal).toMatchObject({
      status: "measured",
      precision: "minute",
      start: { at: "2026-01-02T13:00Z" },
      end: { at: "2026-01-02T13:09:00Z" },
    });
    expect(formatCycle(report)).toContain("| ECS removal | 9m (minute precision)");
  });

  it("does not substitute another CI attempt or include skipped jobs", () => {
    const dir = records();
    const file = join(dir, "jobs.json");
    const { jobs, total_count } = JSON.parse(readFileSync(file, "utf8"));
    writeFileSync(file, JSON.stringify({ total_count, jobs: jobs.map((job: object) => ({ ...job, run_attempt: 2 })) }));
    expect(measureCycle(join(dir, "inputs.json")).rows[0]?.alpha4).toMatchObject({ status: "not recorded" });
  });

  it.each([
    ["2026-01-01T10:00:00Z signed readback", "precedes"],
    ["2026-01-02T10:06:00Z signed readback\n2026-01-02T10:07:00Z signed readback", "multiple"],
    ["2026-02-30T10:06:00Z signed readback", "Invalid UTC timestamp"],
  ])("rejects inconsistent evidence without selecting a plausible window", (replacement, error) => {
    const dir = records();
    const file = join(dir, "cut.txt");
    writeFileSync(file, readFileSync(file, "utf8").replace("2026-01-02T10:05:00Z signed readback", replacement));
    expect(() => measureCycle(join(dir, "inputs.json"))).toThrow(error);
  });
});

it("derives the dated measurement record only from completed current cycle windows", () => {
  const dir = records();
  const file = join(dir, "inputs.json");
  const input = JSON.parse(readFileSync(file, "utf8"));
  const record = () => measurementRecord(measureCycle(file), "v1.2.3", "installEcs");
  expect(record).toThrow(/installEcs/);
  input.alpha5.installEcs = input.alpha4.installEcs;
  input.alpha5.upgrade = {
    kind: "log",
    start: [{ path: "upgrade.txt", match: "^(?<at>[^ ]+) approved$", clock: "Approval" }],
    end: [{ path: "upgrade.txt", match: "^(?<at>[^ ]+) complete$", clock: "Readback" }],
  };
  writeFileSync(file, JSON.stringify(input));
  expect(record).toThrow(/upgrade/);
  writeFileSync(join(dir, "upgrade.txt"), "2026-01-03T10:00:00Z approved\n2026-01-03T10:04:30Z complete\n");
  expect(record()).toEqual({ release: "v1.2.3", date: "2026-01-03", install_minutes: 8, upgrade_minutes: 4.5 });
  expect(() => measurementRecord(measureCycle(file), "v1.2.3", "installEks")).toThrow(/installEks/);
});
