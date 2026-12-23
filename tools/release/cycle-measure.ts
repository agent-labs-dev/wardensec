import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { z } from "zod";
import { RELEASE_NAME } from "../../src/release/index.js";

const phaseNames = {
  build: "Hosted CI build",
  cut: "Candidate cut",
  installEcs: "ECS install",
  installEks: "EKS install",
  upgrade: "Upgrade",
  removeEcs: "ECS removal",
  removeEks: "EKS removal",
  publication: "Owner word to published",
} as const;

const source = z.strictObject({
  path: z.string().min(1),
  match: z.string().min(1),
  clock: z.string().min(1),
  dayFrom: z.string().optional(),
});
const log = z.strictObject({
  kind: z.literal("log"),
  start: z.array(source).optional(),
  end: z.array(source).optional(),
  note: z.string().optional(),
});
const ci = z.strictObject({
  kind: z.literal("ci"),
  path: z.string().min(1),
  run: z.int().positive(),
  attempt: z.int().positive(),
  otherStart: source.optional(),
  otherEnd: source.optional(),
  note: z.string().optional(),
});
const candidateId = z.string().regex(/^[a-f0-9]{40}$/);
const sitting = z.strictObject({
  kind: z.literal("sitting"),
  path: z.string().min(1),
  rehearsalPath: z.string().min(1).optional(),
  expectedCandidate: candidateId.optional(),
});
const walk = {
  cut: log.optional(),
  installEcs: log.optional(),
  installEks: log.optional(),
  upgrade: log.optional(),
  removeEcs: log.optional(),
  removeEks: log.optional(),
  build: ci.optional(),
};
const inputs = z.strictObject({
  alpha4: z.strictObject({ ...walk, publication: log.optional() }),
  alpha5: z.strictObject({ ...walk, publication: sitting.optional() }),
});

const job = z.object({
  run_id: z.int(),
  run_attempt: z.int(),
  conclusion: z.string().nullable(),
  started_at: z.string().nullable(),
  completed_at: z.string().nullable(),
});
const jobsRecord = z.object({ total_count: z.int().nonnegative(), jobs: z.array(job) });
const sittingRecord = z.object({
  version: z.literal(1),
  release: z.enum(["alpha.5", "v0.1.0-alpha.5", "v0.1.0"]),
  candidate: candidateId,
  mode: z.enum(["live", "rehearsal"]),
  ownerWordAt: z.string().nullish(),
  publishedReadbackAt: z.string().nullish(),
});

type Endpoint = { source: string; clock: string; at: string };
type Mode = z.infer<typeof sittingRecord>["mode"];
type SittingRelease = z.infer<typeof sittingRecord>["release"];
type Window = {
  start?: Endpoint;
  end?: Endpoint;
  alternatives?: Endpoint[];
  note?: string;
  mode?: Mode;
  candidate?: string;
};
type Measurement = Window &
  ({ status: "not recorded" } | { status: "measured"; seconds: number; precision: "minute" | "second" });
type Phase = keyof typeof phaseNames;
type Gate = { limitSeconds: number } & (
  | { status: "pending" }
  | { status: "pass" | "fail"; seconds: number; source: string; candidate: string }
);

const releaseLimit = 3600;

function timestamp(value: string, source: string): string {
  const exact = value.replace(/T(\d\d:\d\d)Z$/, "T$1:00Z");
  const ms = Date.parse(exact);
  if (!Number.isFinite(ms) || new Date(ms).toISOString().replace(".000Z", "Z") !== exact) {
    throw new Error(`Invalid UTC timestamp in ${source}`);
  }
  return value;
}

function measure(window: Window): Measurement {
  if (!window.start || !window.end) return { ...window, status: "not recorded" };
  const seconds = (Date.parse(window.end.at) - Date.parse(window.start.at)) / 1000;
  if (seconds < 0) throw new Error(`Readback ${window.end.source} precedes start ${window.start.source}`);
  const precision = [window.start, window.end].some(({ at }) => /T\d\d:\d\dZ$/.test(at)) ? "minute" : "second";
  return { ...window, status: "measured", seconds, precision };
}

function recordReader(root: string) {
  const cache = new Map<string, string | undefined>();
  return (path: string): string | undefined => {
    if (!cache.has(path)) {
      try {
        cache.set(path, readFileSync(resolve(root, path), "utf8"));
      } catch (error) {
        if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error;
        cache.set(path, undefined);
      }
    }
    return cache.get(path);
  };
}

type Read = ReturnType<typeof recordReader>;

function readJson<T>(schema: z.ZodType<T>, path: string, content: string): T {
  try {
    return schema.parse(JSON.parse(content));
  } catch {
    throw new Error(`Invalid record in ${path}`);
  }
}

function readEndpoint(read: Read, entry: z.infer<typeof source>): Endpoint | undefined {
  const document = read(entry.path);
  if (document === undefined) return undefined;
  const pattern = new RegExp(entry.match);
  const lines = document.split(/\r?\n/);
  let result: Endpoint | undefined;
  for (const [index, line] of lines.entries()) {
    const match = pattern.exec(line);
    if (!match) continue;
    const location = `${entry.path}:${index + 1}`;
    if (result) throw new Error(`Clock ${entry.clock} matches multiple lines in ${entry.path}`);
    const days = entry.dayFrom ? [...document.matchAll(new RegExp(entry.dayFrom, "gm"))] : [];
    if (entry.dayFrom && (days.length !== 1 || !days[0]?.groups?.date)) {
      throw new Error(`Clock ${entry.clock} requires one date in ${entry.path}`);
    }
    const day = match.groups?.date ?? days[0]?.groups?.date;
    const at = match.groups?.at ?? `${day}T${match.groups?.time}`;
    result = { source: location, clock: entry.clock, at: timestamp(at, location) };
  }
  return result;
}

function readLog(read: Read, input: z.infer<typeof log>): Window {
  const [start, ...startAlternatives] = (input.start ?? []).map((entry) => readEndpoint(read, entry));
  const [end, ...endAlternatives] = (input.end ?? []).map((entry) => readEndpoint(read, entry));
  const alternatives = [
    ...startAlternatives.filter((item) => item && item.at !== start?.at),
    ...endAlternatives.filter((item) => item && item.at !== end?.at),
  ].filter((item) => item !== undefined);
  return { start, end, alternatives, note: input.note };
}

function readCi(read: Read, input: z.infer<typeof ci>): Window {
  const record = read(input.path);
  const note = input.note;
  if (record === undefined) return { note };
  const location = `${input.path} (run ${input.run}, attempt ${input.attempt})`;
  const { jobs: recordedJobs, total_count } = readJson(jobsRecord, input.path, record);
  if (recordedJobs.length !== total_count) throw new Error(`Incomplete hosted jobs in ${location}`);
  const jobs = recordedJobs.filter(
    (item) => item.run_id === input.run && item.run_attempt === input.attempt && item.conclusion !== "skipped",
  );
  if (jobs.length === 0) return { note };
  const starts: string[] = [];
  const ends: string[] = [];
  for (const item of jobs) {
    if (!item.started_at || !item.completed_at || item.conclusion !== "success") return { note };
    const start = timestamp(item.started_at, location);
    const end = timestamp(item.completed_at, location);
    if (Date.parse(end) < Date.parse(start)) throw new Error(`Job completion in ${location} precedes its start`);
    starts.push(start);
    ends.push(end);
  }
  starts.sort((a, b) => Date.parse(a) - Date.parse(b));
  ends.sort((a, b) => Date.parse(a) - Date.parse(b));
  const start = starts[0];
  const end = ends.at(-1);
  if (start === undefined || end === undefined) return { note };
  const otherStart = input.otherStart && readEndpoint(read, input.otherStart);
  const otherEnd = input.otherEnd && readEndpoint(read, input.otherEnd);
  return {
    start: { at: start, source: location, clock: "First hosted job start" },
    end: { at: end, source: location, clock: "Last hosted job completion" },
    alternatives: [
      otherStart?.at !== start ? otherStart : undefined,
      otherEnd?.at !== end ? otherEnd : undefined,
    ].filter((item) => item !== undefined),
    note,
  };
}

function readSitting(
  read: Read,
  input: z.infer<typeof sitting>,
): { measurement: Measurement; release?: SittingRelease } {
  const records = [
    [input.path, "live"],
    [input.rehearsalPath, "rehearsal"],
  ] as const;
  let incomplete: Window = {};
  let liveRelease: SittingRelease | undefined;
  for (const [path, mode] of records) {
    if (!path) continue;
    const content = read(path);
    if (content === undefined) continue;
    const record = readJson(sittingRecord, path, content);
    if (record.mode !== mode || (input.expectedCandidate && record.candidate !== input.expectedCandidate)) {
      throw new Error(`Unexpected sitting in ${path}`);
    }
    if (mode === "live") liveRelease = record.release;
    const endpoint = (value: string | null | undefined, clock: string) => {
      if (value == null) return undefined;
      if (!/T\d\d:\d\d:\d\dZ$/.test(value)) throw new Error(`Sitting timestamp lacks UTC seconds in ${path}`);
      return { at: timestamp(value, path), source: path, clock };
    };
    const window = {
      start: endpoint(record.ownerWordAt, "Owner word"),
      end: endpoint(record.publishedReadbackAt, mode === "live" ? "Publication readback" : "Rehearsal readback"),
      mode,
      candidate: record.candidate,
    };
    const measurement = measure(window);
    if (measurement.status === "measured") return { measurement, release: liveRelease ?? record.release };
    if (!incomplete.mode) incomplete = window;
  }
  return { measurement: measure(incomplete), release: liveRelease };
}

function readWindow(read: Read, input: z.infer<typeof ci> | z.infer<typeof log> | undefined): Measurement {
  if (!input) return measure({});
  return measure(input.kind === "ci" ? readCi(read, input) : readLog(read, input));
}

export function measureCycle(path: string) {
  const read = recordReader(dirname(path));
  const input = readJson(inputs, path, readFileSync(path, "utf8"));
  const phases = Object.keys(phaseNames) as Phase[];
  const publicationSitting = input.alpha5.publication
    ? readSitting(read, input.alpha5.publication)
    : { measurement: measure({}) };
  const release: SittingRelease = publicationSitting.release ?? "alpha.5";
  const rows = phases.map((phase) => ({
    phase,
    alpha4: readWindow(read, input.alpha4[phase]),
    alpha5: phase === "publication" ? publicationSitting.measurement : readWindow(read, input.alpha5[phase]),
  }));
  const publication = rows.find((row) => row.phase === "publication")?.alpha5;
  let publicationGate: Gate = { status: "pending", limitSeconds: releaseLimit };
  if (publication?.status === "measured" && publication.mode === "live" && publication.end && publication.candidate) {
    publicationGate = {
      status: publication.seconds < releaseLimit ? "pass" : "fail",
      seconds: publication.seconds,
      source: publication.end.source,
      candidate: publication.candidate,
      limitSeconds: releaseLimit,
    };
  }
  return { release, rows, publicationGate };
}

/** A release measurement uses the selected install and the upgrade from the current cycle, never the historical comparison. */
export function measurementRecord({ rows }: ReturnType<typeof measureCycle>, release: string, install: string) {
  if (!RELEASE_NAME.test(release) || (install !== "installEcs" && install !== "installEks"))
    throw new Error("Expected a release and installEcs or installEks");
  const completed = (phase: Phase) => {
    const m = rows.find((row) => row.phase === phase)?.alpha5;
    if (m?.status !== "measured" || !m.end || m.seconds <= 0)
      throw new Error(`Missing completed measurement for ${phase}`);
    return { minutes: m.seconds / 60, at: Date.parse(m.end.at) };
  };
  const setup = completed(install);
  const upgrade = completed("upgrade");
  return {
    release,
    date: new Date(Math.max(setup.at, upgrade.at)).toISOString().slice(0, 10),
    install_minutes: setup.minutes,
    upgrade_minutes: upgrade.minutes,
  };
}

function describeEndpoint(endpoint: Endpoint): string {
  return `${endpoint.clock}, ${endpoint.source}, ${endpoint.at}`;
}

function describeMeasurement(item: Measurement): string {
  let duration: string = item.status;
  if (item.status === "measured") {
    const minutes = Math.floor(item.seconds / 60);
    duration = item.precision === "minute" ? `${minutes}m (minute precision)` : `${minutes}m ${item.seconds % 60}s`;
  }
  const details = [duration + (item.mode ? ` (${item.mode})` : "")];
  if (item.start) details.push(`Start: ${describeEndpoint(item.start)}`);
  if (item.end) details.push(`Readback: ${describeEndpoint(item.end)}`);
  for (const clock of item.alternatives ?? []) details.push(`Other clock: ${describeEndpoint(clock)}`);
  if (item.note) details.push(item.note);
  return details
    .join("; ")
    .replace(/[\r\n]+/g, " ")
    .replaceAll("|", "\\|");
}

export function formatCycle({ release, rows, publicationGate }: ReturnType<typeof measureCycle>): string {
  return [
    "Elapsed wall time in UTC, from the first action the evidence proves to its readback. Install and removal clocks start at approval to act. Other clocks appear when recorded timestamps differ.",
    "",
    `| Phase | alpha.4 | ${release} |`,
    "| --- | --- | --- |",
    ...rows.map(
      ({ phase, alpha4, alpha5 }) =>
        `| ${phaseNames[phase]} | ${describeMeasurement(alpha4)} | ${describeMeasurement(alpha5)} |`,
    ),
    "",
    `Live ${release} publication under one hour: ${publicationGate.status}.`,
    "",
  ].join("\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    const { values, positionals } = parseArgs({
      options: { json: { type: "boolean" }, release: { type: "string" }, install: { type: "string" } },
      allowPositionals: true,
    });
    if (positionals.length !== 1 || !positionals[0]) throw new Error("Usage: cycle-measure [--json] INPUTS.json");
    const report = measureCycle(positionals[0]);
    if (values.release !== undefined || values.install !== undefined) {
      if (!values.release || !values.install) throw new Error("Supply --release and --install together");
      process.stdout.write(`${JSON.stringify(measurementRecord(report, values.release, values.install))}\n`);
    } else process.stdout.write(values.json ? `${JSON.stringify(report, null, 2)}\n` : formatCycle(report));
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
