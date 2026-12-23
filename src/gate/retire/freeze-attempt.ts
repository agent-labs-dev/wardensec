import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { AwsError } from "../../awslite/http.js";
import { WRITER_FREEZE_MS } from "../../install/writer-freeze-limit.js";
import { readStoredVersion } from "../../state/stored-version.js";

export const WRITER_CLASSES = [
  "scanner",
  "gate",
  "console",
  "reader writes",
  "Defend",
  "schedules",
  "regional forwarders",
  "feed",
  "mail",
  "alarms",
  "Lambda functions",
  "ECS workloads",
  "Kubernetes workloads",
  "event rules",
] as const;
export type ExportReport = { state: "none" } | { state: "settled"; reportId: string; status: string };
export type FreezeReport = {
  writers: Record<string, { state: "stopped"; at: number }>;
  export: ExportReport & { at: number };
};
export type Attempt = { id: string; started: number };
type RecordEntry = {
  v: 1;
  kind: "removal-attempts";
  removal: string;
  starts: Attempt[];
  hash: string | null;
  report: FreezeReport | null;
  confirmed: number | null;
};
type Store = {
  getObject(
    bucket: string,
    key: string,
    options: { maxBytes: number },
  ): Promise<{ body: Uint8Array; etag: string | null }>;
  putUninstallProgress(
    bucket: string,
    key: string,
    body: Uint8Array,
    condition: { IfNoneMatch: "*" } | { IfMatch: string },
  ): Promise<string>;
};
export class AttemptRefusal extends Error {
  constructor(
    readonly code: "RETIRE_ATTEMPT_LIVE" | "RETIRE_ATTEMPT_REPLACED" | "RETIRE_WRITER_UNVERIFIED",
    detail: string,
  ) {
    super(detail);
  }
}
const resume = "run warden uninstall to resume.";
const missing = (what: string) =>
  new AttemptRefusal("RETIRE_WRITER_UNVERIFIED", `Could not confirm ${what}, so ${resume}`);
const object = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const hex = /^[0-9a-f]{64}$/;
const idPattern = /^[0-9a-f]{32}$/;
const hash = (token: string) => createHash("sha256").update(token).digest();
const MAX_BYTES = 1024 * 1024;

export function readFreezeReport(value: unknown, start: number, now: number): FreezeReport {
  const time = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= start && n <= now;
  if (!object(value) || !object(value.writers)) throw missing("the writer report");
  const writers: FreezeReport["writers"] = {};
  for (const name of WRITER_CLASSES) {
    const row = value.writers[name];
    if (!object(row) || Object.keys(row).length !== 2 || row.state !== "stopped" || !time(row.at)) throw missing(name);
    writers[name] = { state: "stopped", at: row.at };
  }
  if (Object.keys(value.writers).length !== WRITER_CLASSES.length || Object.keys(value).length !== 2)
    throw missing("the writer report");
  const exp = value.export;
  if (!object(exp) || !time(exp.at)) throw missing("the last SBOM export finished");
  if (exp.state === "none" && Object.keys(exp).length === 2) return { writers, export: { state: "none", at: exp.at } };
  if (
    exp.state !== "settled" ||
    Object.keys(exp).length !== 4 ||
    typeof exp.reportId !== "string" ||
    !/^[A-Za-z0-9-]{1,128}$/.test(exp.reportId) ||
    typeof exp.status !== "string" ||
    !["SUCCEEDED", "FAILED", "CANCELLED"].includes(exp.status)
  )
    throw missing("the last SBOM export finished");
  return { writers, export: { state: "settled", reportId: exp.reportId, status: exp.status, at: exp.at } };
}

export function attemptKey(install: string, run: string): string {
  if (!/^[a-z2-7]{8}$/.test(install) || !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(run)) throw missing("the signed removal");
  return `wardensec/${install}/uninstall/${run}/attempts/progress.json`;
}

function decode(bytes: Uint8Array, ref: string): RecordEntry {
  const v: unknown = JSON.parse(Buffer.from(bytes).toString("utf8"));
  if (
    !object(v) ||
    v.v !== 1 ||
    v.kind !== "removal-attempts" ||
    v.removal !== ref ||
    !Array.isArray(v.starts) ||
    !v.starts.length ||
    !v.starts.every(
      (s) => object(s) && typeof s.id === "string" && idPattern.test(s.id) && Number.isSafeInteger(s.started),
    ) ||
    !(v.hash === null || (typeof v.hash === "string" && hex.test(v.hash))) ||
    !(v.confirmed === null || Number.isSafeInteger(v.confirmed))
  )
    throw missing("the attempt record");
  return v as RecordEntry;
}

export function confirmationSummary(bytes: Uint8Array, expected: { ref: string; id: string }): string {
  const value = decode(bytes, expected.ref);
  const latest = current(value, expected.id);
  if (!latest || value.confirmed === null) throw missing("the writer report");
  readFreezeReport(value.report, latest.started, value.confirmed);
  return summaryLine(value.starts.length, value.confirmed);
}

export function summaryLine(count: number, at: number): string {
  return `The removal session confirmed that every writer stopped at ${new Date(at).toISOString()}. Removal attempts: ${count}.`;
}

async function readAttempt(store: Pick<Store, "getObject">, bucket: string, key: string, ref: string) {
  const read = await readStoredVersion(
    async () => {
      const r = await store.getObject(bucket, key, { maxBytes: MAX_BYTES });
      if (!r.etag) throw missing("the attempt record version");
      return { body: r.body, etag: r.etag };
    },
    ({ body }) => decode(body, ref),
  );
  if (read.etag === null) throw missing("the attempt record version");
  return read;
}
function current(v: RecordEntry, id?: string) {
  const latest = v.starts.at(-1);
  if (!latest) throw missing("the current attempt");
  if (latest.id === id) return latest;
  const i = v.starts.findIndex((s) => s.id === id);
  const replacement = i < 0 ? undefined : v.starts[i + 1];
  if (replacement)
    throw new AttemptRefusal(
      "RETIRE_ATTEMPT_REPLACED",
      `This attempt was replaced by another session at ${new Date(replacement.started).toISOString()}.`,
    );
  throw missing("the current removal attempt");
}
export async function requireAttempt(
  store: Pick<Store, "getObject">,
  bucket: string,
  key: string,
  ref: string,
  id: string | undefined,
  now: number,
  confirmed: boolean,
) {
  const { value } = await readAttempt(store, bucket, key, ref).catch((e: unknown) => {
    if (e instanceof AttemptRefusal) throw e;
    throw missing("the current removal attempt");
  });
  const latest = current(value, id);
  if (value.hash === null) throw missing("a live removal attempt");
  if (!confirmed && value.confirmed === null && now >= latest.started + WRITER_FREEZE_MS)
    throw missing("a live removal attempt");
  if (confirmed) {
    if (value.confirmed === null) throw missing("the removal session's writer confirmation");
    readFreezeReport(value.report, latest.started, value.confirmed);
  }
  return { count: value.starts.length, at: value.confirmed };
}
export function freezeAttempts(
  store: Store,
  bucket: string,
  install: string,
  run: string,
  ref: string,
  clock: () => number,
  beforeWrite: () => void,
) {
  const key = attemptKey(install, run);
  const read = () => readAttempt(store, bucket, key, ref);
  const put = async (value: RecordEntry, etag?: string) => {
    const bytes = Buffer.from(JSON.stringify(value));
    if (bytes.length > MAX_BYTES) throw missing("the attempt history");
    beforeWrite();
    await store.putUninstallProgress(bucket, key, bytes, etag ? { IfMatch: etag } : { IfNoneMatch: "*" });
  };
  const conflict = (e: unknown) =>
    e instanceof AwsError && (e.status === 412 || (e.status === 409 && e.code === "ConditionalRequestConflict"));
  return {
    async start() {
      for (let tries = 0; tries < 8; tries++) {
        const token = randomBytes(32).toString("hex");
        const started = clock();
        const next = { id: randomBytes(16).toString("hex"), started };
        const fresh: RecordEntry = {
          v: 1,
          kind: "removal-attempts",
          removal: ref,
          starts: [next],
          hash: hash(token).toString("hex"),
          report: null,
          confirmed: null,
        };
        try {
          await put(fresh);
          return { ...next, token, count: 1 };
        } catch (e) {
          if (!conflict(e)) throw e;
          if (e instanceof AwsError && e.status === 409) continue;
        }
        const { value, etag } = await read();
        const prior = value.starts.at(-1);
        if (!prior) throw missing("the prior attempt");
        if (value.hash !== null && started < prior.started + WRITER_FREEZE_MS)
          throw new AttemptRefusal(
            "RETIRE_ATTEMPT_LIVE",
            `A removal attempt started at ${new Date(prior.started).toISOString()} and is still running.`,
          );
        fresh.starts = [...value.starts, next];
        try {
          await put(fresh, etag);
          return { ...next, token, count: fresh.starts.length };
        } catch (e) {
          if (!conflict(e)) throw e;
        }
      }
      throw missing("the current attempt after concurrent starts");
    },
    async report(id: string, token: string, body: unknown) {
      const { value, etag } = await read().catch((e: unknown) => {
        if (e instanceof AttemptRefusal) throw e;
        throw missing("the current removal attempt");
      });
      const latest = current(value, id);
      const at = clock();
      if (
        !hex.test(token) ||
        value.hash === null ||
        !timingSafeEqual(hash(token), Buffer.from(value.hash, "hex")) ||
        (body !== null && (value.confirmed !== null || at >= latest.started + WRITER_FREEZE_MS))
      )
        throw missing("a live attempt token");
      const report = body === null ? null : readFreezeReport(body, latest.started, at);
      if (report?.export.state === "settled" && report.export.reportId.includes(token))
        throw missing("the export report ID");
      try {
        await put(
          {
            ...value,
            hash: report ? value.hash : null,
            report: report ?? value.report,
            confirmed: report ? at : value.confirmed,
          },
          etag,
        );
      } catch (e) {
        if (!conflict(e)) throw e;
        current((await read()).value, id);
        throw missing("an unused attempt token");
      }
      return { count: value.starts.length, at };
    },
    checkCurrent: async (id: string) => {
      current((await read()).value, id);
    },
    require: (id: string | undefined, confirmed = true) =>
      requireAttempt(store, bucket, key, ref, id, clock(), confirmed),
  };
}
