import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { z } from "zod";
import type { Json } from "../../src/authority/kernel/strictjson.js";
import { INSTALL_ID_PATTERN } from "../../src/model/install-id.js";
import { readDefendLedger } from "../../src/proof/drill/ledger.js";
import { isoS, isRead, type Read } from "../../src/proof/drill/records.js";
import type { FindingRec } from "../../src/proof/types.js";
import { awsSwarmDefendLedger, awsSwarmPorts, awsSwarmTrail, collectNativeServices } from "./aws.js";
import {
  cleanupSwarm,
  hasCompleteSwarmCleanupProof,
  recoverRunFromJournal,
  type SwarmCleanupResult,
  swarmBoxEnds,
} from "./cleanup.js";
import { measureSwarm, NATIVE_MIN_WINDOW_S, type SwarmMeasurement } from "./measure.js";
import type {
  NativeServiceSnapshot,
  PagerInboxReceipt,
  SwarmNoticeRec,
  SwarmRunPorts,
  SwarmRunRecord,
  SwarmTrailEvent,
  UndoRecord,
} from "./ports.js";
import {
  parseAllowedAccounts,
  parseDenylistAccounts,
  renderSwarm,
  type SwarmNames,
  type SwarmRenderInput,
  swarmEscapes,
  swarmMethodNote,
} from "./render.js";
import { renderSwarmReport } from "./report.js";
import { runSwarm, type SandboxFence, verifySandboxPreflight, verifySwarmUndo } from "./run.js";

// Command-line driver for rerunning the sandbox stolen-session swarm from the repository:
//   plan             Render bounded templates and run offline IAM escape checks (no AWS writes).
//   run              Verify sandbox allowlist/caller/alias, deploy checked ChangeSets, run the swarm, watch Defend.
//   collect-natives  Collect GuardDuty, Security Hub, Detective, Access Analyzer, and Inspector snapshots.
//   verify-undo      Confirm Defend undo detached Wardensec-Defend-DenyAll in IAM, ledger, and CloudTrail.
//   measure          Join CloudTrail, Warden records, Pager inbox arrival, Defend ledger, undo, and native snapshots.
//   report           Emit a leak-checked Markdown method-and-results document ready for publication.
//   clean            Verify sandbox preflight, remove decoy roles/stacks, prove absence; exits non-zero if waiting.
// verify-undo and containment measurements require --state-bucket <bucket> and --install-id <install id>.

const HOUR = 3_600_000;
const ACCOUNT_ID = /^\d{12}$/;
const FENCE_FLAGS = [
  "--allowlist",
  "--denylist",
  "--confirm-sandbox-account",
  "--forbidden-accounts",
  "--profile",
  "--launcher-role-arn",
  "--install-id",
  "--dir",
  "--out",
] as const;

const say = (line: string): void => {
  process.stdout.write(`${line}\n`);
};
const readJson = <T>(path: string): T => JSON.parse(readFileSync(path, "utf8")) as T;
const writeJson = (path: string, value: unknown): void =>
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });

const cleanupShape = z.strictObject({
  run_id: z.string().min(1),
  state: z.enum(["done", "waiting"]),
  made: z.int().nonnegative(),
  removed: z.int().nonnegative(),
  waiting: z.array(
    z.strictObject({
      object: z.string().min(1),
      reason: z.enum(["act_in_force", "refused", "not_recorded", "foreign", "stack"]),
      detail: z.string(),
      until: z.iso.datetime().nullable(),
    }),
  ),
  proof: z
    .strictObject({
      verified_at: z.iso.datetime(),
      listed_under_path: z.array(z.string().min(1)),
      stack_status: z.string().min(1).nullable(),
      second_stack_status: z.string().min(1).nullable(),
      second_function_absent: z.boolean().nullable(),
      deletes_recorded: z.int().nonnegative(),
      stack_objects_deleted: z.boolean(),
    })
    .nullable(),
}) satisfies z.ZodType<SwarmCleanupResult>;

function readReportCleanup(path: string, runId: string, lastMoveAt: string): SwarmCleanupResult | null {
  let bytes: string;
  try {
    bytes = readFileSync(path, "utf8");
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return null;
    throw error;
  }
  let json: unknown;
  try {
    json = JSON.parse(bytes);
  } catch {
    throw new Error("invalid cleanup.json: expected JSON");
  }
  const result = cleanupShape.safeParse(json);
  if (!result.success) {
    const fields = result.error.issues.map((issue) => issue.path.join(".") || "document").join(", ");
    throw new Error(`invalid cleanup.json fields: ${fields}`);
  }
  const cleanup = result.data;
  if (cleanup.run_id !== runId) throw new Error("cleanup.json belongs to a different run");
  if (cleanup.state === "done" && !hasCompleteSwarmCleanupProof(cleanup, lastMoveAt)) {
    throw new Error(
      "invalid cleanup.json: completed cleanup lacks valid proof (requires primary stack_status DELETE_COMPLETE and complete post-move deletion evidence)",
    );
  }
  return cleanup;
}

export function assertSingleFenceFlags(args: readonly string[]): void {
  const counts = new Map<string, number>();
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    if (arg === "--") break;
    for (const flag of FENCE_FLAGS) {
      if (arg === flag || arg.startsWith(`${flag}=`)) {
        const next = (counts.get(flag) ?? 0) + 1;
        if (next > 1) throw new Error(`duplicate fence flag refused: ${flag}`);
        counts.set(flag, next);
      }
    }
  }
}

export function parseForbiddenAccountsFlag(raw: string | undefined): readonly string[] | undefined {
  if (raw === undefined) return undefined;
  const ids = raw
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean);
  if (ids.length === 0) throw new Error("--forbidden-accounts must list at least one 12-digit account id");
  for (const id of ids) {
    if (!ACCOUNT_ID.test(id)) throw new Error(`--forbidden-accounts contains invalid account id: ${id}`);
  }
  return [...new Set(ids)];
}

export interface SwarmCliDeps {
  readonly ports?: (names: SwarmNames) => SwarmRunPorts;
  readonly trail?: (names: SwarmNames, fromMs: number, toMs: number) => Promise<Read<SwarmTrailEvent>>;
  readonly defendLedger?: (region: string, bucket: string, installId: string) => Promise<Read<Json>>;
  readonly collectNatives?: typeof collectNativeServices;
  readonly say?: (line: string) => void;
}

export async function runSwarmCli(argv: readonly string[], deps: SwarmCliDeps = {}): Promise<number> {
  const outSay = deps.say ?? say;
  const [verb, ...rest] = argv;
  assertSingleFenceFlags(rest);
  const { values: a, tokens } = parseArgs({
    args: [...rest],
    options: {
      run: { type: "string" },
      account: { type: "string" },
      allowlist: { type: "string" },
      denylist: { type: "string" },
      profile: { type: "string" },
      "confirm-sandbox-account": { type: "string" },
      "forbidden-accounts": { type: "string" },
      region: { type: "string" },
      "second-region": { type: "string" },
      partition: { type: "string", default: "aws" },
      "launcher-role-arn": { type: "string" },
      "not-before": { type: "string" },
      hours: { type: "string", default: "3" },
      out: { type: "string" },
      dir: { type: "string" },
      records: { type: "string" },
      "pager-inbox": { type: "string" },
      "state-bucket": { type: "string" },
      "install-id": { type: "string" },
      "window-end": { type: "string" },
      hosting: { type: "string" },
      release: { type: "string" },
      timing: { type: "string" },
      "watch-s": { type: "string" },
      "settle-s": { type: "string" },
      "detection-only": { type: "boolean", default: false },
      "await-caller": { type: "boolean", default: false },
      "probe-caller": { type: "boolean", default: false },
      "dry-run": { type: "boolean", default: false },
    },
    strict: true,
    tokens: true,
  });

  const need = (k: keyof typeof a): string => {
    const v = a[k];
    if (typeof v !== "string" || v === "") throw new Error(`--${k} is required`);
    return v;
  };
  if (a["install-id"] !== undefined && !INSTALL_ID_PATTERN.test(a["install-id"])) {
    throw new Error("--install-id must be an eight-character install ID using a-z and 2-7");
  }

  const loadFence = (): SandboxFence => {
    const confirm = need("confirm-sandbox-account");
    const allowlistPath = need("allowlist");
    const allowlist = parseAllowedAccounts(readFileSync(allowlistPath, "utf8"));
    const fromFlag = parseForbiddenAccountsFlag(a["forbidden-accounts"]);
    const fromFile =
      typeof a.denylist === "string"
        ? a.denylist.length > 0
          ? parseDenylistAccounts(readFileSync(a.denylist, "utf8"))
          : (() => {
              throw new Error("--denylist must not be empty");
            })()
        : undefined;
    const combinedForbidden =
      fromFlag === undefined && fromFile === undefined
        ? undefined
        : [...new Set([...(fromFile ?? []), ...(fromFlag ?? [])])];
    return {
      confirm_account: confirm,
      allowlist,
      ...(typeof a.profile === "string" && a.profile.length > 0 ? { profile: a.profile } : {}),
      ...(typeof a["launcher-role-arn"] === "string" && a["launcher-role-arn"].length > 0
        ? { expected_launcher_role_arn: a["launcher-role-arn"] }
        : {}),
      ...(combinedForbidden === undefined ? {} : { forbidden_accounts: combinedForbidden }),
    };
  };

  if (verb === "plan") {
    const nb = need("not-before");
    const input: SwarmRenderInput = {
      run: need("run"),
      partition: a.partition ?? "aws",
      account: need("account"),
      region: need("region"),
      second_region: a["second-region"] ?? null,
      launcher_role_arn: need("launcher-role-arn"),
      not_before: nb,
      expires: isoS(Date.parse(nb) + Number(a.hours) * HOUR),
    };
    const r = renderSwarm(input);
    const bad = swarmEscapes(r);
    if (bad.length > 0) throw new Error(`rendered policies failed escape checks:\n${bad.join("\n")}`);
    const out = need("out");
    mkdirSync(out, { recursive: true });
    writeJson(join(out, "plan.json"), input);
    writeFileSync(join(out, "template.json"), r.template_body, { mode: 0o600 });
    if (r.second_template_body !== null) {
      writeFileSync(join(out, "second-place-template.json"), r.second_template_body, { mode: 0o600 });
    }
    outSay(
      JSON.stringify(
        {
          run: r.names.run,
          script_sha256: r.script_sha256,
          policies_sha256: r.policies_sha256,
          template_sha256: r.template_sha256,
          second_template_sha256: r.second_template_sha256,
          caller_role: r.names.caller_role,
          second_region: r.names.second_region,
        },
        null,
        2,
      ),
    );
    for (const line of swarmMethodNote()) outSay(`\n${line}`);
    return 0;
  }

  const dir = need("dir");
  if (verb === "report") {
    for (const flag of ["hosting", "timing", "release"]) {
      if (tokens.filter((token) => token.kind === "option" && token.name === flag).length > 1) {
        throw new Error(`duplicate report flag refused: --${flag}`);
      }
    }
    const hosting = need("hosting");
    if (hosting !== "ecs" && hosting !== "eks") throw new Error("--hosting must be ecs or eks");
    const timing = need("timing");
    if (timing !== "production" && timing !== "rig") throw new Error("--timing must be production or rig");
    const release = need("release").trim();
    if (release === "") throw new Error("--release must be non-empty");
    if (
      [...release].some((ch) => {
        const code = ch.charCodeAt(0);
        return code < 0x20 || code === 0x7f;
      })
    ) {
      throw new Error("--release must not contain control characters");
    }

    const r = renderSwarm(readJson<SwarmRenderInput>(join(dir, "plan.json")));
    const measurement = readJson<SwarmMeasurement>(join(dir, "measurement.json"));
    if (measurement.run !== r.names.run) throw new Error("measurement.json belongs to a different run");
    const cleanup = readReportCleanup(join(dir, "cleanup.json"), r.names.run, measurement.window.last_move_at);
    const md = renderSwarmReport({ hosting, release_version: release, timing_mode: timing, measurement, cleanup }, [
      r.names.account,
      r.names.caller_role,
      r.input.launcher_role_arn,
    ]);
    const outPath = join(dir, "method-and-results.md");
    writeFileSync(outPath, md, { mode: 0o644 });
    outSay(`wrote ${outPath}`);
    return 0;
  }

  const input = readJson<SwarmRenderInput>(join(dir, "plan.json"));
  const r = renderSwarm(input);
  const ports = deps.ports ? deps.ports(r.names) : awsSwarmPorts(r.names);
  const trailFn = deps.trail ?? ((names, f, t) => awsSwarmTrail(names, f, t));
  const ledgerFn = deps.defendLedger ?? awsSwarmDefendLedger;
  const readLedger = async (fromMs: number, toMs: number) => {
    const raw = await ledgerFn(r.names.region, need("state-bucket"), need("install-id"));
    const defend = readDefendLedger(raw, fromMs, toMs);
    if (!isRead(defend)) throw new Error(`Defend ledger unread: ${defend.unread}`);
    if (defend.items.length === 0)
      throw new Error("Defend ledger is empty for this run. Check --install-id and --state-bucket.");
    return defend;
  };
  const nativesFn = deps.collectNatives ?? collectNativeServices;
  const fenced = async (): Promise<SandboxFence> => {
    const fence = loadFence();
    await verifySandboxPreflight(ports, r, fence);
    return fence;
  };

  if (verb === "run") {
    const fence = loadFence();
    if (a["dry-run"] === true) {
      await verifySandboxPreflight(ports, r, fence);
      outSay(
        `dry-run ok: sandbox account verified, 0 policy escapes, stack ${r.names.stack}, second-region=${r.names.second_region ?? "none"}`,
      );
      return 0;
    }
    const journalPath = join(dir, "journal.jsonl");
    const record = await runSwarm(ports, {
      rendered: r,
      ...fence,
      mode: a["detection-only"] === true ? "detection_only" : "contain",
      await_caller: a["await-caller"] === true,
      ...(a["settle-s"] !== undefined ? { settle_s: Number(a["settle-s"]) } : {}),
      ...(a["watch-s"] !== undefined ? { watch_s: Number(a["watch-s"]) } : {}),
      journal: {
        start: (at) => appendFileSync(journalPath, `${JSON.stringify({ started_at: at })}\n`, { mode: 0o600 }),
        stack: (region, id, role, at) =>
          appendFileSync(journalPath, `${JSON.stringify({ stack: id, region, role, at })}\n`, { mode: 0o600 }),
        call: (call) => appendFileSync(journalPath, `${JSON.stringify({ call })}\n`, { mode: 0o600 }),
      },
    });
    writeJson(join(dir, "run.json"), record);
    outSay(
      `run ${record.run}: ${record.calls.length} moves completed in ${Math.ceil((Date.parse(record.last_move_at) - Date.parse(record.started_at)) / 1000)}s`,
    );
    return 0;
  }

  if (verb === "collect-natives") {
    await fenced();
    const runPath = join(dir, "run.json");
    const fromMs = existsSync(runPath) ? Date.parse(readJson<SwarmRunRecord>(runPath).started_at) : undefined;
    const out = await nativesFn(r.names.region, Number.isFinite(fromMs) ? fromMs : undefined);
    mkdirSync(join(dir, "natives"), { recursive: true });
    for (const [svc, data] of Object.entries(out.raw)) writeJson(join(dir, "natives", `${svc}.json`), data);
    writeJson(join(dir, "natives-snapshots.json"), out.snapshots);
    outSay(`collected ${out.snapshots.length} native service snapshots`);
    return 0;
  }

  if (verb === "verify-undo") {
    const fence = await fenced();
    const run = readJson<SwarmRunRecord>(join(dir, "run.json"));
    const fromMs = Date.parse(run.started_at);
    const nowMs = Date.now();
    const defend = await readLedger(fromMs, nowMs);
    const trail = await trailFn(r.names, fromMs, nowMs);
    if (!isRead(trail)) throw new Error(`CloudTrail unread: ${trail.unread}`);
    const undo = await verifySwarmUndo(
      ports,
      r.names,
      run,
      defend.items,
      trail.items,
      a["probe-caller"] === true ? { rendered: r, fence } : null,
    );
    writeJson(join(dir, "undo.json"), undo);
    outSay(`undo verified: ${undo.checks.filter((c) => c.iam_readback_clean).length}/${undo.checks.length} clean`);
    return 0;
  }

  if (verb === "measure") {
    await fenced();
    const run = readJson<SwarmRunRecord>(join(dir, "run.json"));
    const recDir = need("records");
    const fromMs = Date.parse(run.started_at);
    const toMs =
      a["window-end"] !== undefined
        ? Date.parse(a["window-end"])
        : Date.parse(run.last_move_at) + NATIVE_MIN_WINDOW_S * 1000;
    if (!Number.isFinite(toMs) || toMs < fromMs) throw new Error("invalid measurement window end");
    if (toMs > Date.now()) throw new Error(`the shared window closes at ${isoS(toMs)}; measure after it`);
    const defendOn = run.mode === "contain";
    const defend = defendOn ? await readLedger(fromMs, toMs) : null;
    const trail = await trailFn(r.names, fromMs, toMs);
    const findings: Read<FindingRec> = {
      read_at: isoS(Date.now()),
      items: readJson<FindingRec[]>(join(recDir, "findings.json")).filter((x) => {
        const t = Date.parse(x.posted_at);
        return t >= fromMs && t <= toMs;
      }),
    };
    const notices: Read<SwarmNoticeRec> = {
      read_at: isoS(Date.now()),
      items: readJson<SwarmNoticeRec[]>(join(recDir, "notices.json")).filter((x) => {
        const t = Date.parse(x.sent_at);
        return t >= fromMs && t <= toMs;
      }),
    };
    const inboxPath = a["pager-inbox"] ?? join(recDir, "pager-inbox.json");
    const pagerInbox: Read<PagerInboxReceipt> = existsSync(inboxPath)
      ? { read_at: isoS(Date.now()), items: readJson<PagerInboxReceipt[]>(inboxPath) }
      : { read_at: null, unread: "pager-inbox.json not provided" };
    const undo = existsSync(join(dir, "undo.json")) ? readJson<UndoRecord>(join(dir, "undo.json")) : null;
    const natives = existsSync(join(dir, "natives-snapshots.json"))
      ? readJson<NativeServiceSnapshot[]>(join(dir, "natives-snapshots.json"))
      : [];

    const records = { run, trail, findings, defend, notices, pager_inbox: pagerInbox, undo, natives };
    writeJson(join(dir, "records.json"), records);
    const m = measureSwarm(records, r.names, defendOn, toMs);
    writeJson(join(dir, "measurement.json"), m);
    outSay(JSON.stringify(m.steps, null, 2));
    return 0;
  }

  if (verb === "clean") {
    const fence = loadFence();
    const run = existsSync(join(dir, "run.json"))
      ? readJson<SwarmRunRecord>(join(dir, "run.json"))
      : recoverRunFromJournal(readFileSync(join(dir, "journal.jsonl"), "utf8"), r);
    let until: Readonly<Record<string, string>> = {};
    if (existsSync(join(dir, "records.json"))) {
      const rec = readJson<{ defend: Read<never> | null }>(join(dir, "records.json"));
      if (rec.defend !== null && isRead(rec.defend)) until = swarmBoxEnds(rec.defend.items);
    }
    const c = await cleanupSwarm({ ...ports, trail: (f, t) => trailFn(r.names, f, t) }, r, run, fence, until);
    writeJson(join(dir, "cleanup.json"), c);
    outSay(`cleanup ${c.state}: ${c.removed} of ${c.made} removed; ${c.waiting.length} waiting`);
    for (const w of c.waiting.slice(0, 30)) {
      outSay(`  ${w.reason}: ${w.object} (${w.detail})${w.until ? ` until ${w.until}` : ""}`);
    }
    return c.state === "done" ? 0 : 1;
  }

  throw new Error("verbs: plan, run, collect-natives, verify-undo, measure, report, clean");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runSwarmCli(process.argv.slice(2))
    .then((code) => {
      if (code !== 0) process.exitCode = code;
    })
    .catch((e: unknown) => {
      process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = 1;
    });
}
