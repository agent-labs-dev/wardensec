// Drives the drill library for our own runs, from the box, with the person's session in the environment (a named
// profile for the sandbox the drill runs in). Not a product command: nothing a customer reaches calls this.
//
//   tsx tools/drill.ts plan --run <id> --account <12 digits> --region <r> --launcher-role-arn <role ARN>
//                           --not-before <instant> [--hours 3] [--partition aws] --state-bucket <bucket> --out <dir>
//   tsx tools/drill.ts run --dir <dir> --authority <authority export> --facts <facts.json>
//                          [--detection-only] [--await-caller]
//   tsx tools/drill.ts measure --dir <dir> --records <dir with findings.json and notices.json>
//                              (--state-bucket <bucket>, unless Defend is off)
//   tsx tools/drill.ts clean --dir <dir>
//   tsx tools/drill.ts statement --dir <dir> --authority <authority export> --context <context.json>
//
// `plan` prints the proof.order fields a keeper signs, the least policy the person running it needs, and what the run
// can reach. Every later step renders the plan again from the same inputs,
// so nothing it launches comes from a file a person could have edited. `run` writes run.json (no key secret is ever in
// it), `measure` records.json and measurement.json, `clean` cleanup.json (run it again until it says done), and
// `statement` statement.json and its SHA-256, for the seal.

import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { parseArgs } from "node:util";
import { IAMClient } from "@aws-sdk/client-iam";
import { S3Client } from "@aws-sdk/client-s3";
import { type FoldState, fold } from "../src/authority/kernel/fold.js";
import type { ProofRecords } from "../src/authority/kernel/kinds/proof.js";
import { readAuthority } from "../src/authority/read.js";
import { FoldClock, foldTime, wholeSecondNow } from "../src/authority/time.js";
import { baseTrust, readTrustFacts } from "../src/authority/trust-facts.js";
import { decodeExport, foldSnapshot, MAX_EXPORT_BYTES } from "../src/cli/authority.js";
import { createRequestHandler } from "../src/net/http.js";
import { awsDefendLedger, awsRunPorts, awsTrail } from "../src/proof/drill/aws.js";
import { boxEnds, type CleanupResult, cleanup, finishesAt } from "../src/proof/drill/cleanup.js";
import { launcherPolicy } from "../src/proof/drill/launcher.js";
import { type Measurement, measure } from "../src/proof/drill/measure.js";
import { methodNote } from "../src/proof/drill/method.js";
import {
  type DrillMode,
  drillOrdersIn,
  isRefusal,
  orderFor,
  type PreflightFacts,
  preflight,
} from "../src/proof/drill/preflight.js";
import type { DrillCall, NoticeRec, Read, RunRecord } from "../src/proof/drill/records.js";
import { isoS } from "../src/proof/drill/records.js";
import { DrillRefused } from "../src/proof/drill/refusals.js";
import { escapes, type RenderInput, render } from "../src/proof/drill/render.js";
import { gather, runDrill } from "../src/proof/drill/run.js";
import { buildStatement, drillStatementSha256, type StatementContext } from "../src/proof/drill/statement.js";
import type { FindingRec } from "../src/proof/types.js";
import { sdkSources } from "../src/run/authority.js";
import { ordersInForce } from "../src/verifier/authority.js";
import { HEARTBEAT_STALE_S } from "../src/verifier/heartbeat.js";

const HOUR = 3_600_000;
const say = (line: string): void => {
  process.stdout.write(`${line}\n`);
};
const readJson = <T>(path: string): T => JSON.parse(readFileSync(path, "utf8")) as T;
const writeJson = (path: string, v: unknown): void =>
  writeFileSync(path, `${JSON.stringify(v, null, 2)}\n`, { mode: 0o600 });

interface RunFile {
  readonly record: RunRecord;
  readonly preflight: { readonly defend_on: boolean };
}

/** An authority export, verified and folded: the fold, when it was read, and the bucket and account it was read from. */
function exported(path: string) {
  const bytes = readFileSync(path);
  if (bytes.length > MAX_EXPORT_BYTES) throw new Error("the authority export is too large");
  const snap = decodeExport(bytes);
  if (snap === null) throw new Error("not an authority export, or it was altered");
  return { state: foldSnapshot(snap).state, read_ms: snap.now.late, input: snap.input };
}

function folded(path: string): FoldState {
  return exported(path).state;
}

/**
 * The install's Proof records read live from its authority bucket with the person's session, as `warden authority`
 * reads them, folded at the trusted time: the order is read again before the first move and while the moves run.
 */
function liveProofRecords(
  bucket: { readonly name: string; readonly generation: number },
  account: string,
  region: string,
) {
  return async (): Promise<ProofRecords> => {
    const handler = createRequestHandler(process.env);
    const s3 = new S3Client({ region, requestHandler: handler });
    const iam = new IAMClient({ region, requestHandler: handler });
    const controller = new AbortController();
    const clock = new FoldClock();
    const sources = sdkSources(s3, iam, bucket.name, controller.signal);
    const detach = sources.watch?.(clock) ?? (() => undefined);
    try {
      const [t, r] = await Promise.all([
        readTrustFacts(null, undefined),
        readAuthority({
          hub: sources.hub,
          mailbox: sources.mailbox,
          tags: sources.tags,
          checkpoint: sources.checkpoint,
          bucket,
          sts_account_id: account,
          trust: baseTrust(undefined),
        }),
      ]);
      return fold({ ...r.input, trust: t.trust }, foldTime(clock).now).proof_records;
    } finally {
      detach();
      s3.destroy();
      iam.destroy();
    }
  };
}

function planIn(dir: string) {
  const input = readJson<RenderInput>(join(dir, "plan.json"));
  return render(input);
}

/** The install's own reads preflight needs that only the install can give (from `warden` on the box). */
interface FactsFile {
  readonly creator_history: { readonly started: string; readonly disagrees: boolean } | null;
  readonly activations_left_hour: number;
  readonly lane_stalled: boolean;
  readonly verifier_heartbeat_age_s: number | null;
}

async function main(argv: readonly string[]): Promise<void> {
  const [verb, ...rest] = argv;
  const { values: a } = parseArgs({
    args: [...rest],
    options: {
      run: { type: "string" },
      account: { type: "string" },
      region: { type: "string" },
      partition: { type: "string", default: "aws" },
      "launcher-role-arn": { type: "string" },
      "not-before": { type: "string" },
      hours: { type: "string", default: "3" },
      out: { type: "string" },
      dir: { type: "string" },
      authority: { type: "string" },
      facts: { type: "string" },
      records: { type: "string" },
      context: { type: "string" },
      "state-bucket": { type: "string" },
      "detection-only": { type: "boolean", default: false },
      "await-caller": { type: "boolean", default: false },
    },
    strict: true,
  });
  const need = (k: keyof typeof a): string => {
    const v = a[k];
    if (typeof v !== "string" || v === "") throw new Error(`--${k} is needed`);
    return v;
  };

  if (verb === "plan") {
    const nb = need("not-before");
    const input: RenderInput = {
      run: need("run"),
      partition: a.partition ?? "aws",
      account: need("account"),
      region: need("region"),
      launcher_role_arn: need("launcher-role-arn"),
      not_before: nb,
      expires: isoS(Date.parse(nb) + Number(a.hours) * HOUR),
    };
    const r = render(input);
    const bad = escapes(r);
    if (bad.length > 0) throw new Error(`the rendered policies fail the escape questions:\n${bad.join("\n")}`);
    const out = need("out");
    mkdirSync(out, { recursive: true });
    writeJson(join(out, "plan.json"), input);
    writeFileSync(join(out, "template.json"), r.template_body, { mode: 0o600 });
    say(JSON.stringify({ kind: "proof.order", fields: r.order }, null, 2));
    // The least the person running this run needs, beside the access they already use to read Warden's ledger.
    say(JSON.stringify({ kind: "launcher_policy", policy: launcherPolicy(r.names, need("state-bucket")) }, null, 2));
    for (const line of methodNote()) say(`\n${line}`);
    return;
  }

  const dir = need("dir");
  const r = planIn(dir);
  const ports = awsRunPorts({ region: r.input.region, names: r.names });

  if (verb === "run") {
    const ex = exported(need("authority"));
    const state = ex.state;
    if (ex.input.sts_account_id !== r.input.account) throw new Error("the authority export is not this account's");
    const f = readJson<FactsFile>(need("facts"));
    const mode: DrillMode = a["detection-only"] === true ? "detection_only" : "contain";
    const facts = async (): Promise<PreflightFacts> => {
      const now = Date.now();
      const live = await ports.live();
      return {
        now_ms: now,
        state,
        state_read_ms: ex.read_ms,
        orders_in_force: ordersInForce(state, wholeSecondNow(now)),
        mode,
        caller_identity_arn: live.caller_identity_arn,
        creator_history:
          f.creator_history === null
            ? null
            : { started_ms: Date.parse(f.creator_history.started), disagrees: f.creator_history.disagrees },
        activations_left_hour: f.activations_left_hour,
        iam_summary: live.iam_summary,
        leftovers: live.leftovers,
        lane_stalled: f.lane_stalled,
        verifier_heartbeat_age_s: f.verifier_heartbeat_age_s,
        verifier_heartbeat_stale_s: HEARTBEAT_STALE_S,
      };
    };
    const first = preflight(await facts(), r);
    if (!first.ok) throw new DrillRefused(first.refusals);
    say(`timing from the ledger's records: ${first.timing}${first.timing === "rig" ? " (never publishable)" : ""}`);
    const record = await runDrill(ports, {
      rendered: r,
      mode,
      gate: async () => preflight(await facts(), r),
      live: liveProofRecords(ex.input.bucket, r.input.account, r.input.region),
      await_caller: a["await-caller"] === true,
      journal: {
        stack: (id) =>
          appendFileSync(join(dir, "journal.jsonl"), `${JSON.stringify({ stack: id })}\n`, { mode: 0o600 }),
        call: (c) => appendFileSync(join(dir, "journal.jsonl"), `${JSON.stringify({ call: c })}\n`, { mode: 0o600 }),
      },
    });
    const file: RunFile = {
      record,
      preflight: { defend_on: first.defend_on },
    };
    writeJson(join(dir, "run.json"), file);
    say(`run ${r.names.run}: ${record.calls.length} calls, timing stopped at ${record.stopped_at}`);
    return;
  }

  if (verb === "clean" && !existsSync(join(dir, "run.json"))) {
    // A run that stopped half way: its journal still names the stack and every call it made.
    const lines = readFileSync(join(dir, "journal.jsonl"), "utf8")
      .split("\n")
      .filter((l) => l !== "");
    const rows = lines.map((l) => JSON.parse(l) as { stack?: string; call?: DrillCall });
    const stackId = rows.find((x) => x.stack !== undefined)?.stack;
    if (stackId === undefined) throw new Error("the journal names no stack: nothing was made");
    const calls = rows.flatMap((x) => (x.call === undefined ? [] : [x.call]));
    const at = calls[0]?.at ?? isoS(Date.now());
    const partial: RunRecord = {
      run: r.names.run,
      mode: "contain",
      stack_id: stackId,
      calls,
      readbacks: [],
      probes: [],
      started_at: at,
      stopped_at: isoS(Date.now()),
    };
    const c = await cleanup(
      { ...ports, trail: (f, t) => awsTrail({ region: r.input.region, names: r.names }, f, t) },
      r.names,
      partial,
    );
    writeJson(join(dir, "cleanup.json"), c);
    say(`cleanup ${c.state}: ${c.removed} of ${c.made} removed; ${c.waiting.length} waiting`);
    return;
  }
  const runFile = readJson<RunFile>(join(dir, "run.json"));
  const run = runFile.record;
  const opts = { region: r.input.region, names: r.names };

  if (verb === "measure") {
    const recDir = need("records");
    const from = Date.parse(run.started_at);
    const to = Date.parse(run.stopped_at);
    const windowed = <T>(items: readonly T[], at: (x: T) => string): Read<T> => ({
      read_at: isoS(Date.now()),
      items: items.filter((x) => Date.parse(at(x)) >= from && Date.parse(at(x)) <= to),
    });
    const defendOn = runFile.preflight.defend_on;
    const records = await gather(
      {
        trail: (f, t) => awsTrail(opts, f, t),
        findings: async () => windowed(readJson<FindingRec[]>(join(recDir, "findings.json")), (x) => x.posted_at),
        notices: async () => windowed(readJson<NoticeRec[]>(join(recDir, "notices.json")), (x) => x.sent_at),
        defend: () => awsDefendLedger({ ...opts, bucket: need("state-bucket") }),
      },
      run,
      defendOn,
    );
    writeJson(join(dir, "records.json"), records);
    const m = measure(records, r.names, defendOn);
    writeJson(join(dir, "measurement.json"), m);
    say(JSON.stringify(m.steps, null, 2));
    return;
  }

  if (verb === "clean") {
    let until: Readonly<Record<string, string>> = {};
    try {
      const m = readJson<Measurement>(join(dir, "measurement.json"));
      const rec = readJson<{ defend: Read<never> | null }>(join(dir, "records.json"));
      if (rec.defend !== null && rec.defend.read_at !== null) until = boxEnds(m.moves, rec.defend.items);
    } catch {
      // Not measured yet: cleanup still runs; it only cannot say when each act ends by itself.
    }
    const c = await cleanup({ ...ports, trail: (f, t) => awsTrail(opts, f, t) }, r.names, run, until);
    writeJson(join(dir, "cleanup.json"), c);
    say(`cleanup ${c.state}: ${c.removed} of ${c.made} removed; ${c.waiting.length} waiting`);
    for (const w of c.waiting.slice(0, 30))
      say(`  ${w.reason}: ${w.object} (${w.detail})${w.until ? ` until ${w.until}` : ""}`);
    // The default is to wait: each act ends by itself at its box end, with nothing to sign. An undo is the option.
    const at = finishesAt(c);
    if (c.waiting.some((w) => w.reason === "act_in_force"))
      say(
        at === null
          ? "Warden's actions end by themselves; run measure first to see when, or sign each action's undo to finish sooner."
          : `Warden's actions end by themselves: clean again after ${at}, with nothing to sign, or sign each action's undo to finish sooner.`,
      );
    return;
  }

  if (verb === "statement") {
    const state = folded(need("authority"));
    const view = orderFor(state.proof_records, r.names.run);
    if (isRefusal(view)) throw new DrillRefused([view]);
    const m = readJson<Measurement>(join(dir, "measurement.json"));
    const c = readJson<CleanupResult>(join(dir, "cleanup.json"));
    const ctx = readJson<Omit<StatementContext, "order" | "defend_orders" | "authority" | "issued_ms">>(
      need("context"),
    );
    // The standing orders and the timing come from the signed records in the export, never from a file of ours.
    const first = m.window.first_move_ms;
    const orders = drillOrdersIn(ordersInForce(state, wholeSecondNow(first)), r, first).found;
    const st = buildStatement(m, c, {
      ...ctx,
      order: view,
      defend_orders: orders,
      authority: state,
      issued_ms: Date.now(),
      private_values: [...ctx.private_values, r.input.account, r.names.caller_role, r.input.launcher_role_arn],
    });
    writeJson(join(dir, "statement.json"), st);
    say(drillStatementSha256(st));
    return;
  }
  throw new Error("verbs: plan, run, measure, clean, statement");
}

main(process.argv.slice(2)).catch((e: unknown) => {
  process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
  process.exitCode = 1;
});
