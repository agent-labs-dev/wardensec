import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it, vi } from "vitest";
import { createLogger } from "../log.js";
import { isLogEvent, LOG_EVENTS, type LogEvent } from "./events.js";
import {
  ARRAY_MAX,
  FIELD_DEPTH_MAX,
  isoTime,
  KEYS_MAX,
  type LogFields,
  logId,
  STRING_MAX,
  sanitiseFields,
} from "./fields.js";
import { obsLine } from "./line.js";
import { type LogTarget, obsLog } from "./log.js";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const SRC = join(ROOT, "src");

const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";

// A pino logger writing into memory, at debug, through the product's own createLogger.
function capture() {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk, _encoding, callback) {
      lines.push(String(chunk));
      callback();
    },
  });
  const logger = createLogger({ level: "debug", destination });
  const records = () => lines.map((l) => JSON.parse(l) as Record<string, unknown>);
  return { logger, lines, records };
}

// A target that records every call with its full argument list.
function spyTarget() {
  const calls: { level: string; args: unknown[] }[] = [];
  const bindings: Record<string, unknown>[] = [];
  const make = (): LogTarget => {
    const at =
      (level: string) =>
      (...args: unknown[]) => {
        calls.push({ level, args });
      };
    return {
      debug: at("debug"),
      info: at("info"),
      warn: at("warn"),
      error: at("error"),
      fatal: at("fatal"),
      child(b: Record<string, unknown>) {
        bindings.push(b);
        return make();
      },
    };
  };
  return { target: make(), calls, bindings };
}

describe("LOG_EVENTS, the closed catalog", () => {
  it("is frozen, unique and dotted lowercase, and no entry contains %", () => {
    expect(Object.isFrozen(LOG_EVENTS)).toBe(true);
    expect(new Set(LOG_EVENTS).size).toBe(LOG_EVENTS.length);
    for (const e of LOG_EVENTS) {
      expect(e, e).toMatch(/^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){1,3}$/);
      expect(e.includes("%"), e).toBe(false);
      expect(e.length, e).toBeLessThanOrEqual(64);
    }
  });

  it("holds every event the design names", () => {
    const named: LogEvent[] = [
      "run.tick.skipped",
      "run.tick.due",
      "run.step.finished",
      "run.step.breached",
      "run.step.failed",
      "run.summary",
      "collect.totals",
      "collect.cluster.read",
      "collect.item.rejected",
      "normalise.totals",
      "canary.lane",
      "graph.finished",
      "rules.totals",
      "investigate.finished",
      "persist.step.failed",
      "persist.finished",
      "telemetry.written",
      "telemetry.unwritten",
      "analytics.step",
      "export.rendered",
      "export.refused",
      "died.found",
      "label.refused",
      "stdout.foreign",
      "console.request",
      "console.download",
      "console.read.failed",
      "obs.scrape",
      "obs.read.failed",
      "obs.push.failed",
      "obs.push.refused",
      "relay.delivered",
      "relay.failed",
      "egress.refused",
      "authority.record.landed",
      "authority.record.refused",
      "authority.fold",
      "log.event.refused",
    ];
    for (const e of named) expect(LOG_EVENTS, e).toContain(e);
  });

  it("isLogEvent admits members only", () => {
    expect(isLogEvent("run.summary")).toBe(true);
    expect(isLogEvent("run.summary ")).toBe(false);
    expect(isLogEvent("tick skipped")).toBe(false);
    expect(isLogEvent("%s")).toBe(false);
    expect(isLogEvent(42)).toBe(false);
    expect(isLogEvent("constructor")).toBe(false);
  });
});

// Every message the product logs today, mapped once to its catalogue member. rewrites each call site to log the member
// instead; until then this table proves the catalogue already covers them all, and after it the walk below finds only
// members. A key here is never required to still exist in the source.
const TODAY: Readonly<Record<string, LogEvent>> = {
  "a POST route declares no intent form": "console.route.unformed",
  "account public access block not read: no S3 Control route on this estate": "collect.s3.account_pab_unread",
  "api call failed": "collect.api.failed",
  "aws collection finished": "collect.totals",
  "baseline artefacts did not parse: this run is a BOOTSTRAP": "baseline.unparsed",
  "baseline selected": "baseline.selected",
  "cached model answer failed its check": "model.cache.stale",
  "cluster preflight": "cluster.preflight",
  "completion refused by the outbound wall": "sink.completion.walled",
  "completion refused upstream": "sink.completion.refused",
  completion: "sink.completion.sent",
  "config warning": "config.warning",
  "console credential ledger did not verify": "ledger.credentials.unverified",
  "console credential ledger read": "ledger.credentials.read",
  "console credential ledger unreadable: git passkeys alone this run": "ledger.credentials.unreadable",
  "console decision ledger did not verify: git policy alone": "ledger.decisions.unverified",
  "console decisions read": "ledger.decisions.read",
  "console decisions unreadable: git policy alone this run": "ledger.decisions.unreadable",
  "console edge read": "console.edge.read",
  "console intent key": "console.intent_key",
  "console listening": "console.listening",
  "console read failed": "console.read.failed",
  "console request crashed": "console.request.crashed",
  "console request refused at identity verification": "console.request.unverified",
  "console request": "console.request",
  "console route failed": "console.route.failed",
  "console/runs/ listing truncated: more requests than one tick will read": "gate.requests.truncated",
  "credential ledger unreadable: file passkeys alone": "gate.credentials.unreadable",
  "dashboard history unreadable: the page's trend starts today": "dashboard.history.unreadable",
  "dashboard history unreadable: the trend restarts from this run": "persist.history.unreadable",
  "dashboard not built: the digest and the record stand without it": "dashboard.unbuilt",
  "dashboard account coverage could not be built": "dashboard.account_reads.unbuilt",
  "dashboard account coverage could not be published": "persist.dashboard.account_reads_failed",
  "dashboard rendered": "dashboard.rendered",
  "dashboard sweep elided a detector hit": "dashboard.sweep.elided",
  "dashboard write failed": "persist.dashboard.failed",
  "dead-man read": "deadman.read",
  "decision not recorded": "console.decision.unrecorded",
  "decision recorded": "console.decision.recorded",
  "decision witness reconciled": "ledger.witness.reconciled",
  "decision witness stream unreadable: the ledger was not reconciled": "ledger.witness.unreadable",
  "diff stage entered": "diff.started",
  diffed: "diff.totals",
  "digest post refused": "sink.digest.refused",
  "digest rendered": "render.digest.built",
  "digest thread posted": "sink.thread.posted",
  "egress probe: direct cross-region connect answered around the proxy": "selfcheck.egress.open",
  "egress probe: direct cross-region connect dropped": "selfcheck.egress.closed",
  "eks-audit query did not complete": "collect.eks_audit.incomplete",
  "eks-audit window narrowed to the hours the scan budget buys": "collect.eks_audit.narrowed",
  "ENI carries a pin-shaped description without the service-managed facts behind it; not pinned":
    "collect.ec2.pin_refused",
  "event loop drained with the command pending": "process.loop.drained",
  "flowlogs query did not complete": "collect.flowlogs.incomplete",
  "flowlogs query scanned past this source's share of flowlogs.max_gb_scanned_per_run: the workgroup's cutoff should match it":
    "collect.flowlogs.over_share",
  "gate could not list run requests": "gate.requests.unlisted",
  "gate could not read the runs prefix": "gate.runs.unreadable",
  "gate listing truncated": "gate.runs.truncated",
  "hub session resolved": "aws.session.hub",
  "k8s collection finished": "collect.cluster.read",
  "ledger head repair failed": "ledger.head.repair_failed",
  "ledger heads read": "ledger.heads.read",
  "ledger record unreadable for the baseline check": "baseline.ledger.unreadable",
  "ledger record write failed": "persist.ledger.failed",
  "model answer did not fit the tier's output ceiling": "model.answer.truncated",
  "model answer stopped by a content filter": "model.answer.filtered",
  "model batch cut in two after a truncated answer": "model.batch.split",
  "model layer not enabled": "model.off",
  "model rung accepted after a rejected one": "model.rung.recovered",
  "model rung refused by the gate": "model.rung.refused",
  "model stage threw; rules-only digest": "model.failed",
  "model stage": "model.finished",
  "never-post gate refused the digest": "render.digest.refused",
  "never-post gate refused the failure layout": "render.failure.refused",
  "no push destination configured: the run is in the state bucket, on the board and in the ledger": "push.unconfigured",
  normalised: "normalise.totals",
  "notification not delivered": "push.notify.undelivered",
  "notification refused by the gate": "push.notify.refused",
  "org.mode disagrees with DescribeOrganization; the planner's resolution is stale": "collect.orgs.mode_stale",
  "own image digest unknown: manifest carries the zero digest": "baseline.image.unknown",
  "pages with no evidence kind": "collect.pages.unkinded",
  "passkey record not recorded": "console.passkey.unrecorded",
  "passkey recorded": "console.passkey.recorded",
  "persist step failed": "persist.step.failed",
  "planned cells for collectors not in this build: no receipt, V-025 reports the gap": "collect.cells.unbuilt",
  "post threw": "persist.post.failed",
  preflight: "selfcheck.preflight",
  "resident API unavailable for the baseline cross-check": "baseline.resident.unavailable",
  "resolved history read from the boards": "baseline.history.read",
  "rules evaluated": "rules.totals",
  "run persisted": "persist.finished",
  "run request not recorded": "console.run_request.unrecorded",
  "run request not taken": "gate.request.untaken",
  "run request unreadable": "gate.request.unreadable",
  "run request verdict not written": "gate.verdict.unwritten",
  "run request verdict unreadable": "gate.verdict.unreadable",
  "run requested": "console.run_request.recorded",
  "run requests refused: the console's signatures did not verify": "gate.requests.unverified",
  "run with no manifest may still be in flight: not reported as stopped": "died.in_flight",
  "run without items not posted: digest.quiet_posts is false": "push.quiet",
  "run.summary": "run.summary",
  "runs stopped after their manifest and before their ledger record: set aside, not a baseline": "died.unledgered",
  "runs stopped before writing a manifest": "died.found",
  "schema rejections by kind and path": "normalise.schema.rejected",
  "scope abandoned at the step deadline": "scope.abandoned",
  "scope planned": "scope.planned",
  "second-wave budget reserved per account": "collect.budget.reserved",
  "secret decision verified, waiting for the value": "console.secret.pending",
  "secret not written": "console.secret.unwritten",
  "secret value not written": "console.secret.value_unwritten",
  "secret value replaced": "console.secret.replaced",
  "self check": "selfcheck.finished",
  "self-check fingerprints are not in this build: preflight and egress probe only": "selfcheck.fingerprints.absent",
  "setup console refused a request from another site": "setup.request.cross_site",
  "setup console request failed": "setup.request.failed",
  "setup console request": "setup.request",
  "sink not assembled: the run posts nothing": "sink.unassembled",
  "sink pins a bot identity other than config slack.team_id/bot_id": "sink.identity.mismatch",
  "sink preflight unavailable": "sink.preflight.unavailable",
  "sink preflight": "sink.preflight",
  "spoke AssumeRole failed": "aws.session.spoke_failed",
  "spoke session assumed": "aws.session.spoke",
  "start marker not written": "gate.marker.unwritten",
  "the schedule the gate read from the fold": "gate.schedule",
  "the gate could not fold the ledger: the release's schedule holds": "gate.schedule.unread",
  "start marker unreadable": "died.marker.unreadable",
  "start markers past the read budget: a run among them inside the active deadline is not reported yet":
    "died.markers.truncated",
  "state object written": "state.object.written",
  "state reads finished; egress set and trail buckets known": "collect.state.read",
  "step budget exceeded": "run.step.breached",
  "step deadline fired with cells in flight": "collect.deadline.in_flight",
  "step degraded": "run.step.degraded",
  "step failed": "run.step.failed",
  "suppression drafted": "suppress.drafted",
  "suppression renewed": "suppress.renewed",
  "tick due": "run.tick.due",
  "tick skipped": "run.tick.skipped",
  "today's run requests could not be counted": "gate.requests.uncounted",
  "unexpected object under console/runs/": "state.key.unexpected",
  "unexpected object under runs-requested/": "state.key.unexpected",
  "unexpected object under runs/": "state.key.unexpected",
  "unhandled error": "process.unhandled",
  "witness stream longer than the read allows": "ledger.witness.truncated",
};

// Three call sites build their message at run time today. Each has its member already; moves them: src/cli/dispatch.ts
// (a WardenError's message) -> "process.failed"; src/config/load.ts (the same) -> "config.invalid";
// src/run/steps/scope.ts (the quorum sentence) -> "policy.quorum.short" and (the chain outcome) -> "chain.unverified".
const DYNAMIC_TODAY: readonly LogEvent[] = [
  "process.failed",
  "config.invalid",
  "policy.quorum.short",
  "chain.unverified",
];

const LEVELS = new Set(["trace", "debug", "info", "warn", "error", "fatal"]);
// A receiver is a logger when its last name ends in "log" (log, clog, ctx.log, deps.log?) or is "logger".
const LOGGER = /(?:^|\.)(?:[a-z]*log|logger)\??$/i;

function sources(dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) {
      if (name !== "__fixtures__" && name !== "node_modules") sources(p, out);
    } else if (p.endsWith(".ts") && !p.endsWith(".test.ts")) out.push(p);
  }
  return out;
}

interface Site {
  where: string;
  literals: string[];
}

function loggerCalls(): Site[] {
  const sites: Site[] = [];
  for (const file of sources(SRC)) {
    const sf = ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.ES2022, true);
    const visit = (n: ts.Node): void => {
      if (ts.isCallExpression(n) && ts.isPropertyAccessExpression(n.expression)) {
        const level = n.expression.name.text;
        const receiver = n.expression.expression.getText(sf).replace(/\s+/g, "");
        if (LEVELS.has(level) && LOGGER.test(receiver)) {
          const literals = n.arguments
            .filter((a) => ts.isStringLiteral(a) || ts.isNoSubstitutionTemplateLiteral(a))
            .map((a) => (a as ts.StringLiteral).text);
          const line = sf.getLineAndCharacterOfPosition(n.getStart()).line + 1;
          sites.push({ where: `${relative(ROOT, file)}:${line}`, literals });
        }
      }
      ts.forEachChild(n, visit);
    };
    visit(sf);
  }
  return sites;
}

describe("the catalog covers every message logged today", () => {
  it("maps every message to a member", () => {
    for (const [message, event] of Object.entries(TODAY)) expect(LOG_EVENTS, message).toContain(event);
    for (const event of DYNAMIC_TODAY) expect(LOG_EVENTS).toContain(event);
  });

  it("finds no logger call whose message is neither a member nor a known message of today", () => {
    const sites = loggerCalls();
    expect(sites.length).toBeGreaterThan(100);
    const strays: string[] = [];
    for (const site of sites) {
      for (const literal of site.literals) {
        if (!isLogEvent(literal) && !(literal in TODAY)) strays.push(`${site.where} ${JSON.stringify(literal)}`);
      }
    }
    expect(strays).toEqual([]);
  });
});

describe("obsLog, the two-argument wrapper", () => {
  it("calls the logger with exactly two arguments: the fields, then the event", () => {
    const { target, calls } = spyTarget();
    const log = obsLog(target);
    log.debug("run.tick.due", { due: true });
    log.info("run.summary", { steps: 12 });
    log.warn("run.step.breached", { wall_ms: 1000 });
    log.error("run.step.failed", { exit_code: 70 });
    log.fatal("process.unhandled", {});
    expect(calls.map((c) => c.level)).toEqual(["debug", "info", "warn", "error", "fatal"]);
    for (const c of calls) expect(c.args).toHaveLength(2);
    expect(calls[1]?.args).toEqual([{ steps: 12 }, "run.summary"]);
    expect(calls[4]?.args).toEqual([{}, "process.unhandled"]);
  });

  it("writes the event as the message through the product logger, with the fields beside it", () => {
    const { logger, records } = capture();
    obsLog(logger).info("run.summary", { run_id: logId("run_id", RUN_ID), steps: 12, ok: true, at: null });
    const [record] = records();
    expect(record).toMatchObject({
      level: "info",
      service: "wardensec",
      msg: "run.summary",
      run_id: RUN_ID,
      steps: 12,
      ok: true,
      at: null,
    });
  });

  it("replaces an event outside the catalog with log.event.refused and keeps none of its text", () => {
    const { target, calls } = spyTarget();
    obsLog(target).warn("bucket %s of %s" as LogEvent, { n: 1 });
    expect(calls[0]?.args).toEqual([{ n: 1, refused_event_len: 15 }, "log.event.refused"]);
  });

  it("runs the runtime fence on fields before pino sees them", () => {
    const { target, calls } = spyTarget();
    const smuggled = { note: "a sentence with spaces", err: new Error("boom"), level: "fatal" } as unknown as Record<
      string,
      never
    >;
    obsLog(target).info("run.summary", smuggled);
    expect(calls[0]?.args).toEqual([{ note: { refused: "string", len: 22 }, refused_fields: 2 }, "run.summary"]);
  });

  it("binds a child through the same fence", () => {
    const { target, calls, bindings } = spyTarget();
    const child = obsLog(target).child({ run_id: logId("run_id", RUN_ID), step: "collect_aws" });
    child.info("collect.totals", { receipts: 3 });
    expect(bindings).toEqual([{ run_id: RUN_ID, step: "collect_aws" }]);
    expect(calls[0]?.args).toEqual([{ receipts: 3 }, "collect.totals"]);
  });

  it("never throws, whatever the target does", () => {
    const thrower: LogTarget = {
      debug: () => {
        throw new Error("x");
      },
      info: () => {
        throw new Error("x");
      },
      warn: () => {
        throw new Error("x");
      },
      error: () => {
        throw new Error("x");
      },
      fatal: () => {
        throw new Error("x");
      },
      child: () => thrower,
    };
    expect(() => obsLog(thrower).info("run.summary", {})).not.toThrow();
  });
});

describe("the product logger never interpolates", () => {
  it("drops every argument after the message, so a format directive is printed as written", () => {
    const { logger, records } = capture();
    logger.info({ a: 1 }, "left %s right %d", "INJECTED", 7);
    // pino's types refuse this call; a caller that casts its way past them still gets no interpolation.
    (logger.info as (this: unknown, ...args: unknown[]) => void).call(logger, "only %s %o", "INJECTED");
    logger.info({ b: 2 }, "%j", { c: 3 });
    const out = records();
    expect(out[0]?.msg).toBe("left %s right %d");
    expect(out[1]?.msg).toBe("only %s %o");
    expect(out[2]?.msg).toBe("%j");
    expect(JSON.stringify(out)).not.toContain("INJECTED");
  });
});

describe("sanitiseFields, the runtime fence", () => {
  it("keeps the admitted shapes as they are", () => {
    const fields = {
      n: 3,
      f: 1.5,
      ok: false,
      none: null,
      word: "collect_aws",
      id: "f/9Qa2Ttz7Ab",
      at: "2026-10-03T12:00:00.000Z",
      list: [1, 2, "ok"],
      nested: { counts: { a_b: 1 } },
    };
    expect(sanitiseFields(fields)).toEqual(fields);
  });

  it("refuses free text, long strings and control characters, keeping only the length", () => {
    const long = "a".repeat(STRING_MAX + 1);
    const out = sanitiseFields({ a: "two words", b: long, c: "x\ny", d: "", e: "‮abc" });
    expect(out).toEqual({
      a: { refused: "string", len: 9 },
      b: { refused: "string", len: STRING_MAX + 1 },
      c: { refused: "string", len: 3 },
      d: { refused: "string", len: 0 },
      e: { refused: "string", len: 4 },
    });
  });

  it("drops keys that are reserved, named err, or not snake case, and counts them", () => {
    const out = sanitiseFields({
      ok: 1,
      err: 2,
      level: 3,
      time: 4,
      msg: 5,
      service: 6,
      refused_fields: 7,
      "Bad Key": 8,
      "arn:aws:s3:::bucket": 9,
      nested: { err: 1, fine: 2 },
    });
    expect(out).toEqual({ ok: 1, nested: { fine: 2 }, refused_fields: 9 });
  });

  it("refuses errors, dates, class instances, functions, symbols and bigints by kind", () => {
    const out = sanitiseFields({
      e: new Error("hostile-bucket-name"),
      d: new Date(0),
      m: new Map(),
      fn: () => 1,
      s: Symbol("x"),
      b: 10n,
    });
    expect(out).toEqual({
      e: { refused: "error" },
      d: { refused: "object" },
      m: { refused: "object" },
      fn: { refused: "function" },
      s: { refused: "symbol" },
      b: { refused: "bigint" },
    });
    expect(JSON.stringify(out)).not.toContain("hostile");
  });

  it("writes non-finite numbers as null and leaves undefined out", () => {
    expect(sanitiseFields({ a: Number.NaN, b: Number.POSITIVE_INFINITY, c: undefined, d: 0 })).toEqual({
      a: null,
      b: null,
      d: 0,
    });
  });

  it("bounds depth and array length, and says how many items it dropped", () => {
    let deep: Record<string, unknown> = { leaf: 1 };
    for (let i = 0; i < FIELD_DEPTH_MAX + 2; i += 1) deep = { d: deep };
    const out = sanitiseFields({ deep, list: Array.from({ length: ARRAY_MAX + 5 }, (_, i) => i) });
    expect(JSON.stringify(out)).toContain('{"refused":"depth"}');
    const list = out.list as unknown[];
    expect(list).toHaveLength(ARRAY_MAX + 1);
    expect(list[ARRAY_MAX]).toEqual({ dropped: 5 });
  });

  it("bounds the keys of a record, and counts what it dropped", () => {
    const wide = Object.fromEntries(Array.from({ length: KEYS_MAX + 7 }, (_, i) => [`k${i}`, 1]));
    const out = sanitiseFields({ wide });
    expect(Object.keys(out.wide as object)).toHaveLength(KEYS_MAX);
    expect(out.refused_fields).toBe(7);
  });

  it("survives a cycle", () => {
    const a: Record<string, unknown> = { n: 1 };
    a.self = a;
    expect(() => JSON.stringify(sanitiseFields(a))).not.toThrow();
  });
});

describe("logId and isoTime", () => {
  it("admit a value that passes its own pattern and give null otherwise", () => {
    expect(logId("run_id", RUN_ID)).toBe(RUN_ID);
    expect(logId("run_id", "01J9Q3ZK2M7HX8ABCDEFGHJKMI")).toBeNull();
    expect(logId("account_id", "123456789012")).toBe("123456789012");
    expect(logId("account_id", "12345678901")).toBeNull();
    expect(logId("region", "eu-west-2")).toBe("eu-west-2");
    expect(logId("region", "eu west 2")).toBeNull();
    expect(logId("finding_id", "f/9Qa2Ttz7Ab")).toBe("f/9Qa2Ttz7Ab");
    expect(logId("rule_id", "V-025")).toBe("V-025");
    expect(logId("rule_id", "V-25")).toBeNull();
    expect(logId("trace_id", "4bf92f3577b34da6a3ce929d0e0e4736")).toBe("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(logId("trace_id", "0".repeat(32))).toBeNull();
    expect(logId("span_id", "00f067aa0ba902b7")).toBe("00f067aa0ba902b7");
    expect(logId("span_id", "0".repeat(16))).toBeNull();
    expect(logId("keyed_hash", "0123456789abcdef0123456789abcdef")).toBe("0123456789abcdef0123456789abcdef");
    expect(logId("keyed_hash", "0123456789ABCDEF0123456789abcdef")).toBeNull();
  });

  it("isoTime writes a UTC timestamp, and null for an invalid date", () => {
    expect(isoTime(Date.UTC(2026, 9, 3, 12))).toBe("2026-10-03T12:00:00.000Z");
    expect(isoTime(new Date(Number.NaN))).toBeNull();
  });
});

describe("obsLine, the dependency-free writer for the independent bundles", () => {
  function lineCapture(level?: "debug" | "info" | "warn" | "error") {
    const out: string[] = [];
    const line = obsLine({
      component: "notary",
      write: (s) => out.push(s),
      now: () => Date.UTC(2026, 9, 3, 12),
      ...(level === undefined ? {} : { level }),
    });
    return { line, out };
  }

  it("writes one JSON line per call: level, time, service, component, fields, then the event", () => {
    const { line, out } = lineCapture();
    line.info("authority.record.landed", { seq: 41, kind: "policy_change" });
    expect(out).toHaveLength(1);
    expect(out[0]?.endsWith("\n")).toBe(true);
    expect(out[0]?.indexOf("\n")).toBe((out[0]?.length ?? 0) - 1);
    expect(out[0]).toBe(
      '{"level":"info","time":"2026-10-03T12:00:00.000Z","service":"wardensec","component":"notary","seq":41,"kind":"policy_change","msg":"authority.record.landed"}\n',
    );
  });

  it("applies the same fence: free text and refused keys never reach the line", () => {
    const { line, out } = lineCapture();
    const smuggled = { note: "s3://hostile bucket", msg: "spoof", component: "gate" } as unknown as Record<
      string,
      never
    >;
    line.warn("authority.record.refused", smuggled);
    const record = JSON.parse(out[0] ?? "{}") as Record<string, unknown>;
    expect(record).toEqual({
      level: "warn",
      time: "2026-10-03T12:00:00.000Z",
      service: "wardensec",
      component: "notary",
      note: { refused: "string", len: 19 },
      refused_fields: 2,
      msg: "authority.record.refused",
    });
    expect(out[0]).not.toContain("hostile");
  });

  it("refuses an event outside the catalog", () => {
    const { line, out } = lineCapture();
    line.error("record %s landed" as LogEvent, {});
    expect(JSON.parse(out[0] ?? "{}")).toMatchObject({ msg: "log.event.refused", refused_event_len: 16 });
  });

  it("drops lines below its level, at info unless told otherwise", () => {
    const quiet = lineCapture();
    quiet.line.debug("authority.fold", { seq: 1 });
    expect(quiet.out).toHaveLength(0);
    const loud = lineCapture("debug");
    loud.line.debug("authority.fold", { seq: 1 });
    expect(loud.out).toHaveLength(1);
    const errorsOnly = lineCapture("error");
    errorsOnly.line.warn("authority.fold", { seq: 1 });
    errorsOnly.line.error("authority.fold", { seq: 1 });
    expect(errorsOnly.out).toHaveLength(1);
  });

  it("never throws, even when the writer does", () => {
    const line = obsLine({
      component: "gate",
      write: () => {
        throw new Error("closed");
      },
    });
    expect(() => line.info("authority.fold", { seq: 1 })).not.toThrow();
  });

  it("writes to stdout by default", () => {
    const write = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
    obsLine({ component: "witness" }).info("authority.fold", { seq: 2 });
    expect(write).toHaveBeenCalledTimes(1);
    expect(String(write.mock.calls[0]?.[0])).toContain('"msg":"authority.fold"');
  });
});

describe("events, fields and line have no dependency", () => {
  // At run time they import nothing but each other. fields.ts names the two pod-only shapes, Untrusted and ErrorInfo,
  // as types only; a type-only import is erased, so the bundles still carry none of it.
  const TYPE_ONLY: ReadonlySet<string> = new Set(["./errors.js", "./untrusted.js"]);
  it("import nothing but each other", () => {
    for (const name of ["events.ts", "fields.ts", "line.ts"]) {
      const text = readFileSync(join(SRC, "obs", name), "utf8");
      const sf = ts.createSourceFile(name, text, ts.ScriptTarget.ES2022, true);
      const specifiers: string[] = [];
      sf.forEachChild((n) => {
        if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier !== undefined) {
          const spec = (n.moduleSpecifier as ts.StringLiteral).text;
          const typeOnly = ts.isImportDeclaration(n)
            ? n.importClause?.isTypeOnly === true
            : (n as ts.ExportDeclaration).isTypeOnly;
          if (name === "fields.ts" && typeOnly && TYPE_ONLY.has(spec)) return;
          specifiers.push(spec);
        }
      });
      for (const s of specifiers) expect(["./events.js", "./fields.js"], `${name} imports ${s}`).toContain(s);
      expect(text, name).not.toMatch(/\brequire\(|\bimport\(/);
    }
  });
});

// Type tests. tsc -p tsconfig.test.json fails if a refused shape becomes admitted (an unused @ts-expect-error) or an
// admitted shape becomes refused.
describe("LogFields at the type level", () => {
  it("admits numbers, booleans, null, ids, literals and closed unions, nested", () => {
    const { target } = spyTarget();
    const log = obsLog(target);
    const step = "collect_aws" as "collect_aws" | "collect_k8s";
    const run = logId("run_id", RUN_ID);
    const counts: Readonly<Record<"ok" | "failed", number>> = { ok: 1, failed: 0 };
    log.info("run.step.finished", {
      step,
      run_id: run,
      at: isoTime(0),
      n: 1,
      ok: true,
      none: null,
      outcome: "ok",
      counts,
      list: [1, 2, 3],
      nested: { deeper: { n: 2 } },
    });
    obsLine({ component: "verifier", write: () => undefined }).info("authority.fold", { seq: 1, kind: "a" });
  });

  it("refuses a raw string, an Error, unknown, any, a Date, and a field named err", () => {
    const { target } = spyTarget();
    const log = obsLog(target);
    const raw: string = "estate text";
    const e = new Error("x");
    const u = JSON.parse("1") as unknown;
    // biome-ignore lint/suspicious/noExplicitAny: the type test needs a value typed any
    const a: any = 1;
    // biome-ignore lint/complexity/noBannedTypes: the type test needs a value typed as the empty-object type
    const wide: {} = 1;
    // @ts-expect-error a raw string is not a log field
    log.info("run.summary", { raw });
    // @ts-expect-error a raw string nested in a record is not a log field
    log.info("run.summary", { nested: { raw } });
    // @ts-expect-error a raw string in an array is not a log field
    log.info("run.summary", { list: [raw] });
    // @ts-expect-error a string-or-number union still carries a raw string
    log.info("run.summary", { either: raw as string | number });
    // @ts-expect-error an Error is not a log field
    log.error("run.step.failed", { cause: e });
    // @ts-expect-error unknown is not a log field
    log.warn("run.summary", { u });
    // @ts-expect-error any is not a log field
    log.warn("run.summary", { a });
    // @ts-expect-error the empty-object type admits strings, so it is not a log field
    log.warn("run.summary", { wide });
    // @ts-expect-error a Date is not a log field; use isoTime
    log.info("run.summary", { at: new Date() });
    // @ts-expect-error no field is named err
    log.error("run.step.failed", { err: 1 });
    // @ts-expect-error the message is a catalogue member, not free text
    log.info("tick skipped", {});
    // @ts-expect-error the fields argument is required
    log.info("run.summary");
    // @ts-expect-error a template string with an open hole is a raw string
    log.info("run.summary", { t: `bucket-${raw}` as `bucket-${string}` });
    // @ts-expect-error a function is not a log field
    log.info("run.summary", { fn: () => 1 });
    // A record whose keys are open, or an object that names no field, would carry estate text in its keys or behind
    // its type: an IAM user name as a key, a bucket name inside an `object`.
    const byUser: Record<string, number> = { alice: 1 };
    const byIndex: Record<number, number> = { 1: 1 };
    const byPrefix: Record<`user_${string}`, number> = { user_a: 1 };
    const opaque: object = { bucket: 1 };
    // biome-ignore lint/complexity/noBannedTypes: the type test needs the empty-object type as a nested shape
    const nothing: { inner: {} } = { inner: {} };
    // @ts-expect-error open string keys are refused
    log.info("run.summary", { byUser });
    // @ts-expect-error open number keys are refused
    log.info("run.summary", { byIndex });
    // @ts-expect-error a template key with an open hole is refused
    log.info("run.summary", { byPrefix });
    // @ts-expect-error the object keyword names no field
    log.info("run.summary", { opaque });
    // @ts-expect-error an empty object type names no field
    log.info("run.summary", { nothing });
    // @ts-expect-error the bundles refuse open keys too
    obsLine({ component: "notary", write: () => undefined }).info("authority.record.refused", { byUser });
    // @ts-expect-error the bundles refuse the object keyword too
    obsLine({ component: "notary", write: () => undefined }).info("authority.record.refused", { opaque });
    // Closed keys stay admitted.
    const byMode: Readonly<Record<"aws" | "resident", number>> = { aws: 1, resident: 0 };
    log.info("scope.planned", { byMode });
    // @ts-expect-error a bigint is not a log field
    log.info("run.summary", { b: 1n });
    const line = obsLine({ component: "gate", write: () => undefined });
    // @ts-expect-error the bundles log no raw string either
    line.info("authority.fold", { raw });
    // @ts-expect-error a level field would spoof the line's own level
    line.info("authority.fold", { level: "error" });
    expect(true).toBe(true);
  });

  it("names the type a caller can declare", () => {
    const fields = { n: 1, outcome: "ok" } as const;
    const checked: LogFields<typeof fields> = fields;
    expect(checked.n).toBe(1);
  });
});
