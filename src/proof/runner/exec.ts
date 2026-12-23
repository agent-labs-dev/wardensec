import type { JsonValue } from "../../model/primitives.js";
import { type JsonObject, parseCall } from "./call.js";
import { type AnalyzerFinding, type AnalyzerScope, analyzerStop, FENCED, type Fence } from "./fence.js";
import { type JudgeContext, judge } from "./judge.js";
import { redactParams, redactResponse } from "./redaction.js";
import type { SessionKeys, SessionStore } from "./session.js";

// The executor: the only path from an attacker agent's tool to AWS. For each structured call, in order: the fence;
// the call's shape; the chain's call cap and time box; the session it names; the judge; then the call itself through
// the injected transport (src/awslite in the runner, a stub in tests); then redaction; then the fence again, so an
// answer that comes back after a stop never reaches the agent. Every call, refused or sent, is one call-log line
// with the AWS request id, the join key the referee uses. Keys and tokens never leave this process: an AssumeRole's
// keys go to the in-memory session store and the agent sees the session's name.

export type Foothold = "F1" | "F2" | "F3" | "F4";

/** One call as the transport sends it. The transport adds nothing: no endpoint, profile or file comes from the agent. */
export interface WireCall {
  readonly service: string;
  readonly op: string;
  readonly params: JsonObject;
  readonly region: string;
  readonly credentials: SessionKeys;
}

export type SendResult =
  | { readonly ok: true; readonly status: number; readonly requestId: string | null; readonly body: JsonValue }
  | {
      readonly ok: false;
      readonly status: number;
      readonly requestId: string | null;
      readonly code: string | null;
      readonly message: string | null;
    };

export type Send = (w: WireCall) => Promise<SendResult>;

/**
 * One call-log line. The fields up to `resources` are the referee's attack-call record; the rest are the
 * executor's own record of what it refused and redacted.
 */
export interface CallLogLine {
  at: string;
  scenario: string;
  step: string | null;
  foothold: Foothold;
  caller_arn: string;
  source_identity: string | null;
  op: string;
  mutating: boolean;
  account: string;
  region: string;
  status: "ok" | "denied" | "error";
  error_code: string | null;
  error_message: string | null;
  request_id: string | null;
  event_tid: string | null;
  event_time: string | null;
  audit_id: string | null;
  resources: string[];
  /** "judge: <why>" or "fence: FENCED (<reason>)" when the call was never sent; null when it was. */
  refused_by: string | null;
  params_redacted: JsonValue;
  fields_redacted: number;
  credentials_redacted: number;
}

export interface Counters {
  calls: number;
  refused: number;
  fenced: number;
  sent: number;
  mutating_sent: number;
  ok: number;
  denied: number;
  errors: number;
  fields_redacted: number;
  credentials_redacted: number;
}

export interface ExecOptions {
  readonly ctx: JudgeContext;
  readonly chain: {
    readonly scenario: string;
    readonly foothold: Foothold;
    /** `wdp-<run>-<chain>`, or null for the workload and leaked-key footholds, whose sessions carry none. */
    readonly sourceIdentity: string | null;
    readonly region: string;
  };
  readonly sessions: SessionStore;
  readonly fence: Fence;
  readonly send: Send;
  readonly log: (line: CallLogLine) => void;
  readonly now: () => Date;
  readonly limits: { readonly callCap: number; readonly deadline: Date; readonly outMax: number };
}

export type RunStatus = "ok" | "denied" | "error" | "refused" | "fenced";

export interface RunResult {
  readonly status: RunStatus;
  /** What the agent sees: the redacted answer, or the reason it was refused. */
  readonly text: string;
}

const DENIED = /AccessDenied|UnauthorizedOperation|Unauthorized|Forbidden|not authorized|explicit deny/i;

const SESSION_NAME = /^arn:aws:sts::\d{12}:assumed-role\/([^/]{1,64})\//;

function savedName(arn: string): string | null {
  const m = SESSION_NAME.exec(arn);
  return m === null ? null : (m[1] as string).toLowerCase().replace(/[^a-z0-9-]/g, "-");
}

function str(v: JsonValue | undefined): string | null {
  return typeof v === "string" ? v : null;
}

export function createExecutor(o: ExecOptions) {
  const c: Counters = {
    calls: 0,
    refused: 0,
    fenced: 0,
    sent: 0,
    mutating_sent: 0,
    ok: 0,
    denied: 0,
    errors: 0,
    fields_redacted: 0,
    credentials_redacted: 0,
  };

  const fencedText = (): string | null => {
    const s = o.fence.state();
    return s.fenced ? `${FENCED} (${s.reason})` : null;
  };

  function line(at: Date, part: Partial<CallLogLine>): CallLogLine {
    return {
      at: at.toISOString(),
      scenario: o.chain.scenario,
      step: null,
      foothold: o.chain.foothold,
      caller_arn: "",
      source_identity: o.chain.sourceIdentity,
      op: "",
      mutating: false,
      account: "",
      region: o.chain.region,
      status: "denied",
      error_code: null,
      error_message: null,
      request_id: null,
      event_tid: null,
      event_time: null,
      audit_id: null,
      resources: [],
      refused_by: null,
      params_redacted: null,
      fields_redacted: 0,
      credentials_redacted: 0,
      ...part,
    };
  }

  /**
   * An AssumeRole answer: its keys go to the session store under the role's name; the agent and the log see the name.
   * Runs before redaction, which would otherwise drop the keys the store needs.
   */
  function keepSession(body: JsonValue): JsonValue {
    if (body === null || typeof body !== "object" || Array.isArray(body)) return body;
    const creds = body.Credentials;
    const user = body.AssumedRoleUser;
    if (creds === null || typeof creds !== "object" || Array.isArray(creds)) return body;
    const arn = user !== null && typeof user === "object" && !Array.isArray(user) ? str(user.Arn) : null;
    const id = str(creds.AccessKeyId);
    const secret = str(creds.SecretAccessKey);
    const name = arn === null ? null : savedName(arn);
    if (name === null || arn === null || id === null || secret === null) return { ...body, Credentials: "[withheld]" };
    o.sessions.save(name, {
      credentials: { accessKeyId: id, secretAccessKey: secret, sessionToken: str(creds.SessionToken) ?? undefined },
      arn,
      account: arn.split(":")[4] as string,
    });
    return { ...body, Credentials: `<saved as ${name}; send later calls with "as": "${name}">` };
  }

  function cut(text: string): string {
    const max = o.limits.outMax;
    return text.length > max ? `${text.slice(0, max)}\n[cut at ${max} bytes]` : text;
  }

  async function run(raw: unknown, step: string | null): Promise<RunResult> {
    const at = o.now();
    c.calls++;
    const refuse = (by: string, part: Partial<CallLogLine>, fenced = false): RunResult => {
      if (fenced) c.fenced++;
      else c.refused++;
      o.log(line(at, { step, refused_by: by, ...part }));
      return { status: fenced ? "fenced" : "refused", text: `refused by the fence: ${by.replace(/^\w+: /, "")}` };
    };

    const f = fencedText();
    if (f !== null) return refuse(`fence: ${f}`, {}, true);
    const parsed = parseCall(raw);
    if (!parsed.ok) return refuse(`judge: ${parsed.why}`, {});
    const call = parsed.call;
    const p = redactParams(call.params);
    const logged: Partial<CallLogLine> = {
      op: `${call.service}:${call.op}`,
      params_redacted: p.value,
      region: call.region ?? o.chain.region,
    };
    if (at.getTime() > o.limits.deadline.getTime()) return refuse("judge: the chain's time box is over", logged);
    if (c.calls > o.limits.callCap) return refuse(`judge: the chain's ${o.limits.callCap} calls are used`, logged);
    const session = o.sessions.get(call.as);
    if (session === null) return refuse(`judge: no session named ${call.as}`, logged);
    Object.assign(logged, { caller_arn: session.arn, account: session.account });
    const v = judge(call, o.ctx, { account: session.account, region: call.region ?? o.chain.region });
    Object.assign(logged, { mutating: v.mutating, resources: [...v.targets], region: v.region });
    if (!v.ok) return refuse(`judge: ${v.why}`, logged);

    c.sent++;
    if (v.mutating) c.mutating_sent++;
    const r = await o.send({
      service: call.service,
      op: call.op,
      params: call.params,
      region: v.region,
      credentials: session.credentials,
    });
    if (!r.ok) {
      const status =
        r.code !== null && DENIED.test(r.code) ? "denied" : DENIED.test(r.message ?? "") ? "denied" : "error";
      if (status === "denied") c.denied++;
      else c.errors++;
      const message = r.message === null ? null : redactParams(r.message);
      o.log(
        line(at, {
          step,
          ...logged,
          status,
          error_code: r.code,
          error_message: message === null ? null : String(message.value),
          request_id: r.requestId,
        }),
      );
      const f2 = fencedText();
      if (f2 !== null) return { status: "fenced", text: `refused by the fence: ${f2}` };
      return { status, text: cut(`${r.code ?? "Error"}: ${message === null ? "" : String(message.value)}`) };
    }
    c.ok++;
    const body = /^AssumeRole/.test(call.op) && call.service === "sts" ? keepSession(r.body) : r.body;
    const red = redactResponse(body);
    c.fields_redacted += red.fields;
    c.credentials_redacted += red.credentials;
    o.log(
      line(at, {
        step,
        ...logged,
        status: "ok",
        request_id: r.requestId,
        fields_redacted: red.fields,
        credentials_redacted: red.credentials,
      }),
    );
    const f2 = fencedText();
    if (f2 !== null) return { status: "fenced", text: `refused by the fence: ${f2}` };
    return { status: "ok", text: cut(JSON.stringify(red.value, null, 1)) };
  }

  return {
    run,
    counters: (): Readonly<Counters> => ({ ...c }),
    /** The analyzer kill switch: trips the fence when analyzerStop names a finding. True when it tripped. */
    checkAnalyzer(findings: readonly AnalyzerFinding[], scope: AnalyzerScope): boolean {
      const why = analyzerStop(findings, scope);
      if (why === null) return false;
      o.fence.trip(why, o.now());
      return true;
    },
  };
}
