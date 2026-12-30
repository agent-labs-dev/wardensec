import { canon } from "../../authority/kernel/canon.js";
import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { ulid } from "../../model/ulid.js";
import { escHtml } from "../../render/html-escape.js";
import { isPreconditionFailed, isStateError } from "../../state/errors.js";
import {
  LISTENER_CLIENT_STATEMENT,
  LISTENER_POLICIES,
  LISTENER_POLICY_ACTION,
  listenerConfig,
  listenerKind,
  UNMANAGED_LISTENER_TAG,
} from "../../verifier/actions/table.js";
import { parseStored, readPlanRequest } from "../../verifier/parse.js";
import { draftPostForm } from "../authority/draft-form.js";
import { formValue, redirect } from "../http.js";
import { readCauseOf } from "../model/read-model.js";
import { LISTENER_POLICY_ROUTE } from "../route-registry.js";
import type { ConsoleResponse, RequestContext, Route } from "../types.js";
import { readFailures } from "../words/read-failures.js";

export const LISTENER_POLICY_PATH = LISTENER_POLICY_ROUTE.path;
export const LISTENER_POLICY_REQUEST = "/defend/listener-policy/request";
const reason = {
  target:
    "Enter the ARN of an Application HTTPS or Network TLS listener. Change a pass-through endpoint at its TLS terminator.",
  tested:
    "Test every client class against both policies on an equivalent listener, including certificate validation and key exchange.",
  fields: "Enter distinct policies supported by the listener type and list each tested client protocol and cipher.",
} as const;

/** What a finding's link fills in. A person still reads both fields, tests the clients and signs the plan. */
export interface ListenerPrefill {
  readonly listener: string;
  readonly current: string;
}

const isPolicy = (name: string): boolean =>
  name.startsWith("ELBSecurityPolicy-") && /^[A-Za-z0-9_-]{1,128}$/.test(name);

/**
 * The form's address for one listener. A saved report names its listener by a keyed reference, not an ARN, so either
 * field may be missing; null when neither is a value the form accepts.
 */
export function listenerPolicyHref(arn: string, current: string | null = null): string | null {
  const q = new URLSearchParams();
  if (listenerKind(arn) !== undefined) q.set("listener", arn);
  if (current !== null && isPolicy(current)) q.set("current", current);
  if (q.size === 0) return null;
  return `${LISTENER_POLICY_PATH}?${q.toString()}`;
}

/** The address's own words, kept only when each is a value the form accepts. */
export function listenerPrefill(query: URLSearchParams): ListenerPrefill {
  const arn = query.get("listener") ?? "";
  const current = query.get("current") ?? "";
  const known = arn.length <= 256 && listenerKind(arn) !== undefined;
  return { listener: known ? arn : "", current: isPolicy(current) ? current : "" };
}

export function listenerPolicyForm(intent: string, from: ListenerPrefill = { listener: "", current: "" }): string {
  const kind = listenerKind(from.listener);
  const options =
    kind === undefined
      ? [...new Set([...LISTENER_POLICIES.application, ...LISTENER_POLICIES.network])]
      : LISTENER_POLICIES[kind].filter((p) => p !== from.current);
  const value = (v: string): string => (v === "" ? "" : ` value="${escHtml(v)}"`);
  const lead =
    from.listener !== ""
      ? "Filled in from the finding. Check both before you continue."
      : from.current !== ""
        ? "The current policy is filled in. Copy the listener ARN from AWS."
        : "Copy the listener ARN and its current policy from AWS.";
  return `<h1>${LISTENER_POLICY_ROUTE.name}</h1>
<p>${lead}</p>
<ul><li>If nothing else manages this listener, add the tag <code>${UNMANAGED_LISTENER_TAG}=unmanaged</code> to it.</li><li>If a template or controller manages it, change the policy there instead.</li></ul>
${draftPostForm(
  LISTENER_POLICY_REQUEST,
  `<input type="hidden" name="intent" value="${escHtml(intent)}">
<label for="listener">Listener ARN</label><input type="text" id="listener" name="listener" maxlength="256"${value(from.listener)} required>
<label for="current">Current policy</label><input type="text" id="current" name="current" maxlength="128"${value(from.current)} required>
<label for="policy">Proposed policy</label><select id="policy" name="policy" required>
<option value="">Choose a policy</option>${options.map((p) => `<option>${escHtml(p)}</option>`).join("")}</select>
<label for="clients">Tested client profiles, one protocol/cipher pair per line</label>
<textarea id="clients" name="clients" maxlength="1536" placeholder="TLSv1.3/TLS_AES_256_GCM_SHA384" required></textarea>
<label><input type="checkbox" name="tested" value="yes" required> I tested every client class against both policies, including certificate validation and key exchange.</label>
<p>Defend checks the setting and HTTP or TCP target health. Watch reports negotiated key exchange only when it has handshake evidence.</p>
<button type="submit">Request a signed plan</button>`,
  "policy-form",
)}`;
}

export function listenerPolicyRequest(
  form: URLSearchParams | null,
  instance_id: string,
  actor_sub: string,
  now: number,
) {
  const arn = formValue(form, "listener", 256) ?? "";
  if (listenerKind(arn) === undefined) return { ok: false, reason: reason.target } as const;
  if (formValue(form, "tested", 3) !== "yes") return { ok: false, reason: reason.tested } as const;
  const [, , , region = "", account = ""] = arn.split(":");
  const target = {
    cloud: "aws",
    type: "elbv2.listener",
    arn,
    account,
    region,
    tls_before: formValue(form, "current", 128) ?? "",
    tls_policy: formValue(form, "policy", 128) ?? "",
    tls_clients: (formValue(form, "clients", 1536) ?? "")
      .split(/\r?\n/)
      .map((row) => row.trim())
      .filter(Boolean),
  };
  if (listenerConfig(target) === null) return { ok: false, reason: reason.fields } as const;
  const text = canon({
    v: 1,
    kind: "defend.plan",
    instance_id,
    actor_sub,
    created: formatUtcSeconds(Math.floor(now / 1000) * 1000),
    intent: "apply",
    items: [{ action: LISTENER_POLICY_ACTION, target, time_box_s: 3600 }],
    evidence: {
      kind: "keeper_statement",
      statement: LISTENER_CLIENT_STATEMENT,
    },
  });
  return parseStored(text, readPlanRequest, "request").ok
    ? ({ ok: true, text } as const)
    : ({ ok: false, reason: reason.fields } as const);
}

const FORM = "defend:listener-policy";
const PATH = /^\/defend\/listener-policy$/;

export function listenerPolicyRoutes(
  gate: (ctx: RequestContext) => Promise<{ state: FoldState } | ConsoleResponse>,
  locked: (ctx: RequestContext, state: FoldState) => ConsoleResponse | null,
  page: (
    ctx: RequestContext,
    status: number,
    title: string,
    body: string,
    active: typeof LISTENER_POLICY_ROUTE.key,
  ) => ConsoleResponse,
  message: (ctx: RequestContext, status: number, title: string, text: string) => ConsoleResponse,
  key: (ctx: RequestContext, id: string) => string,
): readonly Route[] {
  const route = { pattern: PATH, template: LISTENER_POLICY_PATH, role: "keeper" } as const;
  return [
    {
      ...route,
      method: "GET",
      async handle(ctx) {
        const keeper = await gate(ctx);
        if (!("state" in keeper)) return keeper;
        return (
          locked(ctx, keeper.state) ??
          page(
            ctx,
            200,
            LISTENER_POLICY_ROUTE.name,
            listenerPolicyForm(
              ctx.deps.intents.issue(ctx.identity.key, FORM, ctx.now.getTime()),
              listenerPrefill(ctx.req.query),
            ),
            LISTENER_POLICY_ROUTE.key,
          )
        );
      },
    },
    {
      ...route,
      method: "POST",
      pattern: /^\/defend\/listener-policy\/request$/,
      template: LISTENER_POLICY_REQUEST,
      form: () => FORM,
      async handle(ctx) {
        const keeper = await gate(ctx);
        if (!("state" in keeper)) return keeper;
        const refusal = locked(ctx, keeper.state);
        if (refusal !== null) return refusal;
        const now = ctx.now.getTime();
        const request = listenerPolicyRequest(ctx.req.form, ctx.deps.config.config.instance_id, ctx.identity.key, now);
        if (!request.ok) return message(ctx, 422, "Listener policy plan refused", request.reason);
        const id = ulid(now);
        try {
          await ctx.deps.store.state.putBytesConditional(
            key(ctx, id),
            Buffer.from(request.text, "utf8"),
            "application/json",
            { ifNoneMatch: true },
          );
        } catch (error) {
          const failure = isStateError(error, "STATE_WRITE_FAILED") ? error.cause : error;
          const conflict =
            isPreconditionFailed(failure) ||
            isStateError(error, "STATE_PRECONDITION_FAILED") ||
            isStateError(error, "STATE_OVERWRITE_REFUSED");
          const cause = conflict
            ? "write conflict"
            : readCauseOf(failure) === "denied"
              ? "write denied"
              : "write refused";
          return message(ctx, 503, "Plan request could not be saved", readFailures.listener(cause).trim());
        }
        return redirect(`/defend/p/${id}`);
      },
    },
  ];
}
