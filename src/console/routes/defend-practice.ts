import { createHash, randomBytes } from "node:crypto";
import { canon } from "../../authority/kernel/canon.js";
import { escHtml } from "../../render/escape.js";
import { displayCause } from "../display-reads.js";
import { formValue } from "../http.js";
import { DEFEND_INTENT_TTL_MS } from "../intent.js";
import { ledgerUnread, page, readFold } from "../pages/ledger.js";
import { verifyKeeper } from "../plan/sign.js";
import { signingKeysOf } from "../signing-keys.js";
import type { RequestContext, Route } from "../types.js";

const PATH = "/defend/test-run";
const RETURN = `${PATH}/decide`;
const DOMAIN = "warden.defend.test-run.v1";
const receipt = Buffer.from("Passkey test run completed.\n");
const hash = (text: string) => createHash("sha256").update(text).digest("hex");
const formFor = (body: string) => `${DOMAIN}:${hash(body)}`;
const bodyOf = (install: string, keeper: string, nonce: string) => canon([DOMAIN, install, keeper, nonce]);

async function practiceKeeper(ctx: RequestContext) {
  if (ctx.role !== "keeper") return null;
  const state = await readFold(ctx);
  if (state?.status !== "folded" || state.degraded !== null || state.install === null) return null;
  const keeper = ctx.deps.authority?.keeperOf(ctx.identity, state);
  if (!keeper) return null;
  const signedBefore = state.decisions.some((d) => d.author === keeper);
  return { keeper, install: state.install.instance_id, generation: state.install.generation, signedBefore };
}

function receiptKey(ctx: RequestContext, who: NonNullable<Awaited<ReturnType<typeof practiceKeeper>>>): string {
  // The dot prefix sorts before the run request listing’s ULID cursor.
  return `${ctx.deps.store.state.prefix}/console/runs/.test-run/${hash(canon([who.generation, who.keeper]))}.txt`;
}

const NO_SIGNING_PAGE =
  "The signing page is not configured. Ask the install administrator to set the signing hostname before starting a test run.";

export async function practiceCard(ctx: RequestContext): Promise<string> {
  const who = await practiceKeeper(ctx);
  if (who === null) return "";
  const signingHost = ctx.deps.config.config.console.signing_hostname;
  if (signingHost == null) return `<section class="card"><h2>Approval test run</h2><p>${NO_SIGNING_PAGE}</p></section>`;
  const found = await ctx.deps.store.state.getBytes(receiptKey(ctx, who), 64).catch(() => undefined);
  const status =
    found === undefined
      ? "Completion unread."
      : found === null
        ? who.signedBefore
          ? "Your passkey signed earlier decisions."
          : "Passkey untested."
        : Buffer.from(found).equals(receipt)
          ? "Your passkey verified."
          : "Completion unread.";
  const hostNote = `<p class="muted">Opens on <code>${escHtml(signingHost)}</code>.</p>`;
  return `<section class="card"><h2>Approval test run</h2><p>${status} Practice signing with your passkey. The test run changes no protected resources.</p>${hostNote}<a href="${PATH}">Start a test run</a></section>`;
}

async function review(ctx: RequestContext) {
  const who = await practiceKeeper(ctx);
  if (who === null && displayCause("ledger")) return ledgerUnread(ctx, "Approval test run");
  const signing = ctx.deps.config.config.console.signing_hostname;
  if (signing == null)
    return page(ctx, 403, "Signing page required", `<h1>Approval test run</h1><p>${NO_SIGNING_PAGE}</p>`, "defend");
  if (who === null)
    return page(
      ctx,
      403,
      "Signing passkey required",
      '<h1>No signing passkey is available for this test run.</h1><p><a href="/passkeys">Check your passkeys</a> or ask an approver to enroll you.</p>',
      "defend",
    );
  const keys = (await signingKeysOf(ctx)).roster;
  if (keys.length === 0)
    return page(
      ctx,
      403,
      "Signing passkey required",
      '<h1>No signing passkey available</h1><p><a href="/passkeys">Open Passkeys</a>.</p>',
      "defend",
    );
  const nonce = randomBytes(16).toString("hex");
  const body = bodyOf(who.install, who.keeper, nonce);
  const intent = ctx.deps.intents.issue(ctx.identity.key, formFor(body), ctx.now.getTime(), DEFEND_INTENT_TTL_MS);
  const link = Buffer.from(
    JSON.stringify({ v: 1, kind: "defend_test_run", body, intent, credentials: keys.map((k) => k.credential.id) }),
  ).toString("base64url");
  return page(
    ctx,
    200,
    "Review test run",
    `<h1>Review test run</h1><p>Your signing passkey will verify a test signature. The test run has no resource target.</p><p><a class="button primary" href="https://${escHtml(signing)}/sign#${link}">Sign test run</a></p>`,
    "defend",
  );
}

async function decide(ctx: RequestContext) {
  const who = await practiceKeeper(ctx);
  const body = formValue(ctx.req.form, "body", 512);
  const nonce = body === null ? null : /,"([0-9a-f]{32})"\]$/.exec(body)?.[1];
  if (who === null || body === null || nonce == null || body !== bodyOf(who.install, who.keeper, nonce)) {
    return page(ctx, 422, "Test run refused", "<h1>The test run signature was refused.</h1>", "defend");
  }
  const check = await verifyKeeper(ctx, hash(body));
  if (!check.ok || !(await signingKeysOf(ctx)).roster.some((key) => key.credential.id === check.credential_id)) {
    return page(
      ctx,
      422,
      "Test run refused",
      "<h1>The signature did not match your current signing passkey.</h1>",
      "defend",
    );
  }
  try {
    await ctx.deps.store.state.putBytesOnce(receiptKey(ctx, who), receipt, "text/plain");
  } catch {
    return page(
      ctx,
      503,
      "Test run unrecorded",
      "<h1>The signature verified, but the result could not be recorded.</h1>",
      "defend",
    );
  }
  return page(
    ctx,
    200,
    "Test run passed",
    '<h1>Test run passed</h1><p>Your signing passkey verified. No protected resources changed.</p><a href="/defend">Back to Defend</a>',
    "defend",
  );
}

export const PRACTICE_ROUTES: readonly Route[] = [
  { method: "GET", pattern: /^\/defend\/test-run$/, template: PATH, role: "keeper", handle: review },
  {
    method: "POST",
    pattern: /^\/defend\/test-run\/decide$/,
    template: RETURN,
    role: "keeper",
    origin: "signer",
    form: (_params, form) => formFor(formValue(form, "body", 512) ?? ""),
    handle: decide,
  },
];
