import { describe, expect, it, vi } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { HttpError, ProxyTunnelError } from "../../net/http.js";
import { ReceiptBuilder } from "../receipt.js";
import { accessDenied, hungCall, makeCtx, notFound, onTimers, serverError, throttled } from "./__fixtures__/context.js";
import { jsonReady, pageBytes, pageDigest, withoutMetadata } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  ENDING_CALL_WALL_MS,
  type PageSpec,
  paginate,
  pollQuery,
  rawPage,
  sendOnce,
  stopQuery,
} from "./paginate.js";
import { ApiCallBudget } from "./types.js";

interface Page {
  $metadata?: { httpStatusCode: number };
  Items: string[];
  Marker?: string;
  IsTruncated?: boolean;
}

// Three pages, then exhaustion; every send is recorded.
function threePages(fail?: (call: number) => Error | undefined) {
  const sends: (string | undefined)[] = [];
  const spec: PageSpec<Page> = {
    api: "iam:ListUsers",
    bucket: "iam/123456789012",
    request: { MaxItems: 2 },
    send: (token) => {
      sends.push(token);
      const err = fail?.(sends.length);
      if (err) return Promise.reject(err);
      const pages: Record<string, Page> = {
        first: { $metadata: { httpStatusCode: 200 }, Items: ["a", "b"], IsTruncated: true, Marker: "m2" },
        m2: { $metadata: { httpStatusCode: 200 }, Items: ["c", "d"], IsTruncated: true, Marker: "m3" },
        m3: { $metadata: { httpStatusCode: 200 }, Items: ["e"], IsTruncated: false },
      };
      const page = pages[token ?? "first"];
      return page ? Promise.resolve(page) : Promise.reject(new Error("bad token"));
    },
    nextToken: (o) => (o.IsTruncated ? o.Marker : undefined),
    items: (o) => o.Items.length,
  };
  return { spec, sends };
}

function receiptFor(ctx: ReturnType<typeof makeCtx>["ctx"]) {
  return new ReceiptBuilder("iam", { account: ctx.account, region: "global" }, ctx.clock);
}

describe("paginate", () => {
  it("drains every page, hashes and counts each, and numbers the envelopes", async () => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec, sends } = threePages();
    const seen: number[] = [];
    const outcome = await paginate(ctx, receipt, spec, (env) => {
      seen.push(env.page);
      expect(env.body).not.toHaveProperty("$metadata");
      expect(env.response_sha256).toBe(pageDigest(env.body));
      const page = rawPage("iam", ctx, spec, env);
      expect(EvidenceSource.parse(page.source)).toEqual(page.source);
      expect(page.source.request).toEqual({ MaxItems: 2 });
    });
    expect(outcome).toMatchObject({ pages: 3, items: 5, exhausted: true });
    expect(outcome.stop).toBeUndefined();
    expect(seen).toEqual([1, 2, 3]);
    expect(sends).toEqual([undefined, "m2", "m3"]);
    expect(receipt.counts).toMatchObject({ pages: 3, items: 5, api_calls: 3 });
    expect(receipt.finish().status).toBe("OK");
  });

  it("rejects a repeated continuation token without counting the inventory complete", async () => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec } = threePages();
    const outcome = await paginate(
      ctx,
      receipt,
      { ...spec, nextToken: () => "m2", maxPages: 5, rejectRepeatedTokens: true },
      () => undefined,
    );
    absorb(receipt, outcome);
    expect(outcome).toMatchObject({ pages: 2, exhausted: false, stop: "Error" });
    expect(receipt.finish()).toMatchObject({
      status: "PARTIAL",
      reason: "ReadFailed",
      next_token_exhausted: false,
      errors: [{ api: "iam:ListUsers", code: "RepeatedPageToken", count: 1 }],
    });
  });

  it.each([
    ["the first page's token", undefined, 2],
    ["the token the read started from", "m2", 1],
  ])("stops any read whose next token repeats %s, without the option", async (_, startToken, pages) => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec, sends } = threePages();
    const outcome = await paginate(
      ctx,
      receipt,
      { ...spec, nextToken: () => "m2", maxPages: 5, ...(startToken === undefined ? {} : { startToken }) },
      () => undefined,
    );
    absorb(receipt, outcome);
    expect(sends).toHaveLength(pages);
    expect(outcome).toMatchObject({ pages, exhausted: false, stop: "Error" });
    expect(receipt.finish()).toMatchObject({
      status: "PARTIAL",
      reason: "ReadFailed",
      next_token_exhausted: false,
      errors: [{ api: "iam:ListUsers", code: "RepeatedPageToken", count: 1 }],
    });
  });

  it("reads on past an earlier token that returns, unless the caller opts in to refuse it", async () => {
    const answers = ["A", "B", "A", undefined];
    const read = async (rejectRepeatedTokens: boolean) => {
      const { ctx } = makeCtx();
      let page = 0;
      return await paginate<Page>(
        ctx,
        receiptFor(ctx),
        {
          ...threePages().spec,
          send: () => Promise.resolve({ Items: ["a"], Marker: answers[page++] }),
          nextToken: (o) => o.Marker,
          rejectRepeatedTokens,
        },
        () => undefined,
      );
    };
    expect(await read(false)).toMatchObject({ pages: 4, exhausted: true });
    expect(await read(true)).toMatchObject({ pages: 3, exhausted: false, stop: "Error" });
  });

  it("stops at the page budget and reports PaginationIncomplete", async () => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const outcome = await paginate(ctx, receipt, { ...threePages().spec, maxPages: 2 }, () => undefined);
    expect(outcome).toMatchObject({ pages: 2, items: 4, exhausted: false, stop: "PageBudget" });
    absorb(receipt, outcome);
    expect(receipt.finish()).toMatchObject({
      status: "PARTIAL",
      reason: "PaginationIncomplete",
      next_token_exhausted: false,
    });
  });

  it("stops when the account's API-call budget is spent (BudgetExhausted)", async () => {
    const { ctx } = makeCtx({ budget: { api_calls: new ApiCallBudget(2) } });
    const receipt = receiptFor(ctx);
    const outcome = await paginate(ctx, receipt, threePages().spec, () => undefined);
    expect(outcome).toMatchObject({ pages: 2, exhausted: false, stop: "ApiBudget", code: "ApiBudget" });
    absorb(receipt, outcome);
    expect(receipt.finish()).toMatchObject({ status: "PARTIAL", reason: "BudgetExhausted" });
  });

  it("stops before the first call when the deadline has passed; a primary API then FAILS", async () => {
    const { ctx, clock } = makeCtx();
    const receipt = receiptFor(ctx);
    const outcome = await paginate(
      ctx,
      receipt,
      { ...threePages().spec, deadline_ms: clock.now() - 1 },
      () => undefined,
    );
    expect(outcome).toMatchObject({ pages: 0, stop: "SecondsBudget" });
    absorb(receipt, outcome, { primary: true });
    expect(receipt.finish()).toMatchObject({ status: "FAILED", reason: "BudgetExhausted" });
    const exempt = await paginate(
      ctx,
      receiptFor(ctx),
      { ...threePages().spec, deadline_ms: clock.now() - 1, exemptFromDeadline: true },
      () => undefined,
    );
    expect(exempt.exhausted).toBe(true);
  });

  it("asks for no further page once the signal aborts, and still sends a call that is exempt", async () => {
    const { ctx } = makeCtx();
    const stop = new AbortController();
    ctx.signal = stop.signal;
    const receipt = receiptFor(ctx);
    const { spec, sends } = threePages();
    const outcome = await paginate(ctx, receipt, spec, () => stop.abort(new Error("wall")));
    expect(outcome).toMatchObject({ pages: 1, exhausted: false, stop: "SecondsBudget", code: "Interrupted" });
    expect(sends).toHaveLength(1);
    const call = { api: spec.api, send: () => Promise.resolve("sent") };
    const late = { ok: false, stop: "SecondsBudget", code: "Interrupted" };
    expect(await sendOnce(ctx, receipt, spec.bucket, call)).toEqual(late);
    const exempt = { ...call, exemptFromDeadline: true };
    expect(await sendOnce(ctx, receipt, spec.bucket, exempt)).toEqual({ ok: true, out: "sent" });
  });

  it("drops a poll still out at the abort, and gives the call that ends the work its own wall", async () => {
    const { ctx } = makeCtx();
    const poll = hungCall();
    ctx.signal = poll.signal;
    const receipt = receiptFor(ctx);
    const api = "logs:GetQueryResults";
    const polled = await sendOnce(ctx, receipt, "logs", { api, send: poll.send, interruptible: true });
    expect(polled).toEqual({ ok: false, stop: "SecondsBudget", code: "Interrupted" });
    expect(await poll.fail()).toEqual([]);

    vi.useFakeTimers();
    try {
      let given: AbortSignal | undefined;
      const send = (signal?: AbortSignal) => {
        given = signal;
        return new Promise<never>(() => undefined);
      };
      const ending = sendOnce(ctx, receipt, "logs", { api: "logs:StopQuery", send, exemptFromDeadline: true });
      await vi.advanceTimersByTimeAsync(ENDING_CALL_WALL_MS - 1);
      expect(given?.aborted).toBe(false);
      await vi.advanceTimersByTimeAsync(1);
      expect(await ending).toEqual({ ok: false, stop: "Timeout", code: "TimeoutError" });
      expect(given?.aborted).toBe(true);
    } finally {
      vi.useRealTimers();
    }
    expect(receipt.finish().errors).toEqual([{ api: "logs:StopQuery", code: "TimeoutError", count: 1 }]);
  });

  it.each([
    [true, { status: "OK", errors: [] }],
    [
      false,
      {
        status: "PARTIAL",
        reason: "ReadFailed",
        errors: [{ api: "logs:StopQuery", code: "StopUnconfirmed", count: 1 }],
      },
    ],
  ])("records a stop the service answered with %s", async (confirmed, expected) => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    await stopQuery(ctx, receipt, "logs", { api: "logs:StopQuery", send: () => Promise.resolve(confirmed) });
    expect(receipt.finish()).toMatchObject(expected);
  });

  it("ends a poll's wait for its turn at the query's wall, and sends nothing after it", async () => {
    vi.useFakeTimers();
    try {
      const { ctx } = makeCtx();
      onTimers(ctx);
      const receipt = receiptFor(ctx);
      const api = "logs:GetQueryResults";
      ctx.limiters.bucket("logs").penalize();
      const send = vi.fn(() => Promise.resolve("sent"));
      let ended: unknown;
      const poll = pollQuery(ctx, receipt, "logs", { api, wait_ms: 50, wall_ms: Date.now() + 100, send });
      void poll.then((r) => {
        ended = r;
      });
      await vi.advanceTimersByTimeAsync(99);
      expect(ended).toBeUndefined();
      await vi.advanceTimersByTimeAsync(1);
      expect(ended).toEqual({ ok: false, stop: "Timeout", code: "QueryWall" });
      await vi.advanceTimersByTimeAsync(5_000);
      expect(send).not.toHaveBeenCalled();
      expect(vi.getTimerCount()).toBe(0);
    } finally {
      vi.useRealTimers();
    }
  });

  it("names the deadline when a call would leave past it, and keeps the service's own error over an interruption", async () => {
    const { ctx, clock } = makeCtx();
    const receipt = receiptFor(ctx);
    const api = "logs:GetQueryResults";
    const send = () => Promise.reject(throttled());
    expect(await sendOnce(ctx, receipt, "logs", { api, send }, clock.now())).toEqual({
      ok: false,
      stop: "SecondsBudget",
      code: "StepDeadline",
    });
    const stop = new AbortController();
    ctx.signal = stop.signal;
    const refusedThenStopped = () => {
      stop.abort(new Error("wall"));
      return send();
    };
    expect(await sendOnce(ctx, receipt, "logs", { api, send: refusedThenStopped })).toEqual({
      ok: false,
      stop: "SecondsBudget",
      code: "ThrottlingException",
    });
  });

  it("delivers the page that crosses the byte budget, then stops with ByteBudget", async () => {
    const { ctx } = makeCtx({ budget: { bytes_per_collector: 10 } });
    const receipt = receiptFor(ctx);
    const outcome = await paginate(ctx, receipt, threePages().spec, () => undefined);
    expect(outcome).toMatchObject({ pages: 1, exhausted: false, stop: "ByteBudget" });
    absorb(receipt, outcome);
    expect(receipt.finish()).toMatchObject({ status: "PARTIAL", reason: "ByteBudget" });
  });

  it("retries a throttle with backoff, slows the bucket, and succeeds", async () => {
    const { ctx, clock } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec, sends } = threePages((call) => (call <= 2 ? throttled() : undefined));
    const outcome = await paginate(ctx, receipt, spec, () => undefined);
    expect(outcome).toMatchObject({ pages: 3, exhausted: true });
    expect(sends).toHaveLength(5);
    expect(clock.sleeps.filter((s) => s === 100 || s === 200)).toEqual([100, 200]);
    expect(ctx.limiters.bucket(spec.bucket).currentRate).toBe(2);
    expect(receipt.finish()).toMatchObject({
      status: "OK",
      api_calls: 5,
      errors: [{ api: "iam:ListUsers", code: "ThrottlingException", count: 2 }],
    });
  });

  it("gives up after maxAttempts throttles: PARTIAL(Throttled), pages kept, pagination not exhausted", async () => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec } = threePages((call) => (call >= 2 ? throttled() : undefined));
    const outcome = await paginate(ctx, receipt, spec, () => undefined);
    expect(outcome).toMatchObject({ pages: 1, exhausted: false, stop: "Throttled", code: "ThrottlingException" });
    absorb(receipt, outcome);
    expect(receipt.finish()).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      pages: 1,
      api_calls: 4,
      next_token_exhausted: false,
      errors: [{ api: "iam:ListUsers", code: "ThrottlingException", count: 3 }],
    });
  });

  it("does not retry AccessDenied; the action is recorded and a primary read FAILS", async () => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec, sends } = threePages(() => accessDenied());
    const outcome = await paginate(ctx, receipt, spec, () => undefined);
    expect(outcome).toMatchObject({ pages: 0, stop: "AccessDenied", code: "AccessDeniedException" });
    expect(sends).toHaveLength(1);
    absorb(receipt, outcome, { primary: true, action: "iam:ListUsers" });
    expect(receipt.finish()).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: ["iam:ListUsers"],
    });
  });

  it("names no action for a denial the estate's layers refuse: the cause stays on the error, no allow set is asked to widen", async () => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec } = threePages(() =>
      accessDenied("AccessDeniedException", "with an explicit deny in a service control policy for iam:ListUsers"),
    );
    const outcome = await paginate(ctx, receipt, spec, () => undefined);
    expect(outcome).toMatchObject({ pages: 0, stop: "AccessDenied", cause: "ScpDeny" });
    absorb(receipt, outcome, { primary: true, action: "iam:ListUsers" });
    expect(receipt.finish()).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      expected_actions_denied: [],
      errors: [{ api: "iam:ListUsers", code: "AccessDeniedException", count: 1, cause: "ScpDeny" }],
    });
    // A one-shot read carries its cause the same way.
    const single = receiptFor(ctx);
    const { spec: once } = threePages(() =>
      accessDenied("AccessDeniedException", "with an explicit deny in a VPC endpoint policy for iam:ListUsers"),
    );
    const r = await callOnce(ctx, single, once);
    expect(r).toMatchObject({ ok: false, stop: "AccessDenied", cause: "VpceDeny" });
    absorbSingle(single, r, { action: "iam:ListUsers" });
    expect(single.finish()).toMatchObject({ status: "PARTIAL", reason: "AccessDenied", expected_actions_denied: [] });
  });

  it("retries a transient server error and treats a persistent one as an incomplete pagination", async () => {
    const { ctx } = makeCtx();
    const ok = await paginate(
      ctx,
      receiptFor(ctx),
      threePages((c) => (c === 1 ? serverError() : undefined)).spec,
      () => undefined,
    );
    expect(ok).toMatchObject({ pages: 3, exhausted: true });
    const receipt = receiptFor(ctx);
    const bad = await paginate(ctx, receipt, threePages(() => serverError()).spec, () => undefined);
    expect(bad).toMatchObject({ pages: 0, stop: "Error", code: "InternalFailure" });
    absorb(receipt, bad);
    // A call that failed is a failed read, not a truncated list: `PaginationIncomplete` is reserved for a next
    // token that was never followed (the PageBudget case above), so the word still means something when it fires.
    expect(receipt.finish()).toMatchObject({ status: "PARTIAL", reason: "ReadFailed" });
  });

  it("callOnce returns one envelope or a named stop; NotFound is left to the caller", async () => {
    const { ctx } = makeCtx();
    const receipt = receiptFor(ctx);
    const ok = await callOnce(ctx, receipt, { ...threePages().spec, body: (o) => ({ n: o.Items.length }) });
    expect(ok.ok).toBe(true);
    if (ok.ok) expect(ok.env.body).toEqual({ n: 2 });
    const missing = await callOnce(ctx, receipt, threePages(() => notFound()).spec);
    expect(missing).toMatchObject({ ok: false, stop: "NotFound" });
    absorbSingle(receipt, ok);
    expect(receipt.finish().status).toBe("OK");
  });
});

describe("json helpers", () => {
  it("makes SDK output JSON-ready and hashes it canonically", () => {
    const body = jsonReady({
      when: new Date("2026-09-08T06:00:00Z"),
      bytes: new Uint8Array([104, 105]),
      gone: undefined,
      nested: [1, { b: 2, a: 1 }],
      nan: Number.NaN,
      big: 10n,
    });
    expect(body).toEqual({
      when: "2026-09-08T06:00:00.000Z",
      bytes: "aGk=",
      nested: [1, { b: 2, a: 1 }],
      nan: null,
      big: "10",
    });
    expect(pageDigest({ b: 1, a: 2 })).toBe(pageDigest({ a: 2, b: 1 }));
    expect(pageBytes({ a: "é" })).toBe(Buffer.byteLength('{"a":"é"}'));
    expect(withoutMetadata({ $metadata: { httpStatusCode: 200 }, x: 1 })).toEqual({ x: 1 });
  });
});

// The egress proxy's own answers: a busy proxy is its passing state and is retried with the same bounded backoff,
// inside the read's deadline, each refusal recorded by its closed code; a policy refusal is the allowlist's answer
// and is never retried. Both clients' errors carry the code.
describe("paginate through the egress proxy", () => {
  const busy = () =>
    new ProxyTunnelError("ProxyDenied", "CONNECT: proxy answered 503", 503, { refusal: "EGRESS_BUSY" });
  const busyPlain = () => new HttpError("ProxyDenied", "proxy refused: 503", { status: 503, refusal: "EGRESS_BUSY" });
  const refused = () =>
    new ProxyTunnelError("ProxyDenied", "CONNECT: proxy answered 403", 403, { refusal: "EGRESS_HOST_REFUSED" });

  for (const [client, make] of [
    ["tunnel", busy],
    ["plain", busyPlain],
  ] as const) {
    it(`retries a busy proxy (${client} client) with backoff, records each refusal, and reads the list whole`, async () => {
      const { ctx, clock } = makeCtx();
      const receipt = receiptFor(ctx);
      const { spec, sends } = threePages((call) => (call <= 2 ? make() : undefined));
      const outcome = await paginate(ctx, receipt, spec, () => undefined);
      expect(outcome).toMatchObject({ pages: 3, exhausted: true });
      expect(sends).toHaveLength(5);
      expect(clock.sleeps.filter((ms) => ms === 100 || ms === 200)).toEqual([100, 200]);
      expect(receipt.finish()).toMatchObject({
        status: "OK",
        api_calls: 5,
        errors: [{ api: "iam:ListUsers", code: "EGRESS_BUSY", count: 2 }],
      });
    });
  }

  it("never retries a policy refusal, and the read is not complete", async () => {
    const { ctx, clock } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec, sends } = threePages(() => refused());
    const outcome = await paginate(ctx, receipt, spec, () => undefined);
    expect(sends).toHaveLength(1);
    expect(clock.sleeps.filter((ms) => ms === 100 || ms === 200)).toEqual([]);
    expect(outcome).toMatchObject({ pages: 0, exhausted: false, code: "ProxyDenied" });
    absorb(receipt, outcome, { primary: true, action: "iam:ListUsers" });
    const r = receipt.finish();
    expect(r.status).not.toBe("OK");
    expect(r.errors).toEqual([{ api: "iam:ListUsers", code: "ProxyDenied", count: 1 }]);
  });

  it("stops retrying a busy proxy at the read's deadline: the list is not read, never complete", async () => {
    const { ctx, clock } = makeCtx();
    const receipt = receiptFor(ctx);
    const { spec, sends } = threePages(() => busy());
    const outcome = await paginate(ctx, receipt, { ...spec, deadline_ms: clock.now() + 150 }, () => undefined);
    // One backoff fits before the deadline, the second would cross it, so the read stops there.
    expect(sends).toHaveLength(2);
    expect(outcome).toMatchObject({ pages: 0, exhausted: false, code: "EGRESS_BUSY" });
    absorb(receipt, outcome, { primary: true, action: "iam:ListUsers" });
    const r = receipt.finish();
    expect(r.status).not.toBe("OK");
    expect(r).toMatchObject({ pages: 0, next_token_exhausted: false });
    expect(r.errors).toEqual([{ api: "iam:ListUsers", code: "EGRESS_BUSY", count: 2 }]);
  });
});
