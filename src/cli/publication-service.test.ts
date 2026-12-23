import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { assertion, baseStatement, fileText, KEYS } from "../proof/wdp2/__fixtures__/vectors.js";
import { canonicalJson, verifyWdproof } from "../proof/wdp2/wdproof-verify.mjs";
import { MAX_RECEIPT_SKEW_MS, type RequestSite, sendApproval, verifiedPartial } from "./publication-service.js";

const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const canon = (v: unknown): string => {
  const text = canonicalJson(v);
  if (text === null) throw new Error("fixture");
  return text;
};
const file = fileText(baseStatement(), { orderKey: KEYS.ed25519, sealKey: KEYS.ed25519 });
const document = JSON.parse(file) as { seal: { body_c14n: string }; statement: { validity: { expires: string } } };
const { ref: _ref, statement_sha256, link, ...seal } = JSON.parse(document.seal.body_c14n);
const publishBody = canon({
  ...seal,
  link,
  kind: "proof.publish",
  statement_sha256,
  ref: { seq: 10, body_sha256: hash(document.seal.body_c14n) },
  level: "public",
});
const withdrawBody = canon({
  ...seal,
  link: { anchor: link.prev },
  kind: "proof.withdraw",
  ref: { seq: 11, body_sha256: hash(publishBody) },
  reason: "keeper_choice",
});
const publish = { v: 2, seq: 11, body_c14n: publishBody, sig: assertion(KEYS.ed25519, publishBody) };
const withdraw = { v: 2, seq: 12, body_c14n: withdrawBody, sig: assertion(KEYS.ed25519, withdrawBody) };
const now = Date.parse(seal.sign_by) + 86_400_000;
const RELEASE_INDEX_SHA = "a".repeat(64);

function localService() {
  let receipt: {
    received: string;
    file_sha256: string;
    release_index_sha256?: string;
    publication: unknown;
    withdrawal: unknown;
  } | null = null;
  const rules = {
    refusal: "",
    dropWriteResponse: false,
    dropReadAfterWrite: false,
    receiptSkewMs: 0,
    omitReleaseIndex: false,
  };
  const respond = (path: string, init: RequestInit) => {
    if (init.method === "GET") {
      if (rules.dropReadAfterWrite && receipt) throw new Error("local connection dropped");
      return receipt === null ? new Response(null, { status: 404 }) : Response.json(receipt);
    }
    if (rules.refusal)
      return Response.json({ code: rules.refusal }, { status: rules.refusal === "dns_unavailable" ? 503 : 422 });
    if (path.endsWith("/publish")) {
      expect(JSON.parse(String(init.body))).toEqual({ file, publish });
      if (receipt) return Response.json({ code: "already_recorded" }, { status: 409 });
      receipt = {
        received: new Date(now + rules.receiptSkewMs).toISOString().replace(".000Z", "Z"),
        file_sha256: hash(file),
        ...(rules.omitReleaseIndex ? {} : { release_index_sha256: RELEASE_INDEX_SHA }),
        publication: publish,
        withdrawal: null,
      };
    } else {
      expect(JSON.parse(String(init.body))).toEqual({ withdraw });
      if (!receipt) throw new Error("fixture published nothing");
      receipt.withdrawal = withdraw;
    }
    if (rules.dropWriteResponse) throw new Error("local connection dropped after committing");
    return Response.json({}, { status: 200 });
  };
  const request = vi.fn<RequestSite>((path, init) => Promise.resolve().then(() => respond(path, init)));
  const check = vi.fn((): string | null => null);
  const run = (operation: "publish" | "withdraw", approval: unknown, at = now, clock?: () => number) =>
    sendApproval({ operation, file, approval, now: at, ...(clock ? { clock } : {}), request, check });
  const posts = () => request.mock.calls.filter(([, init]) => init.method === "POST");
  return { request, run, posts, rules, check };
}

it("shows an approved publication only after the matching receipt and retains the address after withdrawal", async () => {
  const service = localService();
  expect(await service.run("publish", publish)).toEqual({
    ok: true,
    line: `Published. https://wardensec.ai/p/${statement_sha256.slice(0, 20)}`,
  });
  expect(await service.run("withdraw", withdraw)).toEqual({
    ok: true,
    line: `Withdrawn. The signed file remains at https://wardensec.ai/p/${statement_sha256.slice(0, 20)}`,
  });
  expect(service.posts()).toHaveLength(2);
});

it("refuses a publish whose Proof is already withdrawn on the site with a non-zero result and a true sentence", async () => {
  const service = localService();
  expect(await service.run("publish", publish)).toMatchObject({ ok: true });
  expect(await service.run("withdraw", withdraw)).toMatchObject({ ok: true });
  const retryPublish = await service.run("publish", publish);
  expect(retryPublish.ok).toBe(false);
  expect(retryPublish.line).toContain("already withdrawn");
  expect(retryPublish.line).toContain(`https://wardensec.ai/p/${statement_sha256.slice(0, 20)}`);
  expect(service.posts()).toHaveLength(2);
});

it("allows withdrawing an expired Proof while refusing to publish an expired Proof", async () => {
  const service = localService();
  expect(await service.run("publish", publish)).toMatchObject({ ok: true });
  const afterExpiry = Date.parse(document.statement.validity.expires) + 60_000;
  expect(await service.run("withdraw", withdraw, afterExpiry, () => afterExpiry)).toEqual({
    ok: true,
    line: `Withdrawn. The signed file remains at https://wardensec.ai/p/${statement_sha256.slice(0, 20)}`,
  });
  const fresh = localService();
  await expect(fresh.run("publish", publish, afterExpiry, () => afterExpiry)).resolves.toMatchObject({
    ok: false,
    line: expect.stringContaining("This signed test result expired"),
  });
  expect(fresh.posts()).toHaveLength(0);
});

it("uses the injected clock for post-write receipt verification and enforces bounded receipt skew", async () => {
  expect(MAX_RECEIPT_SKEW_MS).toBeGreaterThan(1_000);
  expect(MAX_RECEIPT_SKEW_MS).toBeLessThan(3_600_000);

  const oneSecondSkew = localService();
  oneSecondSkew.rules.receiptSkewMs = 1_000;
  const ticked = now;
  const clock = vi.fn(() => ticked);
  expect(await oneSecondSkew.run("publish", publish, now, clock)).toMatchObject({ ok: true });
  expect(clock.mock.calls.length).toBeGreaterThanOrEqual(3);

  const oneHourSkew = localService();
  oneHourSkew.rules.receiptSkewMs = 3_600_000;
  // Injected clock stays at `now` (in the past relative to real Date.now()), proving Date.now() is never used.
  const skewed = await oneHourSkew.run("publish", publish, now, () => now);
  expect(skewed.ok).toBe(false);
  expect(skewed.line).toContain("did not confirm");

  const missingIndex = localService();
  missingIndex.rules.omitReleaseIndex = true;
  const unindexed = await missingIndex.run("publish", publish, now, () => now);
  expect(unindexed.ok).toBe(false);
  expect(unindexed.line).toContain("did not confirm");
});

it("accepts partial verdicts only with known online checks and always refuses not_verified", async () => {
  const bytes = new TextEncoder().encode(file);
  const partial = await verifyWdproof(bytes, now);
  expect(partial.ok).toBe(false);
  expect(partial.outcome).toBe("partial");
  expect(verifiedPartial(partial)).toBe(partial);

  const notVerified = await verifyWdproof(new TextEncoder().encode("{}"), now);
  expect(notVerified.outcome).toBe("not_verified");
  expect(verifiedPartial(notVerified)).toBeNull();

  if (partial.outcome === "partial") {
    const unknownOnline = {
      ...partial,
      online: [...partial.online, { check: "extra" as "dns", sentence: "Not checked offline: extra." }],
    };
    expect(verifiedPartial(unknownOnline)).toBeNull();
  }
});

it("explains release, expiry and DNS refusals and prevents a non-keeper from sending", async () => {
  const service = localService();
  service.rules.refusal = "release_unverified";
  await expect(service.run("publish", publish)).resolves.toMatchObject({
    ok: false,
    line: expect.stringContaining("could not verify this release"),
  });
  service.rules.refusal = "dns_key_missing";
  await expect(service.run("publish", publish)).resolves.toMatchObject({
    ok: false,
    line: expect.stringContaining("DNS does not list"),
  });
  await expect(service.run("publish", publish, Date.parse(document.statement.validity.expires))).resolves.toMatchObject(
    {
      ok: false,
      line: expect.stringContaining("This signed test result expired"),
    },
  );
  const forged = { ...withdraw, sig: assertion(KEYS.other, withdrawBody) };
  await expect(service.run("withdraw", forged)).resolves.toMatchObject({
    ok: false,
    line: expect.stringContaining("approver listed in the file"),
  });
  expect(service.posts()).toHaveLength(2);
});

it("reports an uncertain write and reads back the original receipt on retry without another POST", async () => {
  const service = localService();
  service.rules.dropWriteResponse = true;
  service.rules.dropReadAfterWrite = true;
  await expect(service.run("publish", publish)).resolves.toMatchObject({
    ok: false,
    line: expect.stringContaining("did not confirm"),
  });
  service.rules.dropReadAfterWrite = false;
  await expect(service.run("publish", publish)).resolves.toMatchObject({
    ok: true,
    line: expect.stringContaining("Published."),
  });
  expect(service.posts()).toHaveLength(1);
});

it("keeps a locally refused approval off the publication route", async () => {
  const service = localService();
  service.check.mockReturnValueOnce("The approval was vetoed.");
  await expect(service.run("publish", publish)).resolves.toMatchObject({ ok: false, line: "The approval was vetoed." });
  expect(service.request).not.toHaveBeenCalled();
});

it("explains direct-name TXT requirements for an alias or unverified DNS response", async () => {
  const service = localService();
  for (const refusal of ["dns_alias", "dns_unavailable"]) {
    service.rules.refusal = refusal;
    await expect(service.run("publish", publish)).resolves.toMatchObject({
      ok: false,
      line: expect.stringContaining("The service does not follow CNAMEs."),
    });
  }
  expect(service.posts()).toHaveLength(2);
});

it("joins cancellation of an unsuccessful receipt read before returning", async () => {
  let cancelStarted: () => void = () => undefined;
  const canceled = new Promise<void>((resolve) => {
    cancelStarted = resolve;
  });
  let finish: () => void = () => undefined;
  const closing = new Promise<void>((resolve) => {
    finish = resolve;
  });
  const request = vi.fn<RequestSite>(() =>
    Promise.resolve(
      new Response(
        new ReadableStream({
          cancel() {
            cancelStarted();
            return closing;
          },
        }),
        { status: 503 },
      ),
    ),
  );
  let returned = false;
  const sending = sendApproval({ operation: "publish", file, approval: publish, now, request, check: () => null }).then(
    (result) => {
      returned = true;
      return result;
    },
  );
  await canceled;
  expect(returned).toBe(false);
  finish();
  expect(await sending).toMatchObject({ ok: false });
  expect(request).toHaveBeenCalledOnce();
});
