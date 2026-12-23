import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { assertion, baseStatement, fileText, KEYS } from "./__fixtures__/vectors.js";
import { canonicalJson, verifyPublicationRecord } from "./wdproof-verify.mjs";

const hash = (s: string) => createHash("sha256").update(s).digest("hex");
const file = fileText(baseStatement(), { orderKey: KEYS.ed25519, sealKey: KEYS.ed25519 });
const { seal } = JSON.parse(file) as { seal: { body_c14n: string } };
const sealBody = JSON.parse(seal.body_c14n) as Record<string, unknown>;

function publication(over: Record<string, unknown> = {}, key = KEYS.ed25519) {
  const body = canonicalJson({
    ...sealBody,
    kind: "proof.publish",
    ref: { seq: 30, body_sha256: hash(seal.body_c14n) },
    level: "public",
    ...over,
  }) as string;
  return { v: 2, seq: 32, body_c14n: body, sig: assertion(key, body) };
}

describe("WDProof publication records", () => {
  it("checks the seal binding and verifies the published record under its listed keeper", async () => {
    const record = publication();
    await expect(verifyPublicationRecord(file, record, "proof.publish")).resolves.toMatchObject({
      seq: 32,
      body_sha256: hash(record.body_c14n),
      ref: { seq: 30, body_sha256: hash(seal.body_c14n) },
    });
  });

  it("refuses altered bytes, an unlisted credential and a different install", async () => {
    const record = publication();
    for (const bad of [
      { ...record, body_c14n: record.body_c14n.replace('"seq":30', '"seq":31') },
      publication({}, KEYS.other),
      publication({ instance_id: "other" }),
      publication({ level: "shared" }),
      publication({ ref: { seq: 30, body_sha256: "0".repeat(64) } }),
    ]) {
      await expect(verifyPublicationRecord(file, bad, "proof.publish")).resolves.toBeNull();
    }
  });

  it("checks the signed withdrawal's anchor, target and reason", async () => {
    const { link, statement_sha256: _statement, ...header } = sealBody;
    const ref = { seq: 32, body_sha256: hash(publication().body_c14n) };
    const text = canonicalJson({
      ...header,
      kind: "proof.withdraw",
      link: { anchor: (link as { prev: unknown }).prev },
      ref,
      reason: "superseded",
    }) as string;
    const record = { v: 2, seq: 33, body_c14n: text, sig: assertion(KEYS.ed25519, text) };
    await expect(verifyPublicationRecord(file, record, "proof.withdraw")).resolves.toMatchObject({
      ref,
      reason: "superseded",
    });
    await expect(verifyPublicationRecord(file, record, "proof.publish")).resolves.toBeNull();
  });
});
