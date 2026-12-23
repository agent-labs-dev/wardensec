import { expect, it } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { HOUR, keeperId, Ledger, MIN, newKey } from "../testing/authority-ledger.js";
import { emberDisposition, emberPrincipalHash } from "./controls.js";

const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

it("applies verified decisions to the AWS event time, principal and decoy, and drops a revoked exception", () => {
  const ledger = new Ledger();
  const keeper = newKey(keeperId(1));
  ledger.genesis([keeper]);
  const principal = emberPrincipalHash(`arn:aws:iam::${ledger.account}:role/reader`);
  const h = "1".repeat(64);
  const practice = "2".repeat(64);
  if (!principal) throw new Error("bad principal fixture");
  const from = ledger.t + 13 * HOUR;
  const end = from + 15 * MIN;
  const allow = ledger.put(
    "ember.except",
    keeper.keeper,
    {
      principal_arn_sha256: principal,
      h: [h],
      expires: iso(end),
    },
    { key: keeper },
  );
  ledger.put(
    "ember.drill",
    keeper.keeper,
    {
      principal_arn_sha256: principal,
      h: [practice],
      not_before: iso(from),
      not_after: iso(end),
    },
    { key: keeper },
  );
  const state = () => fold(ledger.input(), ledger.now());
  const read = {
    time: iso(from + MIN),
    source: "secretsmanager.amazonaws.com",
    name: "GetSecretValue",
    principals: [principal],
  };
  const touch = { h, kind: "secret", via: "target" } as const;
  expect(emberDisposition(state().witness_records, touch, read)).toBeUndefined();
  ledger.wait(13 * HOUR);
  const controls = state().witness_records;
  expect(emberDisposition(controls, touch, read)).toMatchObject({ label: "excepted", decision: allow.body_sha256 });
  const effective = controls.exceptions[0]?.effective_at;
  if (effective === undefined) throw new Error("missing applied exception");
  expect(emberDisposition(controls, touch, { ...read, time: iso(effective - 1000) })).toBeUndefined();
  expect(emberDisposition(controls, touch, { ...read, time: iso(end) })).toBeUndefined();
  expect(emberDisposition(controls, touch, { ...read, time: null })).toBeUndefined();
  expect(emberDisposition(controls, touch, { ...read, name: "DeleteSecret" })).toBeUndefined();
  expect(emberDisposition(controls, { ...touch, h: practice }, read)?.label).toBe("drill");
  expect(emberDisposition(controls, { ...touch, h: practice }, { ...read, principals: [] })?.label).toBe(
    "during_drill",
  );
  ledger.put("revoke", keeper.keeper, Ledger.ref(allow), { key: keeper, link: "anchor" });
  expect(emberDisposition(state().witness_records, touch, read)).toBeUndefined();
});
