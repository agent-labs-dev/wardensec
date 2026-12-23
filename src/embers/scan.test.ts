import { expect, it } from "vitest";
import { EmberRegistry } from "../model/config.js";
import { InstanceId, RunId } from "../model/primitives.js";
import { emberWatch, matchEvent } from "./match.js";
import { emberHash, type SecretEmber } from "./registry.js";
import { scanEmbers, scannerEmberMatch } from "./scan.js";

const account = "111122223333";
const region = "us-east-1";
const id = (name: string) => `arn:aws:secretsmanager:${region}:${account}:secret:${name}-AbCdEf`;
const signed = EmberRegistry.parse({
  salt: "ab".repeat(32),
  count: 1,
  embers: [
    {
      kind: "secret",
      h: emberHash("ab".repeat(32), "secret", id("service/auth")),
      type_label: "Secrets Manager secret",
    },
  ],
});
const run = {
  generation: 1,
  run_id: RunId.parse("01J9Q0AAAAAAAAAAAAAAAAAAAA"),
  instance_id: InstanceId.parse("wardensec"),
};

it("exports mismatched registries by count and keeps both the signed and added targets observable", () => {
  const secret: SecretEmber[] = [{ kind: "secret", id: id("service/config") }];
  const watch = emberWatch(signed, JSON.stringify({ v: 1, embers: secret }));
  const scanned = scanEmbers({ run, signed, secret, watch, account, evidence: [], keyed: () => "" });
  expect(scanned).toMatchObject({ result: "inconsistent", mismatch: { extra: 1, missing: 1 }, proposal: null });
  expect(JSON.stringify(scanned)).not.toContain("service/");
  const set = scannerEmberMatch(signed, scanned);
  if (!set) throw new Error("missing scanner delivery");
  for (const secretId of [id("service/auth"), "service/config"]) {
    expect(
      matchEvent(set, {
        eventSource: "secretsmanager.amazonaws.com",
        awsRegion: region,
        recipientAccountId: account,
        requestParameters: { secretId },
      }),
    ).toHaveLength(1);
  }
  expect(scannerEmberMatch({ ...signed, salt: "ba".repeat(32) }, scanned)).toBeNull();
});

it("offers no activation when current wholesale evidence cannot verify the registry", () => {
  const secret: SecretEmber[] = [{ kind: "secret", id: id("service/auth") }];
  const watch = emberWatch(null, JSON.stringify({ v: 1, embers: secret }));
  expect(scanEmbers({ run, signed: null, secret, watch, account, evidence: [], keyed: () => "" })).toMatchObject({
    result: "unverified",
    proposal: null,
    match: null,
  });
});
