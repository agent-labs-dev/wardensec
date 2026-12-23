import { expect, it } from "vitest";
import { S3_APIS } from "../collectors/aws/s3.js";
import { makeOfflineEstate } from "./__fixtures__/estate.js";
import { defaults, independentCases, scan, testPersistedPredicates } from "./__fixtures__/s3-predicates.js";

testPersistedPredicates(independentCases);

it("holds the prior public reading as unread while the bucket block stays adverse", async () => {
  const estate = makeOfflineEstate();
  const { findings: first } = await scan({ ...defaults, ownership: "bad", acl: "bad" }, estate);
  const prior = first.find((f) => f.facts.check === "public_read");
  expect(prior).toMatchObject({ state: "BASELINE", severity: { assigned: "critical" } });
  estate.clock.advance(24 * 60 * 60 * 1000);
  const { findings: second } = await scan({ ...defaults, ownership: "denied", acl: "bad" }, estate, 2);
  expect(second.find((f) => f.facts.check === "public_read")).toMatchObject({
    fingerprint: prior?.fingerprint,
    state: "UNOBSERVED",
    severity: { assigned: "info" },
    facts: { observed: false, api: S3_APIS.ownership, reason: "AccessDenied" },
  });
  expect(second.find((f) => f.facts.check === "trail_bucket_pab")).toMatchObject({
    state: "PERSISTING",
    severity: { assigned: "high" },
    facts: { observed: true },
  });
}, 60_000);
