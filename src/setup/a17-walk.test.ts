import { describe, expect, it } from "vitest";
import {
  FIXTURE_OUTCOME,
  FIXTURE_PARAMS_SHA,
  fixtureLedger,
  fixtureObjects,
  trustOutcome,
} from "../authority/__fixtures__/trust-release.js";
import { readTrustFacts } from "../authority/trust-facts.js";
import { AwsCallError } from "../install/aws-call.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { ACCOUNT } from "../testing/authority-ledger.js";
import { ledgerSources } from "../testing/authority-run.js";
import { deployAssumerSnapshot, foldAuthority, hubRelease } from "./a17-walk.js";
import type { SetupAws } from "./aws.js";

// A17 folds the ledger as every other folder does, with the release trust facts of the release the hub stack runs, read
// through setup's own door with s3:GetObject only.

const RELEASE_BUCKET = "wardensec-releases-111122223333";

/** Setup's door over the fixture's release bucket: GetObject on that bucket and its owner, nothing else. */
function door(objects: Map<string, { bytes: Uint8Array }>, calls: string[]): SetupAws {
  return {
    call: async (service, action, input) => {
      await Promise.resolve();
      calls.push(`${service}:${String(action)}`);
      if (service !== "s3" || action !== "GetObject" || input.Bucket !== RELEASE_BUCKET) throw new Error("refused");
      if (input.ExpectedBucketOwner !== ACCOUNT) throw new AwsCallError("s3", "GetObject", "AccessDenied", 403);
      const bytes = objects.get(String(input.Key))?.bytes;
      if (bytes === undefined) throw new AwsCallError("s3", "GetObject", "NoSuchKey", 404);
      return { Body: { transformToByteArray: () => Promise.resolve(bytes) }, ContentLength: bytes.length } as never;
    },
  };
}

describe("A17's fold with the release trust facts", () => {
  it("folds the fixture release as every folder does; without the facts it refuses an authority conclusion", async () => {
    const { L, params } = fixtureLedger();
    const { store, running } = fixtureObjects();
    const calls: string[] = [];
    const release = hubRelease(
      door(store.objects, calls),
      { ReleaseSha256: running.release_sha256, KernelSha256: running.kernel_sha256, ReleaseBucket: RELEASE_BUCKET },
      ACCOUNT,
    );
    expect(release?.running).toEqual(running);
    const sources = ledgerSources(L)(new AbortController().signal);
    const at = { bucket: L.bucket, generation: 1, account: ACCOUNT };
    const folded = await foldAuthority(sources, at, release);
    expect("state" in folded ? trustOutcome(folded.state, params) : folded).toEqual(FIXTURE_OUTCOME);
    expect(calls.every((c) => c === "s3:GetObject")).toBe(true);
    const blind = await foldAuthority(sources, at);
    expect(blind).toEqual({ unread: expect.stringContaining(running.release_sha256) });
  });

  it("reports only the listing code, never provider text, when the saved unread row has no cause", async () => {
    const { L } = fixtureLedger();
    const sources = ledgerSources(L)(new AbortController().signal);
    const at = { bucket: L.bucket, generation: 1, account: ACCOUNT };
    for (const code of ["AccessDenied", "NoSuchBucket", "InvalidResponse", undefined]) {
      const failed = {
        ...sources,
        hub: {
          ...sources.hub,
          listVersions: () =>
            Promise.reject({ code, message: "private provider detail", requestId: "private request id" }),
        },
      };
      const result = await foldAuthority(failed, at);
      expect(result).toEqual({
        unread: `the ledger bucket ${L.bucket} could not be listed (s3:ListObjectVersions: ${code ?? "other"})`,
      });
      expect(JSON.stringify(result)).not.toContain("private");
    }
  });

  it("reads the running release's own facts without a listing, and names none the stack does not", async () => {
    const { store, running } = fixtureObjects();
    const calls: string[] = [];
    const release = hubRelease(
      door(store.objects, calls),
      { ReleaseSha256: running.release_sha256, KernelSha256: running.kernel_sha256, ReleaseBucket: RELEASE_BUCKET },
      ACCOUNT,
    );
    const facts = await readTrustFacts(release?.objects ?? null, release?.running);
    expect(facts.trust.release?.params_sha256).toBe(FIXTURE_PARAMS_SHA);
    expect(facts.report).toMatchObject({ params: "read", guards: "read", derived: 1, unread: 0 });
    expect(hubRelease(door(store.objects, []), null, ACCOUNT)).toBeUndefined();
    expect(hubRelease(door(store.objects, []), { ReleaseSha256: running.release_sha256 }, ACCOUNT)).toBeUndefined();
    const noBucket = hubRelease(
      door(store.objects, []),
      { ReleaseSha256: running.release_sha256, KernelSha256: running.kernel_sha256, ReleaseBucket: "" },
      ACCOUNT,
    );
    expect(noBucket).toEqual({ running, objects: null });
  });
});

// A17 prints the deploy-assumer snapshot for a keeper to sign as defend.settings.deploy_assumers: the deploy role
// itself and every role IAM's simulation lets pass it, each by its unique id, as Settings › Defend reads it.
describe("the deploy-assumer snapshot A17 prints", () => {
  const P = "aws";
  const role = (name: string, id: string) => ({ Arn: `arn:${P}:iam::${ACCOUNT}:role/${name}`, RoleId: id });
  const ROLES = [
    role("Wardensec-Deploy", "AROADEPLOY0000000001"),
    role("ci-release", "AROACI00000000000002"),
    role("readonly", "AROARO00000000000003"),
  ];
  const fakes = (o: { pages?: number; deny?: boolean; refuse?: boolean } = {}) => {
    const simulated: string[] = [];
    const aws = {
      call: async (_s: string, action: string, input: Record<string, unknown>) => {
        await Promise.resolve();
        if (action !== "ListRoles") throw new Error(action);
        if (o.refuse === true) throw new Error("AccessDenied");
        const page = input.Marker === undefined ? 0 : Number(input.Marker);
        const last = page + 1 >= (o.pages ?? 1);
        return { Roles: page === 0 ? ROLES : [], IsTruncated: !last, ...(last ? {} : { Marker: String(page + 1) }) };
      },
    } as unknown as SetupAws;
    const readOnly = {
      call: async (_s: string, action: string, input: Record<string, unknown>) => {
        await Promise.resolve();
        if (action !== "SimulatePrincipalPolicy") throw new Error(action);
        expect(input.ContextEntries).toEqual([
          {
            ContextKeyName: "iam:PassedToService",
            ContextKeyType: "string",
            ContextKeyValues: ["cloudformation.amazonaws.com"],
          },
        ]);
        simulated.push(String(input.PolicySourceArn));
        const allowed = String(input.PolicySourceArn).endsWith("/ci-release") && o.deny !== true;
        return {
          EvaluationResults: [{ EvalActionName: "iam:PassRole", EvalDecision: allowed ? "allowed" : "implicitDeny" }],
        };
      },
    } as unknown as ReadOnlyAws;
    return { aws, readOnly, simulated };
  };

  it("names the deploy role and each role that may pass it, sorted by unique id", async () => {
    const f = fakes();
    expect(await deployAssumerSnapshot(f.aws, f.readOnly, { partition: P, account: ACCOUNT })).toEqual([
      { arn: `arn:${P}:iam::${ACCOUNT}:role/ci-release`, unique_id: "AROACI00000000000002" },
      { arn: `arn:${P}:iam::${ACCOUNT}:role/Wardensec-Deploy`, unique_id: "AROADEPLOY0000000001" },
    ]);
    expect(f.simulated).toEqual([`arn:${P}:iam::${ACCOUNT}:role/ci-release`, `arn:${P}:iam::${ACCOUNT}:role/readonly`]);
  });

  it("says unread rather than print a shorter list", async () => {
    const f = fakes({ refuse: true });
    expect(await deployAssumerSnapshot(f.aws, f.readOnly, { partition: P, account: ACCOUNT })).toHaveProperty("unread");
    const g = fakes({ pages: 60 });
    expect(await deployAssumerSnapshot(g.aws, g.readOnly, { partition: P, account: ACCOUNT })).toHaveProperty("unread");
  });
});
