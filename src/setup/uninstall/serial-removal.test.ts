import { afterEach, describe, expect, it, vi } from "vitest";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { RELEASE_FOUNDATION_STACK, RELEASE_STACK, STACK_NAMES } from "../../install/contract.js";
import { stackEvidence } from "../../install/removal-evidence.js";
import type { RemovalTargets } from "../../install/removal-target.js";
import { memoryNamesIo } from "../__fixtures__/retained-estate.js";
import type { StoppedDeps } from "./kept.js";
import { stoppedApproval, versionProof } from "./local-approval.js";
import { prepareStoppedFoundation } from "./serial-removal.js";
import * as windowFreeze from "./window-freeze.js";

// Live: A02 stopped after wardensec-base and before wardensec-release. The removal then refused the base on every
// run, "The original release repositories and foundation freeze are unreadable.", with no cause anyone could remove.

const scope = {
  partition: "aws",
  account: "111122223333",
  region: "us-east-1",
  install: "abcd2345",
  deployRoleSuffix: "V2" as const,
};
const bucket = `wardensec-release-${scope.account}-${scope.install}`;
const arn = (stack: string) =>
  `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/${stack}/00000000-0000-0000-0000-000000000001`;
const targets: RemovalTargets = {
  [RELEASE_STACK]: null,
  [STACK_NAMES.base]: arn(STACK_NAMES.base),
  [RELEASE_FOUNDATION_STACK]: arn(RELEASE_FOUNDATION_STACK),
};

type StoreRead =
  | "absent"
  | "denied"
  | "present"
  | "paged"
  | "empty"
  | "other stack"
  | "validation"
  | "timeout"
  | "network";

/** One answer to a read of the release store by name. Only "absent" is CloudFormation's own "Stack does not exist". */
function storeAnswer(read: StoreRead, output: { parse(raw: unknown): unknown }): Promise<unknown> {
  const fail = (code: string, status: number | null, detail?: string) =>
    Promise.reject(new AwsCallError("cloudformation", "DescribeStacks", code, status, detail));
  switch (read) {
    case "absent":
      return fail("ValidationError", 400, "Stack does not exist");
    case "denied":
      return fail("AccessDenied", 403);
    case "validation":
      return fail("ValidationError", 400, "Rate exceeded");
    case "timeout":
      return fail("Timeout", null);
    case "network":
      return Promise.reject(new Error("socket hang up"));
    case "paged":
      return Promise.resolve(output.parse({ Stacks: [], NextToken: "more" }));
    case "empty":
      return Promise.resolve(output.parse({ Stacks: [] }));
    case "other stack":
      return Promise.resolve(
        output.parse({
          Stacks: [{ StackName: "wardensec-gate", StackId: arn("wardensec-gate"), StackStatus: "DELETE_COMPLETE" }],
        }),
      );
    case "present":
      return Promise.resolve(
        output.parse({
          Stacks: [{ StackName: RELEASE_STACK, StackId: arn(RELEASE_STACK), StackStatus: "CREATE_COMPLETE" }],
        }),
      );
  }
}

/** The account as the stopped install leaves it: the release store never made, the foundation's bucket readable. */
function account(...reads: StoreRead[]) {
  const calls: string[] = [];
  let n = 0;
  const aws: AwsCaller = {
    call: (service, action, input, output) => {
      calls.push(`${action} ${String(input.StackName ?? input.Bucket ?? "")}`);
      if (action === "DescribeStacks" && input.StackName === RELEASE_STACK)
        return storeAnswer(reads[Math.min(n++, reads.length - 1)] ?? "absent", output) as never;
      // These cases are about the store's reads: the base the held-window check reads binds no deployment journal.
      if (action === "DescribeStacks" && input.StackName === STACK_NAMES.base)
        return Promise.resolve(
          output.parse({
            Stacks: [
              {
                StackName: STACK_NAMES.base,
                StackId: arn(STACK_NAMES.base),
                StackStatus: "CREATE_COMPLETE",
                CreationTime: new Date("2026-01-01T00:00:00Z"),
                Parameters: [{ ParameterKey: "InstallId", ParameterValue: scope.install }],
              },
            ],
          }),
        );
      if (action === "GetBucketVersioning") return Promise.resolve(output.parse({ Status: "Enabled" }));
      if (action === "GetObjectLockConfiguration")
        return Promise.reject(new AwsCallError(service, action, "ObjectLockConfigurationNotFoundError", 404));
      if (action === "ListObjectVersions")
        return Promise.resolve(
          output.parse({ IsTruncated: false, Versions: [{ Key: "deploy-window.json", VersionId: "v1" }] }),
        );
      return Promise.reject(new Error(`unexpected ${service}:${action}`));
    },
  };
  return { aws, calls };
}

async function deps(aws: AwsCaller) {
  const files = memoryNamesIo();
  const names = { dir: "/j", files };
  const evidence = await stackEvidence(() => Promise.resolve({ items: [], next: null }));
  stoppedApproval(files, "/j", scope, targets).save(
    new Map(),
    [],
    [],
    [],
    { [STACK_NAMES.base]: evidence, [RELEASE_FOUNDATION_STACK]: evidence },
    undefined,
    undefined,
    undefined,
    true,
  );
  return { d: { aws, names } as unknown as StoppedDeps, names };
}

afterEach(() => vi.restoreAllMocks());

describe("the base of an install A02 stopped before it made the release store", () => {
  it("freezes the deployment journal against the store proven absent, so the base is removed in this run", async () => {
    const { aws, calls } = account("absent");
    const { d, names } = await deps(aws);
    const freeze = vi.spyOn(windowFreeze, "freezeRemovalWindow").mockResolvedValue({
      version: "frozen-version",
      approved: { bucket, versions: [{ Key: "deploy-window.json", VersionId: "frozen-version" }] },
    });
    await prepareStoppedFoundation(d, scope, targets, STACK_NAMES.base, targets[STACK_NAMES.base] ?? undefined, bucket);
    expect(freeze).toHaveBeenCalledOnce();
    expect(freeze.mock.calls[0]?.[2]).toBe(RELEASE_STACK);
    expect(stoppedApproval(names.files, "/j", scope, targets).read()?.frozen_version).toBe("frozen-version");
    expect(calls).toContain(`DescribeStacks ${RELEASE_STACK}`);
    // The rerun finds the freeze recorded and asks nothing again: no loop.
    freeze.mockClear();
    await prepareStoppedFoundation(d, scope, targets, STACK_NAMES.base, targets[STACK_NAMES.base] ?? undefined, bucket);
    expect(freeze).not.toHaveBeenCalled();
  });

  const inconclusive: readonly [StoreRead, RegExp][] = [
    ["denied", /could not be read \(AccessDenied\), so its removal is not proven/],
    ["present", /still stands or did not read back as removed/],
    ["paged", /could not be read .*so its removal is not proven/],
    ["empty", /could not be read .*so its removal is not proven/],
    ["other stack", /still stands or did not read back as removed/],
    ["validation", /could not be read \(ValidationError\)/],
    ["timeout", /could not be read \(Timeout\)/],
    ["network", /could not be read \(socket hang up\)/],
  ];
  // Review: every release-store boundary, the read before approval binding and the read just before the freeze.
  it.each(
    inconclusive.flatMap(
      ([read, said]) =>
        [
          ["the first", read, said, [read]],
          ["the pre-freeze", read, said, ["absent", read]],
        ] as const,
    ),
  )("keeps the base, freezing nothing, when %s read of the store is %s", async (_, __, said, reads) => {
    const { aws } = account(...reads);
    const { d, names } = await deps(aws);
    const freeze = vi.spyOn(windowFreeze, "freezeRemovalWindow");
    await expect(
      prepareStoppedFoundation(d, scope, targets, STACK_NAMES.base, targets[STACK_NAMES.base] ?? undefined, bucket),
    ).rejects.toThrow(said);
    expect(freeze).not.toHaveBeenCalled();
    expect(stoppedApproval(names.files, "/j", scope, targets).read()?.frozen_version).toBeUndefined();
  });
});

// Review R2: a foundation-only removal froze the admission before any read of the release store.
describe("the release foundation of an install A02 stopped before its base", () => {
  const foundationOnly: RemovalTargets = {
    [RELEASE_STACK]: null,
    [STACK_NAMES.base]: null,
    [RELEASE_FOUNDATION_STACK]: arn(RELEASE_FOUNDATION_STACK),
  };
  async function foundationDeps(aws: AwsCaller) {
    const files = memoryNamesIo();
    const evidence = await stackEvidence(() => Promise.resolve({ items: [], next: null }));
    stoppedApproval(files, "/j", scope, foundationOnly).save(
      new Map(),
      [versionProof({ Key: "deploy-window.json", VersionId: "v1" })],
      [],
      [],
      { [RELEASE_FOUNDATION_STACK]: evidence },
      undefined,
      undefined,
      undefined,
      true,
    );
    return { d: { aws, names: { dir: "/j", files } } as unknown as StoppedDeps, files };
  }
  const run = async (read: StoreRead) => {
    const { aws, calls } = account(read);
    const { d, files } = await foundationDeps(aws);
    const freeze = vi.spyOn(windowFreeze, "freezeUnboundAdmission").mockResolvedValue({
      version: "frozen-version",
      approved: { bucket, versions: [{ Key: "deploy-window.json", VersionId: "frozen-version" }] },
    });
    const drain = vi.spyOn(windowFreeze, "emptySerialFoundation").mockResolvedValue(undefined);
    const out = await prepareStoppedFoundation(
      d,
      scope,
      foundationOnly,
      RELEASE_FOUNDATION_STACK,
      foundationOnly[RELEASE_FOUNDATION_STACK] ?? undefined,
      bucket,
    ).then(
      () => "done",
      (error: Error) => error.message,
    );
    return {
      out,
      calls,
      freeze,
      drain,
      frozen: stoppedApproval(files, "/j", scope, foundationOnly).read()?.frozen_version,
    };
  };

  it.each(["paged", "other stack", "validation", "denied", "timeout", "network", "empty", "present"] as const)(
    "freezes nothing and writes no journal when the store read is %s",
    async (read) => {
      const r = await run(read);
      expect(r.out).toMatch(/so its removal is not proven|still stands or did not read back as removed/);
      expect(r.freeze).not.toHaveBeenCalled();
      expect(r.drain).not.toHaveBeenCalled();
      expect(r.calls.filter((c) => c.startsWith("PutObject"))).toEqual([]);
      expect(r.frozen).toBeUndefined();
    },
  );

  it("freezes the admission when the store is proven never made, then drains", async () => {
    const r = await run("absent");
    expect(r.out).toBe("done");
    expect(r.freeze).toHaveBeenCalledOnce();
    expect(r.drain).toHaveBeenCalledOnce();
    expect(r.frozen).toBe("frozen-version");
    expect(r.calls.indexOf(`DescribeStacks ${RELEASE_STACK}`)).toBeLessThan(
      r.calls.findIndex((c) => c.startsWith("ListObjectVersions")),
    );
  });
});
