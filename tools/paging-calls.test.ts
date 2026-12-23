import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type {
  DescribePodIdentityAssociationRequest,
  DescribePodIdentityAssociationResponse,
} from "@aws-sdk/client-eks";
import { describe, expect, expectTypeOf, it } from "vitest";
import { AWS_SDK_CLIENTS, PAGED_OPERATIONS } from "../src/install/aws-call.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { DYNAMIC_DOOR_CALLS, FORWARDED_PAGES, NOT_PAGED, PAGING_ALLOW } from "./paging-calls.allow.js";
import { type PagingCall, readPagingCalls } from "./paging-calls.js";

const READ = readPagingCalls(PAGED_OPERATIONS);
const AT = (c: PagingCall) => `${c.file}:${c.line}`;
const covers = (a: (typeof PAGING_ALLOW)[number], c: PagingCall) => a.file === c.file && a.op === c.op;

describe("every call to an operation that answers in parts reads every page, or names its bound", () => {
  it("reads every call in src and finds each one's operation", () => {
    expect(READ.issues).toEqual([]);
    expect(READ.calls.length).toBeGreaterThan(100);
  });

  it("lists the first page only where an entry says why that is the whole answer", () => {
    const first = READ.calls.filter((c) => c.paged === null && !PAGING_ALLOW.some((a) => covers(a, c)));
    expect(first.map((c) => `${AT(c)} ${c.op}`)).toEqual([]);
  });

  it("forwards exactly the listed page requests and returns their full responses", () => {
    const forwarded = READ.calls.filter((c) => c.paged === "forwarded").map((c) => `${c.file} ${c.op}`);
    const expected = Object.entries(FORWARDED_PAGES).flatMap(([file, ops]) => ops.map((op) => `${file} ${op}`));
    expect(forwarded.sort()).toEqual(expected.sort());
  });

  it("rejects a page forwarder that drops the cursor, changes the operation or hides the response", () => {
    const root = makeTempDir("warden-paging-");
    try {
      mkdirSync(join(root, "src"));
      const call = 'aws.call("s3", "ListObjectsV2", input, output, opts)';
      const variants = [
        ["", "s3:ListObjectsV2", call],
        ["delete input.ContinuationToken;", "s3:ListObjectsV2", call],
        ["", "s3:ListObjectsV2", call.replace("input,", "{},")],
        ["", "s3:ListObjectVersions", call],
        ["", "s3:ListObjectsV2", `(await ${call}).Contents`],
      ] as const;
      for (const [i, [before, arm, result]] of variants.entries()) {
        writeFileSync(
          join(root, "src", `adapter-${i}.ts`),
          [
            "const adapter = { async call(service, action, input, output, opts) {",
            before,
            // biome-ignore lint/suspicious/noTemplateCurlyInString: literal source for the parser fixture.
            "switch (`${service}:${action}`) {",
            `case "${arm}": return ${result};`,
            "} } };",
          ].join("\n"),
        );
      }
      const calls = readPagingCalls(PAGED_OPERATIONS, root).calls;
      expect(Object.fromEntries(calls.map((c) => [c.file, c.paged]))).toEqual({
        "src/adapter-0.ts": "forwarded",
        "src/adapter-1.ts": null,
        "src/adapter-2.ts": null,
        "src/adapter-3.ts": null,
        "src/adapter-4.ts": null,
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("holds each entry to a reason, a bound, a call that is still made, and the input that carries the bound", () => {
    for (const a of PAGING_ALLOW) {
      const label = `${a.file} ${a.op}`;
      expect(a.reason.length, `${label} reason`).toBeGreaterThan(40);
      expect(a.bound.length, `${label} bound`).toBeGreaterThan(20);
      // A file may read some of an operation's pages whole and ask one question of the same operation by name; the entry
      // covers the calls that read a first page, and is stale when none does.
      const sites = READ.calls.filter((c) => covers(a, c) && c.paged === null);
      expect(sites.length, `${label} has no first-page call left; drop the entry`).toBeGreaterThan(0);
      for (const c of sites) {
        if (a.inputs !== undefined) {
          const held = c.inputs ?? [];
          expect(
            a.inputs.some((k) => held.includes(k)),
            `${AT(c)} ${c.op}: its input names none of ${a.inputs.join(", ")}, so nothing bounds it`,
          ).toBe(true);
        }
      }
    }
  });
});

describe("the door's operations are all accounted for", () => {
  it("names a paged operation by its door's services, and a capped one by its limit", () => {
    for (const key of Object.keys(PAGED_OPERATIONS)) {
      expect(Object.hasOwn(AWS_SDK_CLIENTS, key.split(":")[0] as string), key).toBe(true);
    }
  });

  it("calls no list or describe operation that is neither in the paged table nor said not to page", () => {
    const unknown: string[] = [];
    for (const [key, sites] of READ.doorOperations) {
      const operation = key.split(":")[1] as string;
      if (!/^(List|Describe|Lookup|Search|Simulate|GetMetricData)/.test(operation)) continue;
      if (Object.hasOwn(PAGED_OPERATIONS, key) || Object.hasOwn(NOT_PAGED, key)) continue;
      unknown.push(`${key} at ${sites.join(", ")}`);
    }
    expect(unknown).toEqual([]);
  });

  it("describes one EKS Pod Identity association while its list operation is paged", () => {
    expectTypeOf<keyof DescribePodIdentityAssociationRequest>().toEqualTypeOf<"clusterName" | "associationId">();
    expectTypeOf<keyof DescribePodIdentityAssociationResponse>().toEqualTypeOf<"association">();
    expect(NOT_PAGED).toHaveProperty("eks:DescribePodIdentityAssociation");
    expect(PAGED_OPERATIONS).toHaveProperty("eks:ListPodIdentityAssociations");
  });

  it("keeps an operation in NOT_PAGED only while it is called, with a reason, and not also in the paged table", () => {
    for (const [key, reason] of Object.entries(NOT_PAGED)) {
      expect(reason.length, key).toBeGreaterThan(20);
      expect(READ.doorOperations.has(key), `${key} is no longer called`).toBe(true);
      expect(Object.hasOwn(PAGED_OPERATIONS, key), `${key} is paged`).toBe(false);
    }
  });

  it("computes a service and operation only in the files that pass a caller's through", () => {
    expect(READ.dynamic).toEqual(DYNAMIC_DOOR_CALLS.map((d) => d.file).sort());
    for (const d of DYNAMIC_DOOR_CALLS) expect(d.reason.length, d.file).toBeGreaterThan(20);
  });
});
