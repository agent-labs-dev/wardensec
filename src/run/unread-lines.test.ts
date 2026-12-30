import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { receipt } from "../model/__fixtures__/samples.js";
import type { CollectorReceipt } from "../model/receipt.js";
import { logUnread, UNREAD_LINES_MAX } from "./unread-lines.js";

// Why a scan was not complete, readable in its log: AWS's own code, the call, the account and the Region, and nothing a
// customer named.

function written(receipts: readonly CollectorReceipt[]) {
  const lines: string[] = [];
  const destination = new Writable({
    write(chunk, _enc, cb) {
      lines.push(String(chunk));
      cb();
    },
  });
  logUnread(createObsLogger({ level: "info", destination }), receipts);
  return { text: lines.join(""), lines: lines.map((l) => JSON.parse(l) as Record<string, unknown>) };
}

const unread = (over: Partial<CollectorReceipt>): CollectorReceipt => ({
  ...receipt(),
  region: "eu-west-1" as never,
  status: "FAILED",
  reason: "AccessDenied",
  ...over,
});
const error = (api: string, code: string, count = 1) => ({ api, code, count }) as CollectorReceipt["errors"][number];

describe("the reads a scan could not make", () => {
  it("names the account, the Region, AWS's code and the calls, one line for every collector it stopped", () => {
    const { lines } = written([
      receipt(),
      unread({ collector: "ec2", errors: [error("ec2:DescribeInstances", "UnauthorizedOperation", 3)] }),
      unread({ collector: "elb", errors: [error("ec2:DescribeSubnets", "UnauthorizedOperation", 2)] }),
      unread({
        collector: "kms",
        status: "PARTIAL",
        reason: "Throttled",
        errors: [error("kms:ListKeys", "ThrottlingException")],
      }),
    ]);
    expect(lines).toMatchObject([
      {
        level: "warn",
        msg: "collect.api.failed",
        account: receipt().account,
        region: "eu-west-1",
        cluster: null,
        status: "FAILED",
        reason: "AccessDenied",
        code: "UnauthorizedOperation",
        collectors: ["ec2", "elb"],
        apis: ["ec2:DescribeInstances", "ec2:DescribeSubnets"],
        count: 5,
      },
      { status: "PARTIAL", reason: "Throttled", code: "ThrottlingException", collectors: ["kms"], count: 1 },
    ]);
    expect(lines).toHaveLength(2);
  });

  it("hashes a cluster's name, a customer's API group and a code that is no AWS code", () => {
    const { lines, text } = written([
      unread({
        collector: "k8s",
        region: undefined,
        cluster: "acme-payroll" as never,
        errors: [
          error("k8s:list/payroll.acme.example/ledgers", "403_https://10.0.0.1/acme"),
          error("k8s:Payroll", "arn:aws:iam::111122223333:role/acme"),
        ],
      }),
    ]);
    expect(lines).toHaveLength(2);
    for (const l of lines)
      expect(l).toMatchObject({ region: null, cluster: { class: "ascii" }, code: { class: "ascii" } });
    expect(text).not.toMatch(/acme|payroll|arn:|https|10\.0\.0\.1/i);
  });

  it("groups a gap that carries each resource's hash", () => {
    const gap = (c: string) => error("sqs:GetQueueAttributes", `ListedResourceUnread.${c.repeat(32)}`);
    expect(written([unread({ status: "PARTIAL", errors: [gap("a"), gap("b")] })]).lines).toMatchObject([
      { code: "ListedResourceUnread", count: 2 },
    ]);
  });

  it("says nothing of a scope that is complete, expected, or was never asked", () => {
    expect(
      written([
        receipt(),
        unread({ status: "SKIPPED", reason: "ByPolicy" }),
        unread({ status: "SKIPPED", reason: "NoInClusterReader", region: undefined, cluster: "c" as never }),
      ]).lines,
    ).toEqual([]);
  });

  it("stops at its cap, the failed scopes first, and counts the rest", () => {
    const many = Array.from({ length: UNREAD_LINES_MAX + 4 }, (_, i) =>
      unread({
        account: String(i).padStart(12, "0") as never,
        status: "PARTIAL",
        reason: "Throttled",
        errors: [error("kms:ListKeys", "Throttling", 9)],
      }),
    );
    const { lines } = written([...many, unread({ errors: [] })]);
    expect(lines).toHaveLength(UNREAD_LINES_MAX + 1);
    expect(lines[0]).toMatchObject({ status: "FAILED", code: null, apis: [], count: 1 });
    expect(lines.at(-1)).toMatchObject({ msg: "collect.api.failed", unlisted: 5 });
  });
});
