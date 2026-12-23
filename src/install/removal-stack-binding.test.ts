import { describe, expect, it, vi } from "vitest";
import { readInstallDecommission } from "../authority/kernel/kinds/install-decommission.js";
import { readRemovalStacks, removalStackDigest } from "../authority/kernel/kinds/removal-stacks.js";
import { signedStackTargets, stackRows, verifyStackBinding } from "./removal-stack-binding.js";
import { removalRegion, UNINSTALL_STACKS } from "./removal-target.js";

const scope = { region: "us-west-2", account: "111111111111", install: "abcdefgh", partition: "aws" };
const forwarder = "wardensec-member-audit-eu-west-1";
const arn = (name: string) =>
  `arn:aws:cloudformation:${removalRegion(name, scope.region)}:${scope.account}:stack/${name}/00000000-0000-0000-0000-000000000001`;

it("matches the version-one UTF-8 digest and rejects ambiguous signed rows", () => {
  const row = ["wardensec-base", "us-west-2", "administrator", null] as const;
  expect(removalStackDigest([row])).toBe("c675f61694d6fc07dc4864f7db6909a9bc586444d9fdf3e77f8f68a69cc6c535");
  expect(readRemovalStacks([row, row])).toBeNull();
  expect(readRemovalStacks([["wardensec-hub", "us-west-2", "gate", null], row])).toBeNull();
  expect(readRemovalStacks([[row[0], "US-WEST-2", row[2], null]])).toBeNull();
  expect(readRemovalStacks([["wardensec-Base", row[1], row[2], null]])).toBeNull();
});

it.each([scope.region, "ap-northeast-1"])("binds a Defend cluster in %s to its exact gate removal", (region) => {
  const name = "wardensec-defend-cluster-Blue-1";
  const id = arn(name).replace(scope.region, region);
  const targets = { ...Object.fromEntries(UNINSTALL_STACKS.map((key) => [key, null])), [name]: id };
  const rows = stackRows(targets, scope.region);
  expect(rows).toContainEqual([name, region, "gate", id]);
  expect(readRemovalStacks(rows.map((row) => [...row]))).toEqual(rows);
  expect(signedStackTargets({ stack_targets: rows, stack_digest: removalStackDigest(rows) }, scope)).toEqual(targets);
  for (const invalid of [
    id.replace(scope.account, "222222222222"),
    id.replace(name, name + "-new"),
    id.replace(region, "bad"),
    null,
  ]) {
    const changed = stackRows({ ...targets, [name]: invalid }, scope.region);
    expect(() =>
      signedStackTargets({ stack_targets: changed, stack_digest: removalStackDigest(changed) }, scope),
    ).toThrow();
  }
});

describe.each(["wardensec-cluster", "wardensec-ecs"])("signed stack inventory for %s", (hosting) => {
  const targets = Object.fromEntries(
    [...UNINSTALL_STACKS, forwarder].map((name) => [
      name,
      [hosting, forwarder, "wardensec-hub", "wardensec-base"].includes(name) ? arn(name) : null,
    ]),
  );
  const rows = stackRows(targets, scope.region);
  const digest = removalStackDigest(rows);
  const body = {
    release_sha256: "a".repeat(64),
    reason: "retire",
    not_before: "2026-11-27T12:00:00Z",
    expires: "2026-12-04T12:00:00Z",
    stack_targets: rows,
    stack_digest: digest,
  };
  const check = (live: typeof targets, removed = async (_name: string, _id: string) => false) =>
    verifyStackBinding(targets, live, scope, digest, removed);

  it("reproduces a signed digest independent of stack discovery order and labels administrator stacks", async () => {
    const approval = readInstallDecommission(body);
    expect(approval?.stack_digest).toBe(digest);
    expect(signedStackTargets(approval ?? {}, scope)).toEqual(targets);
    expect(rows).toContainEqual(["wardensec-base", scope.region, "administrator", arn("wardensec-base")]);
    await expect(check(Object.fromEntries(Object.entries(targets).reverse()))).resolves.toBeUndefined();
  });

  it("refuses added, missing, recreated and differently placed stacks before deletion", async () => {
    await expect(check({ ...targets, "wardensec-gate": arn("wardensec-gate") })).rejects.toThrow(
      "wardensec-gate is extra",
    );
    await expect(check({ ...targets, [hosting]: null })).rejects.toThrow(`${hosting} is missing`);
    await expect(check({ ...targets, [hosting]: arn(hosting).replace(/001$/, "002") })).rejects.toThrow(
      "different stack ID",
    );
    const changedRegion = "wardensec-member-audit-eu-west-2";
    await expect(check({ ...targets, [changedRegion]: arn(changedRegion) })).rejects.toThrow("eu-west-2");
    expect(() =>
      signedStackTargets({ stack_targets: rows, stack_digest: digest }, { ...scope, account: "222222222222" }),
    ).toThrow("differs from this install");
  });

  it("requires a receipt for the exact missing stack on resume", async () => {
    const removed = vi.fn(async (name, id) => name === hosting && id === arn(hosting));
    await expect(check({ ...targets, [hosting]: null }, removed)).resolves.toBeUndefined();
    expect(removed).toHaveBeenCalledExactlyOnceWith(hosting, arn(hosting));
    await expect(check({ ...targets, "wardensec-base": null }, removed)).rejects.toThrow("wardensec-base is missing");
  });

  it("rejects a tampered digest, changed administrator phase or changed Region in the signed record", () => {
    expect(readInstallDecommission({ ...body, stack_digest: "0".repeat(64) })).toBeNull();
    expect(
      readInstallDecommission({
        ...body,
        stack_targets: rows.map((row) => (row[0] === "wardensec-base" ? [row[0], row[1], "gate", row[3]] : row)),
      }),
    ).toBeNull();
    expect(
      readInstallDecommission({
        ...body,
        stack_targets: rows.map((row) => (row[0] === forwarder ? [row[0], "eu-west-2", row[2], row[3]] : row)),
      }),
    ).toBeNull();
  });
});
