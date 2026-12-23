import { describe, expect, it } from "vitest";
import type { RetainedOps } from "../../install/retained.js";
import type { Removable } from "./kept.js";
import { notRemovedBecause, removeRows } from "./retained-rows.js";
import type { StoppedDeps } from "./stopped.js";

const row: Removable = {
  stack: "wardensec-hub",
  logical: "SecretsKeyAlias",
  kind: "AWS::KMS::Alias",
  name: "alias/wardensec-secrets-abcd2345",
};

async function stopOf(why: string | null, failed: string, stack?: string): Promise<string | null> {
  const printed: string[] = [];
  const d = { region: "eu-central-1", print: (lines: readonly string[]) => printed.push(...lines) };
  const ops = { removeRetained: () => Promise.resolve({ failed }) };
  const stop = await removeRows(
    d as unknown as StoppedDeps,
    ops as unknown as RetainedOps,
    () => why,
    [row],
    [],
    new Set(),
    "abcd2345",
    undefined,
    stack,
  );
  expect(printed).toEqual([]);
  return stop;
}

describe("why a kept resource was not removed", () => {
  // Live: the stop read "(kms:DeleteAlias answered AccessDeniedException)", which names a call and not what happened.
  it("says AWS refused, with AWS's code and the call it answered", async () => {
    expect(notRemovedBecause("kms:DeleteAlias answered AccessDeniedException", "AccessDeniedException")).toBe(
      ": AWS refused the deletion (AccessDeniedException on kms:DeleteAlias)",
    );
    expect(await stopOf("kms:DeleteAlias answered AccessDeniedException", "AccessDeniedException")).toBe(
      `${row.name} was not removed: AWS refused the deletion (AccessDeniedException on kms:DeleteAlias).`,
    );
    expect(await stopOf("s3:DeleteBucket answered BucketNotEmpty", "BucketNotEmpty", "wardensec-hub")).toBe(
      `${row.name} was not removed: AWS refused the deletion (BucketNotEmpty on s3:DeleteBucket); wardensec-hub is removed.`,
    );
  });

  it("keeps a reason Warden wrote itself as it is, and falls back to the code", async () => {
    const own =
      "its sign-in domain is still attached, and Cognito deletes a user pool only after its domain is removed";
    expect(notRemovedBecause(own, "DomainAttached")).toBe(` (${own})`);
    expect(notRemovedBecause(null, "Unconfirmed")).toBe(" (Unconfirmed)");
    expect(await stopOf(null, "Unconfirmed")).toBe(`${row.name} was not removed (Unconfirmed).`);
  });
});
