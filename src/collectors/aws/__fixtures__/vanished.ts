import { expect } from "vitest";
import type { CollectorReceipt } from "../../../model/receipt.js";
import { quietInput } from "../../../render/__fixtures__/digest.js";
import { buildThread } from "../../../render/layouts.js";

export const vanishedRef = "d".repeat(32);

export function expectVanishedRead(receipt: CollectorReceipt, api: string, resource = vanishedRef) {
  expect(receipt.status).toBe("PARTIAL");
  expect(receipt.errors).toContainEqual({ api, code: `ListedResourceVanished.${resource}`, count: 1 });

  // Also verify old or inconsistent receipts whose status alone would hide the recorded gap.
  for (const row of [receipt, { ...receipt, status: "OK" as const, reason: undefined }]) {
    expectGapWords(row, `1 resource vanished after listing before ${api} (resource ${resource})`);
  }
}

export function expectGapWords(receipt: CollectorReceipt, gap: string) {
  const input = quietInput();
  input.coverage.receipts.push(receipt);
  const thread = buildThread(input);
  expect(thread.run?.gaps.join("\n")).toContain(gap);
  for (const surface of [thread.parent.trust, thread.run?.consequence]) {
    expect(surface).not.toMatch(/nothing was left unread|every planned read finished/i);
  }
}
