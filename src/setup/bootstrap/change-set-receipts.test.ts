import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import {
  bootstrapChangeSetReceipts,
  bootstrapProposalIntent,
  recordedBootstrapCreates,
} from "./change-set-receipts.js";

const request = {
  StackName: "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-base/01234567-89ab-cdef-0123-456789abcdef",
  ClientToken: "saved-client-token",
  ChangeSetName: "wd-bootstrap-0123456789abcdef",
  ChangeSetType: "UPDATE",
  TemplateURL: "https://release.example/template.yaml?versionId=original",
  Parameters: [{ ParameterKey: "Example", ParameterValue: "original-value" }],
};

const scope = { approval: "approved", account: "111122223333", region: "eu-west-1" };

it.each([
  ["template", "versionId=original", "versionId=Original"],
  ["parameter", "original-value", "Original-value"],
  ["stack identifier", "456789abcdef", "456789abcdee"],
  ["saved token", "saved-client-token", "Saved-client-token"],
] as const)("refuses an indexed proposal whose saved %s bytes changed", (_field, before, after) => {
  const dir = makeTempDir("proposal-content-");
  const intent = bootstrapProposalIntent(scope, "wardensec-base", request);
  expect(bootstrapChangeSetReceipts(dir).claimProposal?.(intent, { request, started: 123 })).toBe(true);
  const parent = join(dir, "bootstrap-change-sets");
  const [file] = readdirSync(parent);
  if (!file) throw new Error("No indexed receipt");
  const path = join(parent, file);
  const stored = JSON.parse(readFileSync(path, "utf8"));
  const body = typeof stored.body === "string" ? JSON.parse(stored.body) : stored;
  const rawRequest = JSON.stringify(body.saved.request);
  const changed = rawRequest.replace(before, after);
  expect(changed).not.toBe(rawRequest);
  body.saved.request = JSON.parse(changed);
  if (typeof stored.body === "string") stored.body = JSON.stringify(body);
  writeFileSync(path, JSON.stringify(stored));
  expect(() => bootstrapChangeSetReceipts(dir).findProposal?.(intent)).toThrow(
    /saved request does not match its approval/i,
  );
});

it("refuses the old indexed proposal format without an integrity digest", () => {
  const dir = makeTempDir("legacy-proposal-content-");
  const intent = bootstrapProposalIntent(scope, "wardensec-base", request);
  bootstrapChangeSetReceipts(dir).claimProposal?.(intent, { request, started: 123 });
  const parent = join(dir, "bootstrap-change-sets");
  const [file] = readdirSync(parent);
  if (!file) throw new Error("No indexed receipt");
  writeFileSync(join(parent, file), JSON.stringify({ intent, saved: { request, started: 123 } }));
  expect(() => bootstrapChangeSetReceipts(dir).findProposal?.(intent)).toThrow(
    /saved request does not match its approval/i,
  );
});

it("recomputes the intent key even when the changed bytes have a valid receipt digest", () => {
  const dir = makeTempDir("recomputed-proposal-key-");
  const intent = bootstrapProposalIntent(scope, "wardensec-base", request);
  const journal = bootstrapChangeSetReceipts(dir);
  journal.claimProposal?.(intent, { request, started: 123 });
  const parent = join(dir, "bootstrap-change-sets");
  const [file] = readdirSync(parent);
  if (!file) throw new Error("No indexed receipt");
  const path = join(parent, file);
  const original = JSON.parse(readFileSync(path, "utf8"));
  const payload = JSON.parse(original.body);
  payload.saved.request.TemplateURL = payload.saved.request.TemplateURL.replace("original", "Original");
  const body = JSON.stringify(payload);
  writeFileSync(path, JSON.stringify({ body, digest: createHash("sha256").update(body).digest("hex") }));
  expect(() => journal.findProposal?.(intent)).toThrow(/saved request does not match its approval/i);
});

it.each(["exact", "legacy"] as const)(
  "refuses a refreshed digest for a different UPDATE stack of the same name (%s index)",
  (format) => {
    const dir = makeTempDir("exact-proposal-stack-");
    const intent = bootstrapProposalIntent(scope, "wardensec-base", request);
    const recordedIntent =
      format === "exact"
        ? intent
        : bootstrapProposalIntent(scope, "wardensec-base", { ...request, StackName: "wardensec-base" });
    const journal = bootstrapChangeSetReceipts(dir);
    expect(journal.claimProposal?.(recordedIntent, { request, started: 123 })).toBe(true);
    const read = () =>
      format === "exact"
        ? journal.findProposal?.(intent)
        : journal.findProposal?.(intent, request.StackName, "wardensec-base");
    expect(read()).toMatchObject({ request });
    const path = join(
      dir,
      "bootstrap-change-sets",
      `${createHash("sha256").update(recordedIntent).digest("hex")}.proposal-intent.json`,
    );
    const { body } = JSON.parse(readFileSync(path, "utf8"));
    const altered = JSON.parse(body);
    altered.saved.request.StackName = request.StackName.replace(/.$/, "0");
    const bytes = JSON.stringify(altered);
    writeFileSync(path, JSON.stringify({ body: bytes, digest: createHash("sha256").update(bytes).digest("hex") }));
    expect(read).toThrow(/saved request does not match its approval/i);
  },
);

const receipt = {
  stack: "wardensec-base",
  name: "create",
  token: "token",
  stackId: "stack-id",
  changeSetId: "change-set-id",
};

it("does not return partial ownership evidence if the directory exceeds the scan budget", () => {
  const dir = makeTempDir("bootstrap-receipt-count-");
  bootstrapChangeSetReceipts(dir).record(receipt);
  expect(recordedBootstrapCreates(dir)).toEqual([receipt]);
  for (let at = 0; at < 256; at++) writeFileSync(join(dir, "bootstrap-change-sets", String(at)), "");
  expect(recordedBootstrapCreates(dir)).toBeNull();
});

it("treats oversized and unreadable receipt evidence as ambiguous", () => {
  const dir = makeTempDir("bootstrap-receipt-size-");
  const parent = join(dir, "bootstrap-change-sets");
  const receipts = bootstrapChangeSetReceipts(dir);
  receipts.record(receipt);
  const name = readdirSync(parent)[0];
  if (!name) throw new Error("Expected a receipt file");
  const path = join(parent, name);
  writeFileSync(path, JSON.stringify(receipt) + " ".repeat(8192));
  expect(recordedBootstrapCreates(dir)).toBeNull();
  expect(receipts.find(receipt.stack, receipt.name, receipt.token)).toBeNull();
  writeFileSync(path, "{");
  expect(recordedBootstrapCreates(dir)).toBeNull();
  mkdirSync(join(parent, "f".repeat(64) + ".json"));
  expect(recordedBootstrapCreates(dir)).toBeNull();
});

it("reads a kept receipt it cannot parse as unread, never as none, when asked for the kept one", () => {
  const dir = makeTempDir("bootstrap-receipt-kept-");
  const receipts = bootstrapChangeSetReceipts(dir);
  expect(receipts.findKept?.(receipt.stack, receipt.name, receipt.token)).toBeNull();
  receipts.record(receipt);
  expect(receipts.findKept?.(receipt.stack, receipt.name, receipt.token)).toEqual(receipt);
  const [name] = readdirSync(join(dir, "bootstrap-change-sets"));
  writeFileSync(join(dir, "bootstrap-change-sets", name ?? ""), "{");
  expect(() => receipts.findKept?.(receipt.stack, receipt.name, receipt.token)).toThrow();
  expect(receipts.find(receipt.stack, receipt.name, receipt.token)).toBeNull();
});

describe("the acknowledged reply to a saved proposal", () => {
  const ack = {
    clientToken: "saved-client-token",
    changeSetId: "arn:aws:cloudformation:eu-west-1:111122223333:changeSet/wd-bootstrap-0123456789abcdef/1",
    stackId: request.StackName,
  };
  const intent = bootstrapProposalIntent(scope, "wardensec-base", request);
  const ackFile = (dir: string, of = intent) =>
    join(dir, "bootstrap-change-sets", `${createHash("sha256").update(of).digest("hex")}.proposal-ack.json`);

  it("is written once: the same reply again is kept, another reply for the proposal is refused", () => {
    const dir = makeTempDir("proposal-ack-once-");
    const journal = bootstrapChangeSetReceipts(dir);
    expect(journal.findAcknowledged?.(intent)).toBeNull();
    journal.acknowledgeProposal?.(intent, ack);
    journal.acknowledgeProposal?.(intent, ack);
    expect(() => journal.acknowledgeProposal?.(intent, { ...ack, changeSetId: `${ack.changeSetId}0` })).toThrow(
      expect.objectContaining({ code: "EEXIST" }),
    );
    expect(bootstrapChangeSetReceipts(dir).findAcknowledged?.(intent)).toEqual(ack);
  });

  it("is refused when its body no longer matches its digest", () => {
    const dir = makeTempDir("proposal-ack-digest-");
    const journal = bootstrapChangeSetReceipts(dir);
    journal.acknowledgeProposal?.(intent, ack);
    const stored = JSON.parse(readFileSync(ackFile(dir), "utf8"));
    writeFileSync(ackFile(dir), JSON.stringify({ ...stored, body: stored.body.replace("/1", "/2") }));
    expect(() => journal.findAcknowledged?.(intent)).toThrow(/altered/);
  });

  it("is bound to its own proposal: a reply moved under another proposal's name is refused", () => {
    const dir = makeTempDir("proposal-ack-bound-");
    const journal = bootstrapChangeSetReceipts(dir);
    journal.acknowledgeProposal?.(intent, ack);
    const other = bootstrapProposalIntent({ ...scope, approval: "another" }, "wardensec-base", request);
    writeFileSync(ackFile(dir, other), readFileSync(ackFile(dir), "utf8"));
    expect(() => journal.findAcknowledged?.(other)).toThrow(/another request/);
  });

  it("is listed with the older receipts of its stack and change-set name, and any reply it cannot read stops", () => {
    const dir = makeTempDir("proposal-ack-kept-replies-");
    const journal = bootstrapChangeSetReceipts(dir);
    const name = "wd-bootstrap-0123456789abcdef";
    expect(journal.keptReplies?.("wardensec-base", name)).toEqual([]);
    journal.acknowledgeProposal?.(intent, ack);
    const older = {
      stack: "wardensec-base",
      name,
      token: "drawn",
      changeSetId: `${ack.changeSetId}0`,
      stackId: ack.stackId,
    };
    journal.record(older);
    journal.record({ ...older, name: "wd-bootstrap-other", token: "other" });
    journal.record({ ...older, stack: "wardensec-hub", token: "hub" });
    const kept = journal.keptReplies?.("wardensec-base", name) ?? [];
    expect([...kept].sort((a, b) => a.clientToken.localeCompare(b.clientToken))).toEqual([
      { clientToken: "drawn", changeSetId: older.changeSetId, stackId: ack.stackId },
      ack,
    ]);
    expect(journal.keptReplies?.("wardensec-base", "wd-bootstrap-other")).toEqual([
      { clientToken: "other", changeSetId: older.changeSetId, stackId: ack.stackId },
    ]);
    writeFileSync(ackFile(dir), "{");
    expect(() => journal.keptReplies?.("wardensec-base", name)).toThrow();
    writeFileSync(ackFile(dir), "");
    expect(() => journal.keptReplies?.("wardensec-hub", name)).toThrow();
    const olderOnly = makeTempDir("proposal-ack-kept-older-");
    bootstrapChangeSetReceipts(olderOnly).record(older);
    const [file] = readdirSync(join(olderOnly, "bootstrap-change-sets"));
    writeFileSync(join(olderOnly, "bootstrap-change-sets", file ?? ""), "{");
    expect(() => bootstrapChangeSetReceipts(olderOnly).keptReplies?.("wardensec-hub", name)).toThrow();
  });
});
