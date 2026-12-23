import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { bootstrapChangeSetReceipts } from "./a02.js";
import { cleanupReceipt, recordCleanup } from "./cleanup-receipt.js";
import { releaseSetupCommand, setupDispatch } from "./dispatch.js";
import { bindBootstrapInstallId, bootstrapIdInput, plannedInstallId } from "./eks-access.js";
import { type CarrierStack, readInstallId } from "./install-id.js";
import { nodeNamesIo } from "./names-io.js";

const estate =
  (stacks: Record<string, CarrierStack>) =>
  async (stack: string): Promise<CarrierStack | null> =>
    stacks[stack] ?? null;
const made = (installId?: string): CarrierStack => ({
  status: "CREATE_COMPLETE",
  parameters: installId === undefined ? {} : { InstallId: installId },
});

it("binds the standalone bootstrap identity once and refuses another install on resume", () => {
  const dir = makeTempDir("bootstrap-identity-");
  bindBootstrapInstallId(dir, "abcd2345");
  bindBootstrapInstallId(dir, "abcd2345");
  expect(() => bindBootstrapInstallId(dir, "q2r3s4t5")).toThrow("different install");
  expect(() => bootstrapIdInput(dir, undefined, "q2r3s4t5")).toThrow("differs from the local journal");
  expect(bootstrapIdInput(dir)).toEqual({ plannedInstallId: "abcd2345" });
  expect(plannedInstallId(dir, () => "q2r3s4t5")).toBe("abcd2345");
});

it.each(["sealed", "launcher cleared", "changed journal", "older signed", "older stopped"])(
  "keeps a completed installation out of new approvals and preserves cleanup evidence (%s)",
  async (state) => {
    const root = makeTempDir("completed-estate-");
    const dir = join(root, "estate");
    const installId = "abcd2345";
    const newId = "q2r3s4t5";
    const io = nodeNamesIo();
    const reserve = bootstrapChangeSetReceipts(dir);
    const reservation = {
      installId,
      stack: "wardensec-base",
      account: "111122223333",
      region: "us-east-1",
      release: "a".repeat(64),
    };
    reserve.reserveInstall?.(reservation);
    mkdirSync(join(dir, installId), { recursive: true });
    const adopted = join(dir, installId, "adopted");
    const seal = join(dir, "removal-complete");
    writeFileSync(adopted, "original adoption");
    if (state.startsWith("older")) {
      const name =
        state === "older signed"
          ? "uninstall-complete-wardensec-base"
          : "uninstall-stopped-complete-wardensec-release-foundation";
      writeFileSync(join(dir, installId, name), "original deletion");
    } else {
      recordCleanup({ journalDir: dir }, io);
      if (state !== "sealed") unlinkSync(seal);
      if (state === "changed journal") writeFileSync(join(dir, "journal.ndjson"), "changed");
    }
    const draw = vi.fn(() => newId);
    const loader = vi.fn(() => Promise.reject(new Error("Unexpected AWS read")));
    const errors: string[] = [];
    for (const dispatch of [releaseSetupCommand, setupDispatch]) {
      const code = await dispatch(["setup", "go", "--to", "v1.0.0", "--journal", dir, "--launcher-local-only"], {
        env: {},
        isTTY: false,
        exists: existsSync,
        loader,
        stdout: () => undefined,
        stderr: (line) => errors.push(line),
      });
      expect(code, errors.join("")).toBe(65);
      expect(errors.at(-1)).toContain("private archive");
    }
    expect(loader).not.toHaveBeenCalled();
    expect(existsSync(join(dir, "planning-release"))).toBe(false);
    expect(() => plannedInstallId(dir, draw)).toThrow("removed Warden install");
    expect(() => bootstrapIdInput(dir, undefined, installId)).toThrow("removed Warden install");
    expect(() => reserve.reserveInstall?.(reservation)).toThrow("removed Warden install");
    expect(draw).not.toHaveBeenCalled();
    expect(readFileSync(adopted, "utf8")).toBe("original adoption");
    if (state === "sealed" || state === "launcher cleared")
      expect(readFileSync(seal, "utf8")).toBe(cleanupReceipt(dir, io));
    else expect(existsSync(seal)).toBe(false);
    renameSync(dir, join(root, "archive"));
    expect(plannedInstallId(dir, draw)).toBe(newId);
    bootstrapChangeSetReceipts(dir).reserveInstall?.({ ...reservation, installId: newId });
    expect(existsSync(adopted)).toBe(false);
    expect(bootstrapIdInput(dir)).toEqual({ plannedInstallId: newId });
  },
);

describe("readInstallId", () => {
  it("reads the base's id and names the stacks that carry the same", async () => {
    const read = await readInstallId(
      estate({ "wardensec-base": made("abcd2345"), "wardensec-gate": made("abcd2345") }),
    );
    expect(read).toEqual({
      ok: true,
      installId: "abcd2345",
      agreeing: ["wardensec-gate"],
      where: "read from stack wardensec-base, where A02 drew it; wardensec-gate carry the same",
    });
  });

  it("says there is no base when there is none", async () => {
    const read = await readInstallId(estate({}));
    expect(read).toMatchObject({
      ok: false,
      code: "INSTALL_ID_NO_BASE",
      why: "there is no stack wardensec-base in this Region: A02 creates it and draws the install's id into it, and no later step draws one, so run A02 first",
      orphans: [],
    });
  });

  it("says the base holds only a change set never executed, not that there is no base", async () => {
    const read = await readInstallId(
      estate({ "wardensec-base": { status: "REVIEW_IN_PROGRESS", parameters: { InstallId: "abcd2345" } } }),
    );
    expect(read).toMatchObject({
      ok: false,
      code: "INSTALL_ID_NO_BASE",
      why: "stack wardensec-base holds only a change set that was never executed, so it holds no install id: A02 creates it and draws the install's id into it, and no later step draws one, so run A02 first and approve the base when it asks",
      orphans: [],
    });
    expect(read.ok ? "" : read.why).not.toContain("there is no stack");
  });

  it("names the stacks beside a planned-only base as an install whose base is gone", async () => {
    const read = await readInstallId(
      estate({
        "wardensec-base": { status: "REVIEW_IN_PROGRESS", parameters: {} },
        "wardensec-cluster": made("zdwjx3gv"),
      }),
    );
    expect(read).toMatchObject({ ok: false, code: "INSTALL_ID_NO_BASE" });
    expect(read.ok ? "" : read.why).toMatch(
      /^stack wardensec-base holds only a change set that was never executed, so it holds no install id, yet wardensec-cluster \(install zdwjx3gv\) is here/,
    );
  });

  it("names the next step when the base carries no id: delete it, then run A02", async () => {
    const read = await readInstallId(estate({ "wardensec-base": made() }));
    expect(read).toMatchObject({
      ok: false,
      code: "INSTALL_ID_NOT_IN_BASE",
      why: "stack wardensec-base carries no InstallId of eight characters [a-z2-7], so it was not made by this release's A02, and Warden will not draw one in its place: delete it (aws cloudformation delete-stack --stack-name <name>), then run A02, which creates wardensec-base again and draws the install's id into it",
    });
  });

  it("names the stacks beside an id-less base, newest first, ahead of the base", async () => {
    const read = await readInstallId(
      estate({ "wardensec-base": made(""), "wardensec-gate": made("abcd2345"), "wardensec-hub": made("abcd2345") }),
    );
    expect(read).toMatchObject({ ok: false, code: "INSTALL_ID_NOT_IN_BASE" });
    expect(read.ok ? "" : read.why).toContain(
      "delete wardensec-hub, wardensec-gate, newest first, then it (aws cloudformation delete-stack --stack-name <name>), then run A02",
    );
  });
});
