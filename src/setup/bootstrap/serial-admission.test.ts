import { randomUUID } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { serialPhysicalRole, serialRoleArn, serialRoleIntent } from "../../install/serial-window-authority.js";
import { type SerialRecord, serialWindowJournal, type WindowJournalStore } from "../../install/window-journal.js";
import { admitFreshSerialRole } from "./serial-admission.js";

const scope = { region: "eu-west-1", partition: "aws", account: "111122223333", install: "abcd2345" };
const bucket = `wardensec-release-${scope.account}-${scope.install}`;
const roleArn = serialRoleArn(scope.account, scope.partition);

function fixture() {
  const initialTime = Date.parse("2026-01-01T00:00:00Z");
  let now = initialTime;
  const history = new Map<string, { versionId: string; etag: string; body: Buffer; lastModified: Date }>();
  const log: string[] = [];
  let latest = "";
  function put(bytes: Uint8Array) {
    latest = String(history.size + 1);
    const entry = { versionId: latest, etag: `"${latest}"`, body: Buffer.from(bytes), lastModified: new Date(now) };
    history.set(latest, entry);
    log.push("journal");
    return { ok: true as const, versionId: latest, etag: entry.etag };
  }
  const store: WindowJournalStore = {
    getObject(_bucket, _key, { versionId }) {
      const object = history.get(versionId ?? latest);
      return Promise.resolve(object ? { ...object, date: new Date(now).toUTCString() } : null);
    },
    putObjectIfAbsent: (_bucket, _key, bytes) => Promise.resolve(latest ? { ok: false } : put(bytes)),
    putObjectIfMatch: (_bucket, _key, bytes, etag) =>
      Promise.resolve(history.get(latest)?.etag === etag ? put(bytes) : { ok: false }),
  };
  const journal = serialWindowJournal(store, bucket);
  const approved = {
    owner: randomUUID(),
    run: randomUUID(),
    plan: "a".repeat(64),
    bucket,
    principal: `arn:aws:iam::${scope.account}:role/Admin`,
    roleArn,
    stack: "wardensec-base",
  };
  const deps = {
    scope,
    journal,
    verifyApproval: vi.fn(() => Promise.resolve(approved)),
    establishStore: vi.fn(() => {
      log.push("versioned store");
      return Promise.resolve({ bucket, versioned: true });
    }),
    establishRole: vi.fn(async (initialVersion: string, check: () => Promise<void>) => {
      await check();
      const version = await journal.readVersion(initialVersion);
      if (!version || version.state.role !== serialRoleIntent(scope)) throw new Error("missing initial reservation");
      log.push("role");
      return { stack: approved.stack, roleArn, initialVersion };
    }),
    readPhysicalRole: vi.fn(() => {
      log.push("RoleId");
      return Promise.resolve(serialPhysicalRole(roleArn, "AROAEXAMPLEEXAMPLE01"));
    }),
  };
  return {
    deps,
    log,
    advance: (ms: number) => {
      now = initialTime + ms;
    },
  };
}

describe("fresh deploy role admission", () => {
  it("writes the approved versioned journal before the stack and binds the read-back physical role", async () => {
    const { deps, log } = fixture();
    const bound = await admitFreshSerialRole(deps);
    expect(log).toEqual(["versioned store", "journal", "role", "RoleId", "journal"]);
    expect(bound.state).toMatchObject<Partial<SerialRecord>>({
      role: serialPhysicalRole(roleArn, "AROAEXAMPLEEXAMPLE01"),
      initialVersion: "1",
    });
    expect((await deps.journal.readVersion("1"))?.state.role).toBe(serialRoleIntent(scope));
  });

  it.each(["approval", "versioning", "role readback"] as const)(
    "holds the physical binding when %s fails",
    async (step) => {
      const { deps } = fixture();
      if (step === "approval") deps.verifyApproval.mockRejectedValue(new Error("approval unread"));
      if (step === "versioning") deps.establishStore.mockResolvedValue({ bucket, versioned: false });
      if (step === "role readback")
        deps.establishRole.mockResolvedValue({ stack: "wardensec-base", roleArn, initialVersion: "wrong" });
      await expect(admitFreshSerialRole(deps)).rejects.toThrow();
      expect(deps.readPhysicalRole).not.toHaveBeenCalled();
    },
  );

  it("admits only one competing approved execution to the singleton role send", async () => {
    const { deps } = fixture();
    const approval = await deps.verifyApproval();
    const second = {
      ...deps,
      verifyApproval: async () => ({ ...approval, owner: randomUUID(), plan: "b".repeat(64) }),
    };
    const settled = await Promise.allSettled([admitFreshSerialRole(deps), admitFreshSerialRole(second)]);
    expect(settled.filter(({ status }) => status === "fulfilled")).toHaveLength(1);
    expect(deps.establishRole).toHaveBeenCalledOnce();
  });

  it("resumes an interrupted identical role creation with the original journal version after settlement", async () => {
    const { deps, advance } = fixture();
    deps.establishRole.mockRejectedValueOnce(new Error("role proposal reply lost"));
    await expect(admitFreshSerialRole(deps)).rejects.toThrow("reply lost");
    await expect(admitFreshSerialRole(deps)).rejects.toThrow(/settling/i);
    advance(16 * 60_000);
    const admission = await admitFreshSerialRole(deps);
    expect(admission.state.initialVersion).toBe("1");
    expect(deps.establishRole.mock.calls.map(([version]) => version)).toEqual(["1", "1"]);
  });
});

it("holds a bound idle admission against a settled takeover of the same run and plan", async () => {
  const { deps, advance } = fixture();
  const bound = await admitFreshSerialRole(deps);
  const approved = await deps.verifyApproval();
  deps.verifyApproval.mockResolvedValue({ ...approved, owner: randomUUID() });
  deps.establishRole.mockClear();
  advance(16 * 60_000);
  await expect(admitFreshSerialRole(deps)).rejects.toThrow(/Another approved installation/);
  expect(deps.establishRole).not.toHaveBeenCalled();
  expect((await deps.journal.read())?.state).toEqual(bound.state);
});
