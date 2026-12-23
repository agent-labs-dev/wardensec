import { mkdir, readdir, rename, rmdir } from "node:fs/promises";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { recheckTrialSession, reserveTrialRun } from "./files.js";

vi.mock("node:fs/promises", async (load) => {
  const actual = await load<typeof import("node:fs/promises")>();
  return { ...actual, mkdir: vi.fn(actual.mkdir), rename: vi.fn(actual.rename), rmdir: vi.fn(actual.rmdir) };
});

it("publishes and retires a complete recovery marker without an empty active interval", async () => {
  const directory = makeTempDir("trial-reservation-");
  const marker = join(directory, "session.active");
  const id = "a".repeat(32);
  const release = await reserveTrialRun(directory, id);
  expect(await readdir(marker)).toEqual([id]);
  await release(true);
  expect(await readdir(directory)).toEqual([]);
  expect(vi.mocked(mkdir).mock.calls.some(([path]) => path === marker)).toBe(false);
  expect(vi.mocked(rmdir).mock.calls.some(([path]) => path === join(marker, id))).toBe(false);
  expect(vi.mocked(rename).mock.calls.filter(([from, to]) => from === marker || to === marker)).toHaveLength(2);
});

it("leaves an existing marker untouched when a reservation fails", async () => {
  const directory = makeTempDir("trial-reservation-");
  const marker = join(directory, "session.active");
  await mkdir(marker, { mode: 0o700 });
  await expect(reserveTrialRun(directory, "b".repeat(32))).rejects.toThrow();
  expect(await readdir(marker)).toEqual([]);
});

it("never retires a run against another Docker socket", async () => {
  const directory = makeTempDir("trial-reservation-");
  const id = "a".repeat(32);
  const socket = "unix:///run/user/1000/docker.sock";
  const release = await reserveTrialRun(directory, id, socket);
  await release(false);
  const verify = vi.fn(async () => undefined);
  await expect(recheckTrialSession(directory, verify)).rejects.toThrow("TRIAL_SOCKET_CHANGED");
  expect(verify).not.toHaveBeenCalled();
  await recheckTrialSession(directory, verify, socket);
  expect(verify).toHaveBeenCalledWith(id);
  expect(await readdir(directory)).toEqual([]);
});
