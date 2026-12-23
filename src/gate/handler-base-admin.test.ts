import { afterEach, describe, expect, it, vi } from "vitest";
import { lineStdout } from "../obs/line.js";
import { GATE_BASE_ADMIN_PENDING, invokeGate } from "./handler.js";
import { baseAdminPendingDetail } from "./reconcile.js";

// The head's own call of the base-admin report is the only producer of the count wardensec-gate-base-admin-pending
// pages on. The helper is held elsewhere; this holds the wiring: a reconcile the head answers with a GATE_BASE_ADMIN_ACT
// notice leaves one count of its records, and one without that notice leaves none.

let answer: unknown = null;
vi.mock("./main.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("./main.js")>();
  return { ...real, createGate: () => () => Promise.resolve(answer) };
});

const ENV = {
  GENESIS_HASH: "",
  RELEASE_BUCKET: "wardensec-release-111122223333-abcd2345",
  AUTHORITY_BUCKET: "",
  CLUSTER_ARN: "",
  HOSTING: "ecs",
  INSTALL_ID: "abcd2345",
  HOME_REGION: "eu-west-1",
};

let lines: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  lines = [];
});
function capture() {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation((chunk: string | Uint8Array) => {
    lines.push(String(chunk));
    return true;
  });
}
const counted = (name: string): number[] =>
  lines
    .map((l) => JSON.parse(l) as Record<string, unknown>)
    .filter((l) => typeof l[name] === "number")
    .map((l) => l[name] as number);

describe("the head counts a signed base value still waiting on the administrator", () => {
  it("counts the notice's records once per reconcile, and nothing once the base is applied", async () => {
    capture();
    answer = {
      ok: true,
      op: "reconcile",
      seq: 3,
      notices: [{ code: "GATE_BASE_ADMIN_ACT", detail: baseAdminPendingDetail(2) }],
    };
    await invokeGate({ op: "reconcile" }, { functionName: "wardensec-gate" }, ENV, {});
    expect(counted(GATE_BASE_ADMIN_PENDING)).toEqual([2]);
    lines = [];
    answer = { ok: true, op: "reconcile", seq: 4, notices: [] };
    await invokeGate({ op: "reconcile" }, { functionName: "wardensec-gate" }, ENV, {});
    expect(counted(GATE_BASE_ADMIN_PENDING)).toEqual([]);
  });
});
