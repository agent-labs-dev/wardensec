import { describe, expect, it, vi } from "vitest";
import { CREDENTIALS_PKG } from "./credentials.js";
import { type RefreshGate, type SetupDeps, setupDispatch } from "./dispatch.js";
import type { RefreshPort } from "./refresh.js";
import type { ReleaseRef } from "./upgrade.js";

// `warden setup refresh` and `warden setup door reissue <e-mail>` through the real dispatch, the real
// credential resolution and the real STS identity read.

const ARN = "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin/you@example.com";
const ACCOUNT = "123456789012";
const h = (c: string) => c.repeat(64);

function loader() {
  return vi.fn((pkg: string) => {
    if (pkg === CREDENTIALS_PKG) {
      return Promise.resolve({ fromNodeProviderChain: () => () => Promise.resolve({}) });
    }
    if (pkg === "@aws-sdk/client-sts") {
      class GetCallerIdentityCommand {
        constructor(readonly input: unknown) {}
      }
      class STSClient {
        send() {
          return Promise.resolve({ Arn: ARN, Account: ACCOUNT });
        }
      }
      return Promise.resolve({ STSClient, GetCallerIdentityCommand });
    }
    return Promise.reject(new Error(`setup mode asked for ${pkg}`));
  });
}

const R1: ReleaseRef = { release_sha256: h("1"), version: "1.1.0", seq: 1, rollback_floor: 0 };

function gate(calls: string[], health: "ok" | "failed" | null): RefreshGate {
  const port: RefreshPort = {
    reconcile: () => {
      calls.push("reconcile");
      return Promise.resolve({ ok: true, seq: 3, notices: [] });
    },
    consoleHealth: () => {
      calls.push("health");
      return Promise.resolve(health);
    },
    previousAdopted: () => Promise.resolve(null),
    status: () =>
      Promise.resolve({
        mode: "post_genesis",
        running: [{ component: "scanner", release: R1 }],
        adopted: R1,
        adoptions: [],
        stacks: [],
        rollout: "settled",
      }),
    planStack: () => Promise.reject(new Error("not planned")),
    planKube: () => Promise.reject(new Error("not planned")),
    applyStack: () => Promise.reject(new Error("not applied")),
    applyKube: () => Promise.reject(new Error("not applied")),
    readback: () => Promise.resolve(false),
  };
  return { port, consoleLink: () => "https://console.example.invalid/install/version" };
}

function harness(over: Partial<SetupDeps> = {}, typed: string[] = []) {
  const out: string[] = [];
  const err: string[] = [];
  const deps: SetupDeps = {
    env: { AWS_REGION: "eu-central-1" },
    stdout: (s) => void out.push(s),
    stderr: (s) => void err.push(s),
    exists: () => false,
    isTTY: true,
    now: () => Date.parse("2026-10-20T09:00:00.000Z"),
    loader: loader(),
    prompt: () => ({ ask: async () => typed.shift() ?? "", close: () => undefined }),
    ...over,
  };
  return { deps, text: () => out.join(""), errors: () => err.join("") };
}

describe("warden setup refresh", () => {
  it("reaches the install service's reconcile and reads console health, exiting 0 when healthy", async () => {
    const calls: string[] = [];
    const t = harness({ refreshGate: () => gate(calls, "ok") });
    expect(await setupDispatch(["setup", "refresh"], t.deps)).toBe(0);
    expect(calls).toEqual(["reconcile", "health"]);
    expect(t.text()).toContain("the console endpoint included");
  });

  it.each([
    [
      "read succeeds",
      [
        "Configured admission",
        "The console admits 192.0.2.0/24 behind sign-in.",
        "The signing page also requires a source address in 192.0.2.40/32.",
      ],
    ],
    ["read fails", ["Console admission read failed."]],
  ] as const)("prints the admission readback on setup refresh when the %s", async (_case, readback) => {
    const calls: string[] = [];
    const refresh = gate(calls, "ok");
    const source = "CloudFormation (wardensec-edge), read at 2026-10-20T09:00:00.000Z.";
    const admissionReadback = vi.fn(async () => [...readback, source]);
    const t = harness({ refreshGate: () => ({ ...refresh, port: { ...refresh.port, admissionReadback } }) });
    expect(await setupDispatch(["setup", "refresh"], t.deps)).toBe(0);
    expect(t.text()).toContain([...readback, source].join("\n"));
    expect(t.text()).not.toContain("open to the internet");
    expect(admissionReadback).toHaveBeenCalledOnce();
  });

  it("fails when console health fails and nothing can be rolled back", async () => {
    const calls: string[] = [];
    const t = harness({ refreshGate: () => gate(calls, "failed") });
    expect(await setupDispatch(["setup", "refresh"], t.deps)).toBe(1);
    expect(t.text()).toContain("There is no earlier adopted release to roll back to");
  });

  it("refuses, changing nothing, in a build with no transport to the install service", async () => {
    const t = harness();
    expect(await setupDispatch(["setup", "refresh"], t.deps)).toBe(1);
    expect(t.errors()).toContain("cannot reach the install service");
  });
});

describe("warden setup door reissue <e-mail>", () => {
  it("needs the address, and refuses a malformed one before any AWS call past the identity read", async () => {
    const t = harness();
    expect(await setupDispatch(["setup", "door", "reissue"], t.deps)).toBe(64);
    expect(t.errors()).toContain("name the person's e-mail address");
    const u = harness();
    expect(await setupDispatch(["setup", "door", "reissue", "not-an-address"], u.deps)).toBe(1);
    expect(u.errors()).toContain("not an e-mail address a sign-in can have");
    const asked = (u.deps.loader as ReturnType<typeof vi.fn>).mock.calls.map((c) => c[0]);
    expect(asked).not.toContain("@aws-sdk/client-cognito-identity-provider");
  });

  it("takes one address and no second positional word", async () => {
    const t = harness();
    expect(await setupDispatch(["setup", "door", "reissue", "a@example.com", "b@example.com"], t.deps)).toBe(64);
  });
});
