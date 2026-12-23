import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import type { DynamoDbClient } from "../awslite/svc/dynamodb.js";
import { ProofClientError } from "../proof/live/runner-client.js";
import { ATTESTOR_FUNCTION, RUNNER_FUNCTION } from "../proof/module/names.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { diskFiles, type HubAws, hubClientPorts, proofLog, terminalWho } from "./proof-live.js";

// The terminal's hub ports over stubbed calls: nothing here reaches AWS or the Proof log.

const ACCOUNT = "111122223333";
const dynamo: DynamoDbClient = { getItem: () => Promise.resolve(null), putItem: () => Promise.resolve(true) };

function aws(over: Partial<HubAws> = {}): HubAws & { invoked: [string, string][]; got: [string, string][] } {
  const invoked: [string, string][] = [];
  const got: [string, string][] = [];
  return {
    account: ACCOUNT,
    region: "eu-west-1",
    caller: `arn:aws:sts::${ACCOUNT}:assumed-role/KeeperOps/alice`,
    dynamo,
    invoke: (fn, payload) => {
      invoked.push([fn, payload]);
      return Promise.resolve({ error: null, body: Buffer.from('{"op":"seal","run":"r7k2m9q4"}') });
    },
    getObject: (bucket, key) => {
      got.push([bucket, key]);
      return Promise.resolve(null);
    },
    ...over,
    invoked,
    got,
  };
}

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("cli/proof-live: the hub ports", () => {
  it("invokes a module function with its JSON payload and returns its parsed answer", async () => {
    const a = aws();
    const p = hubClientPorts(a);
    expect(await p.invoke.invoke(ATTESTOR_FUNCTION, { op: "seal", run: "r7k2m9q4" })).toEqual({
      op: "seal",
      run: "r7k2m9q4",
    });
    expect(a.invoked).toEqual([[ATTESTOR_FUNCTION, '{"op":"seal","run":"r7k2m9q4"}']]);
  });

  it("refuses a function error and an answer that is not JSON", async () => {
    const failed = hubClientPorts(
      aws({ invoke: () => Promise.resolve({ error: "Unhandled", body: Buffer.from('{"errorMessage":"x"}') }) }),
    );
    await expect(failed.invoke.invoke(RUNNER_FUNCTION, { run: "r7k2m9q4" })).rejects.toThrow(ProofClientError);
    await expect(failed.invoke.invoke(RUNNER_FUNCTION, { run: "r7k2m9q4" })).rejects.toThrow(/failed \(Unhandled\)/);
    const garbled = hubClientPorts(
      aws({ invoke: () => Promise.resolve({ error: null, body: Buffer.from("<html>") }) }),
    );
    await expect(garbled.invoke.invoke(RUNNER_FUNCTION, { run: "r7k2m9q4" })).rejects.toThrow(/not JSON/);
  });

  it("reads only the hub's own proof records bucket", async () => {
    const a = aws();
    const p = hubClientPorts(a);
    expect(p.records.bucket).toBe(`wardensec-proof-${ACCOUNT}-eu-west-1`);
    expect(await p.records.get("records/r7k2m9q4/sealed.json")).toBeNull();
    expect(a.got).toEqual([[`wardensec-proof-${ACCOUNT}-eu-west-1`, "records/r7k2m9q4/sealed.json"]]);
  });

  it("names the caller in words the runner client accepts", () => {
    expect(terminalWho(`arn:aws:sts::${ACCOUNT}:assumed-role/KeeperOps/alice`)).toBe(
      "approver terminal (KeeperOps/alice)",
    );
    expect(terminalWho(`arn:aws:iam::${ACCOUNT}:user/bob`)).toBe("approver terminal (bob)");
    expect(terminalWho("nonsense")).toBe("approver terminal");
    const long = terminalWho(`arn:aws:sts::${ACCOUNT}:assumed-role/${"R".repeat(64)}/${"s".repeat(64)}`);
    expect(long.length).toBeLessThanOrEqual(80);
    expect(terminalWho(`arn:aws:sts::${ACCOUNT}:assumed-role/Ops/a\nb'c`)).toMatch(/^[A-Za-z0-9 ._@:+=,/()-]+$/);
  });

  it("posts publish and withdraw to the Proof log over HTTPS only", async () => {
    const sent: { host: string; path: string; body: string }[] = [];
    const log = proofLog((req) => {
      sent.push({ host: req.host, path: req.path, body: req.body.toString("utf8") });
      return Promise.resolve({ status: 201, headers: {}, body: Buffer.from('{"ok":true}') });
    });
    expect(await log.post("/publish", '{"a":1}')).toEqual({ status: 201, body: '{"ok":true}' });
    expect(sent).toEqual([{ host: "wardensec.ai", path: "/proof/log/v1/publish", body: '{"a":1}' }]);
    expect(() => proofLog(undefined, "http://wardensec.ai/proof/log/v1")).toThrow(/HTTPS only/);
  });
});

describe("cli/proof-live: files on the approver's machine", () => {
  it("reads a missing file as null and never writes over a file", () => {
    const d = makeTempDir("proof-live-");
    dirs.push(d);
    const f = join(d, "r7k2m9q4.wdproof");
    expect(diskFiles.read(f)).toBeNull();
    diskFiles.writeNew(f, Buffer.from("first"));
    expect(Buffer.from(diskFiles.read(f) as Uint8Array).toString()).toBe("first");
    expect(() => diskFiles.writeNew(f, Buffer.from("second"))).toThrow(/EEXIST/);
    writeFileSync(join(d, "other"), "x");
    expect(readFileSync(f, "utf8")).toBe("first");
  });
});
