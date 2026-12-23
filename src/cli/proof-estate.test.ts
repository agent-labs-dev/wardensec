import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { chainHashOf } from "../authority/run-facts.js";
import { Bucket, release, stock } from "../gate/__fixtures__/stocked.js";
import { brokerEstate } from "../proof/live/estate.js";
import { type LedgerStreams, lastGreen, releaseFacts } from "./proof-estate.js";

// The ledger's newest green run and the running release's facts, read through plain ports.

const ULID = (n: number): string => `0${"0".repeat(9)}${"ABCDEFGHJKMNPQRSTVWXYZ0123456789"[n]}${"0".repeat(15)}`;
const hex = (s: string): string => createHash("sha256").update(s).digest("hex");

function record(id: string, state: string): string {
  const prev = "0".repeat(64);
  const report = hex(`report-${id}`);
  return JSON.stringify({
    run_id: id,
    state,
    report_hash: report,
    prev_chain_hash: prev,
    chain_hash: chainHashOf(prev, report, id),
    counts: { open_critical: 0, by_severity: {} },
  });
}

function streams(byPrefix: Record<string, { name: string; state: string; at: number }[]>): {
  port: LedgerStreams;
  read: string[];
} {
  const read: string[] = [];
  const all = Object.values(byPrefix).flat();
  return {
    read,
    port: {
      newest: (prefix, limit) => Promise.resolve((byPrefix[prefix] ?? []).slice(0, limit).map((s) => s.name)),
      first: (name) => {
        read.push(name);
        const s = all.find((x) => x.name === name);
        return Promise.resolve(
          s === undefined ? null : { message: record(s.name.split("/").pop() as string, s.state), ingested_at: s.at },
        );
      },
    },
  };
}

describe("the newest green run of a profile", () => {
  const AT = Date.parse("2026-11-02T06:30:00Z");

  it("walks newest first and stops at the first run whose ledger record says COMPLETE", async () => {
    const full = [
      { name: `wardensec/${ULID(3)}`, state: "FAILED", at: AT + 3000 },
      { name: `wardensec/${ULID(2)}`, state: "COMPLETE", at: AT },
      { name: `wardensec/${ULID(1)}`, state: "COMPLETE", at: AT - 1000 },
    ];
    const s = streams({ "wardensec/0": full });
    expect(await lastGreen(s.port, "wardensec", "full")).toBe("2026-11-02T06:30:00Z");
    expect(s.read).toEqual([full[0]?.name, full[1]?.name]);
  });

  it("asks the log profile's own streams, and answers null when none is green or none exists", async () => {
    const s = streams({
      "wardensec/log/": [{ name: `wardensec/log/${ULID(2)}`, state: "PARTIAL", at: AT }],
    });
    expect(await lastGreen(s.port, "wardensec", "log")).toBeNull();
    expect(await lastGreen(s.port, "wardensec", "full")).toBeNull();
  });

  it("does not take a record that is not a ledger record for a green run", async () => {
    const port: LedgerStreams = {
      newest: () => Promise.resolve(["wardensec/x"]),
      first: () => Promise.resolve({ message: '{"state":"COMPLETE"}', ingested_at: AT }),
    };
    expect(await lastGreen(port, "wardensec", "full")).toBeNull();
  });
});

describe("the running release's facts", () => {
  it("reads the version, commit, image digest and a signature's hash from the loaded release, each object hashed", async () => {
    const bucket = new Bucket();
    const r = release();
    stock(bucket, r, []);
    const f = await releaseFacts((k) => bucket.get(k), r.sha);
    expect(f.version).toBe(r.m.release);
    expect(f.commit).toBe(r.m.commit);
    expect(f.image_index).toBe(r.m.image.index);
    expect(f.release_sig).toMatch(/^[0-9a-f]{64}$/);
  });

  it("refuses an unknown release, an unstocked one and a release.txt that is not the release's hash", async () => {
    const bucket = new Bucket();
    const r = release();
    await expect(releaseFacts((k) => bucket.get(k), "no")).rejects.toThrow(/does not know which release/);
    await expect(releaseFacts((k) => bucket.get(k), r.sha)).rejects.toThrow(/not loaded/);
    stock(bucket, r, []);
    bucket.objects.set(`sha256/${r.sha}`, new TextEncoder().encode("tampered"));
    await expect(releaseFacts((k) => bucket.get(k), r.sha)).rejects.toThrow(/not the running release's/);
  });
});

describe("brokerEstate.lite", () => {
  it("preserves credential expiration for both hub and spoke sessions so EKS tokens never outlive them", async () => {
    const hubExp = new Date("2026-11-02T07:09:00.000Z");
    const spokeExp = new Date("2026-11-02T07:15:00.000Z");
    const estate = await brokerEstate({
      home_region: "eu-west-1",
      partition: "aws",
      broker: {
        hub: () => Promise.resolve({ account: "111122223333" as never }) as never,
        spoke: () => Promise.resolve({ status: "OK" }) as never,
        scope: () => null,
        session: (account) =>
          (account === "111122223333"
            ? { kind: "hub", credentials: undefined }
            : {
                kind: "spoke",
                credentials: () =>
                  Promise.resolve({
                    accessKeyId: "ASIASPOKE00000000001",
                    secretAccessKey: "secret-spoke",
                    sessionToken: "tok-spoke",
                    expiration: spokeExp,
                  }),
              }) as never,
      },
      clients: {
        client: () =>
          ({
            config: {
              credentials: () =>
                Promise.resolve({
                  accessKeyId: "ASIAHUB0000000000001",
                  secretAccessKey: "secret-hub",
                  sessionToken: "tok-hub",
                  expiration: hubExp,
                }),
            },
          }) as never,
      },
    });
    expect((await estate.lite("111122223333")).expiration).toEqual(hubExp);
    expect((await estate.lite("222222222222")).expiration).toEqual(spokeExp);
  });
});
