import { describe, expect, it } from "vitest";
import { AwsError } from "../awslite/http.js";
import { CLUSTER_KEY, clusterRecordBytes, parseClusterRecord } from "../install/kube/cluster-record.js";
import type { ControllersRecord } from "../install/kube/controllers.js";
import { type ClusterRecordDeps, recordControllers, writeClusterRecord } from "./cluster-endpoint.js";

// the head's one writer of gate/cluster.json. Write-once when absent, nothing when unchanged, IfMatch when EKS says
// otherwise, and nothing at all for an answer the readers would refuse.

const ARN = "arn:aws:eks:eu-west-1:111122223333:cluster/prod-eks";
const PEM = (n: string) => Buffer.from(`-----BEGIN CERTIFICATE-----\nMIIB${n}==\n-----END CERTIFICATE-----\n`);

function fake(o: { endpoint?: string | null; ca?: Buffer | null; arn?: string } = {}) {
  const objects = new Map<string, { body: Uint8Array; etag: string }>();
  const puts: string[] = [];
  let n = 0;
  const cluster = {
    arn: o.arn ?? ARN,
    endpoint: o.endpoint === undefined ? "https://ABC.gr7.eu-west-1.eks.amazonaws.com" : o.endpoint,
    certificateAuthority: o.ca === undefined ? PEM("one") : o.ca,
  };
  const deps = {
    bucket: "wardensec-release-111122223333-abcd2345",
    clusterArn: ARN,
    eks: { describeCluster: async (name: string) => ({ ...cluster, name }) },
    s3: {
      async getObject(_b: string, key: string) {
        await Promise.resolve();
        const held = objects.get(key);
        if (held === undefined) throw new AwsError("s3", "GetObject", "client" as never, 404, "NoSuchKey", null);
        return { body: Buffer.from(held.body), etag: held.etag };
      },
      async putObjectIfAbsent(_b: string, key: string, body: Uint8Array) {
        await Promise.resolve();
        puts.push(`absent ${key}`);
        if (objects.has(key)) return { ok: false, reason: "exists" };
        objects.set(key, { body, etag: `"e${++n}"` });
        return { ok: true };
      },
      async putObjectIfMatch(_b: string, key: string, body: Uint8Array, etag: string) {
        await Promise.resolve();
        puts.push(`match ${key} ${etag}`);
        if (objects.get(key)?.etag !== etag) return { ok: false, reason: "changed" };
        objects.set(key, { body, etag: `"e${++n}"` });
        return { ok: true };
      },
    },
  } as unknown as ClusterRecordDeps;
  return { deps, objects, puts, cluster };
}

describe("writeClusterRecord", () => {
  it("writes once, leaves an unchanged record, and replaces a rotated CA only over what it read", async () => {
    const f = fake();
    expect(await writeClusterRecord(f.deps)).toBe("written");
    const rec = parseClusterRecord(f.objects.get(CLUSTER_KEY)?.body as Uint8Array);
    expect(rec).toEqual({
      v: 1,
      cluster_arn: ARN,
      endpoint: "https://ABC.gr7.eu-west-1.eks.amazonaws.com",
      certificate_authority: PEM("one").toString("base64"),
    });
    expect(await writeClusterRecord(f.deps)).toBe("unchanged");
    f.cluster.certificateAuthority = PEM("two");
    expect(await writeClusterRecord(f.deps)).toBe("replaced");
    expect(f.puts).toEqual([`absent ${CLUSTER_KEY}`, `match ${CLUSTER_KEY} "e1"`]);
    expect(parseClusterRecord(f.objects.get(CLUSTER_KEY)?.body as Uint8Array)?.certificate_authority).toBe(
      PEM("two").toString("base64"),
    );
  });

  // A replace the bucket refuses is its own word, never "unread", so the caller can count it.
  it("answers refused when the bucket denies the write, absent or replace", async () => {
    const denied = () => new AwsError("s3", "PutObject", "client" as never, 403, "AccessDenied", null);
    const f = fake();
    f.deps.s3.putObjectIfAbsent = () => Promise.reject(denied());
    expect(await writeClusterRecord(f.deps)).toBe("refused");
    const g = fake();
    expect(await writeClusterRecord(g.deps)).toBe("written");
    g.cluster.certificateAuthority = PEM("two");
    g.deps.s3.putObjectIfMatch = () => Promise.reject(denied());
    expect(await writeClusterRecord(g.deps)).toBe("refused");
    // Any other failure of the put is still unread.
    g.deps.s3.putObjectIfMatch = () =>
      Promise.reject(new AwsError("s3", "PutObject", "server" as never, 500, "InternalError", null));
    expect(await writeClusterRecord(g.deps)).toBe("unread");
  });

  it("writes nothing for a cluster without an endpoint, another cluster, or a CA that is not a PEM", async () => {
    for (const o of [{ endpoint: null }, { ca: null }, { arn: `${ARN}x` }, { ca: Buffer.from("not a cert") }]) {
      const f = fake(o);
      expect(await writeClusterRecord(f.deps)).toBe("unread");
      expect(f.puts).toEqual([]);
    }
  });
});

// The controllers' last measurement lives in the same record, the one key the gate may replace: the bell's endpoint
// write keeps it, and the measurement's write keeps the endpoint and CA.
describe("the controllers' measurement in the cluster record", () => {
  const settled = { state: "settled", object: null, reason: null } as const;
  const measured: ControllersRecord = {
    kube_plan_sha256: "a".repeat(64),
    measured_at: "2026-10-29T10:00:00.000Z",
    waited_s: 2,
    eso: settled,
    lbc: { state: "not_reconciling", object: "TargetGroupBinding wardensec-console", reason: null },
  };
  const read = (f: ReturnType<typeof fake>) => parseClusterRecord(f.objects.get(CLUSTER_KEY)?.body as Uint8Array);

  it("is written over the record the bell wrote, IfMatch, and kept by the bell's next write and a CA rotation", async () => {
    const f = fake();
    expect(await writeClusterRecord(f.deps)).toBe("written");
    expect(await recordControllers(f.deps, measured)).toBe("replaced");
    expect(f.puts.at(-1)).toMatch(/^match gate\/cluster\.json /);
    expect(read(f)).toMatchObject({ cluster_arn: ARN, controllers: measured });
    expect(await writeClusterRecord(f.deps)).toBe("unchanged");
    f.cluster.certificateAuthority = PEM("two");
    expect(await writeClusterRecord(f.deps)).toBe("replaced");
    expect(read(f)).toMatchObject({ certificate_authority: PEM("two").toString("base64"), controllers: measured });
  });

  it("writes nothing with no endpoint record to keep, for another cluster's record, or for a measurement outside its shape", async () => {
    const f = fake();
    expect(await recordControllers(f.deps, measured)).toBe("unread");
    expect(f.objects.has(CLUSTER_KEY)).toBe(false);
    expect(await writeClusterRecord(f.deps)).toBe("written");
    const bad = { ...measured, eso: { state: "fine", object: null, reason: null } } as unknown as ControllersRecord;
    expect(await recordControllers(f.deps, bad)).toBe("unread");
    const other = fake();
    await writeClusterRecord(other.deps);
    expect(await recordControllers({ ...other.deps, clusterArn: `${ARN}x` }, measured)).toBe("unread");
  });

  it("is parsed strictly: four fields, or the four and a well-formed measurement, nothing else", () => {
    const base = { v: 1, cluster_arn: ARN, endpoint: "https://x.example", certificate_authority: "Y2E=" };
    const bytes = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
    expect(parseClusterRecord(bytes(base))).toEqual(base);
    expect(parseClusterRecord(bytes({ ...base, controllers: measured }))).toEqual({ ...base, controllers: measured });
    for (const controllers of [
      null,
      { ...measured, extra: 1 },
      { ...measured, measured_at: "yesterday" },
      { ...measured, eso: { state: "settled", object: "Secret wardensec", reason: null } },
      { ...measured, eso: { state: "not_ready", object: null, reason: "two words" } },
    ]) {
      expect(parseClusterRecord(bytes({ ...base, controllers })), JSON.stringify(controllers)).toBeNull();
    }
    expect(clusterRecordBytes({ ...base, controllers: measured }).length).toBeGreaterThan(
      clusterRecordBytes(base).length,
    );
  });
});
