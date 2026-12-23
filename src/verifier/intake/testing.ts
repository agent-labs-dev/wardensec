// In-memory stand-ins for the intake's ports, shared by its tests. Not part of the verifier's zip (tests only import
// it; tools/verifier-imports.test.ts refuses any path the entry does not reach).
import { gzipSync } from "node:zlib";
import { parseUnknown } from "../../json/parse.js";
import type { IntakeStore, LaneReader, PutOutcome, SwapOutcome } from "./event-index.js";

const A = "111122223333";
const ID = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

type Env = Record<string, unknown>;

export function envelope(over: Env = {}, detail: Env = {}): Env {
  return {
    version: "0",
    id: "6f1e2d3c-0000-4000-8000-000000000001",
    "detail-type": "AWS API Call via CloudTrail",
    source: "aws.iam",
    account: A,
    time: "2026-10-22T10:00:05Z",
    region: "us-east-1",
    resources: [],
    detail: {
      eventVersion: "1.09",
      eventTime: "2026-10-22T10:00:01Z",
      eventSource: "iam.amazonaws.com",
      eventName: "CreateAccessKey",
      awsRegion: "us-east-1",
      eventID: ID,
      recipientAccountId: A,
      userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${A}:user/a`, accountId: A },
      ...detail,
    },
    ...over,
  };
}

/** A fake port's answer: the value, or the rejection of what the body threw. */
export function settle<T>(f: () => T): Promise<T> {
  try {
    return Promise.resolve(f());
  } catch (e) {
    return Promise.reject(e);
  }
}

export class MemoryStore implements IntakeStore {
  readonly objects = new Map<string, { text: string; etag: string }>();
  private n = 0;
  failPut: ((key: string) => boolean) | null = null;
  failList = false;
  failGet = false;

  putIfAbsent(key: string, body: string): Promise<PutOutcome> {
    return settle(() => {
      if (this.failPut?.(key)) throw new Error("put failed");
      if (this.objects.has(key)) return "exists";
      this.objects.set(key, { text: body, etag: `e${++this.n}` });
      return "ok";
    });
  }
  putIfMatch(key: string, body: string, etag: string): Promise<SwapOutcome> {
    return settle(() => {
      if (this.failPut?.(key)) throw new Error("put failed");
      const o = this.objects.get(key);
      if (o === undefined) return "absent";
      if (o.etag !== etag) return "changed";
      this.objects.set(key, { text: body, etag: `e${++this.n}` });
      return "ok";
    });
  }
  get(key: string): Promise<{ text: string; etag: string } | null> {
    return settle(() => {
      if (this.failGet) throw new Error("get failed");
      return this.objects.get(key) ?? null;
    });
  }
  list(prefix: string): Promise<readonly string[]> {
    return settle(() => {
      if (this.failList) throw new Error("list failed");
      return [...this.objects.keys()].filter((k) => k.startsWith(prefix));
    });
  }
}

export class MemoryLane implements LaneReader {
  readonly objects = new Map<string, Uint8Array>();
  gets = 0;
  failGet = false;

  list(prefix: string): Promise<readonly string[]> {
    return settle(() => {
      return [...this.objects.keys()].filter((k) => k.startsWith(prefix));
    });
  }
  get(key: string): Promise<Uint8Array> {
    return settle(() => {
      this.gets++;
      const o = this.objects.get(key);
      if (this.failGet || o === undefined) throw new Error("no such key");
      return o;
    });
  }

  /** A drain object as writes it: events/<hour>/<YYYYMMDDTHHMMSSZ>-<hex>-<n>.ndjson.gz, one envelope per line. */
  putEvents(atMs: number, bodies: readonly string[], seq = 0): string {
    const key = `events/${hour(atMs)}${stamp(atMs)}-0a0b0c0d-${String(seq).padStart(4, "0")}.ndjson.gz`;
    const lines = bodies.map((b) =>
      JSON.stringify({ v: 1, queue: "lane", message_id: "m", omitted: [], event: parseUnknown(b) }),
    );
    this.objects.set(key, gzipSync(lines.join("\n")));
    return key;
  }

  /** A cycle receipt as the drain writes it, with `receive_fault` when the cycle failed a receive. */
  putReceipt(
    atMs: number,
    fault: { class: string; priority: number; lane: number } | null,
    suffix = "0a0b0c0d",
  ): string {
    const key = `lane/receipts/${hour(atMs)}${stamp(atMs)}-${suffix}.json`;
    const failed = fault === null ? 0 : fault.priority + fault.lane;
    const r = {
      cycle_id: `${stamp(atMs)}-${suffix}`,
      faults: { delete: 0, fetch: 0, persist: 0, receive: failed },
      received: 0,
      ...(fault === null ? {} : { receive_fault: fault }),
    };
    this.objects.set(key, Buffer.from(JSON.stringify(r), "utf8"));
    return key;
  }

  /** A drain reject object: the body kept as base64. */
  putRejects(atMs: number, bodies: readonly string[], seq = 0): string {
    const key = `lane/rejects/${hour(atMs)}${stamp(atMs)}-0a0b0c0d-${String(seq).padStart(4, "0")}.ndjson.gz`;
    const lines = bodies.map((b) =>
      JSON.stringify({
        v: 1,
        queue: "lane",
        message_id: "m",
        reason: "region_scope",
        bytes: b.length,
        body_b64: Buffer.from(b, "utf8").toString("base64"),
      }),
    );
    this.objects.set(key, gzipSync(lines.join("\n")));
    return key;
  }
}

function hour(ms: number): string {
  return `${new Date(ms).toISOString().slice(0, 13).replace(/-/g, "/").replace("T", "/")}/`;
}

function stamp(ms: number): string {
  return `${new Date(ms).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z`;
}
