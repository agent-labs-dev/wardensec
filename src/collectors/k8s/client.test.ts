import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { FakeTransport } from "./__fixtures__/cluster.js";
import {
  assertReadablePath,
  buildQuery,
  decodeResponse,
  InClusterTransport,
  K8sApiError,
  K8sPathError,
  listAll,
} from "./client.js";

describe("assertReadablePath", () => {
  it("accepts the read set", () => {
    for (const p of ["/api/v1/pods", "/apis/apps/v1/deployments", "/apis", "/api", "/metrics", "/version", "/readyz"]) {
      expect(() => assertReadablePath(p)).not.toThrow();
    }
  });

  it("refuses secrets, subresources, token requests and malformed paths before any I/O", () => {
    const refused = [
      "/api/v1/secrets",
      "/api/v1/namespaces/kube-system/secrets",
      "/api/v1/namespaces/a/pods/b/exec",
      "/api/v1/namespaces/a/pods/b/log",
      "/api/v1/namespaces/a/pods/b/portforward",
      "/api/v1/nodes/n/proxy",
      "/api/v1/namespaces/a/serviceaccounts/s/token",
      "/apis/authentication.k8s.io/v1/tokenreviews",
      "/api/v1/SECRETS",
      "/healthz",
      "/api/v1/pods?watch=true",
      "api/v1/pods",
      "/api/../etc",
      "/api//v1/pods",
    ];
    for (const p of refused) expect(() => assertReadablePath(p), p).toThrow(K8sPathError);
  });
});

describe("buildQuery / decodeResponse", () => {
  it("sorts and encodes query parameters", () => {
    expect(buildQuery(undefined)).toBe("");
    expect(buildQuery({})).toBe("");
    expect(buildQuery({ limit: "500", continue: "a b" })).toBe("?continue=a%20b&limit=500");
  });

  it("parses JSON bodies, keeps text only for 2xx text responses, tolerates malformed JSON", () => {
    const j = decodeResponse(200, "application/json", Buffer.from('{"items":[]}'));
    expect(j.body).toEqual({ items: [] });
    expect(j.text).toBeUndefined();
    expect(j.sha256).toMatch(/^[0-9a-f]{64}$/);
    const t = decodeResponse(200, "text/plain", Buffer.from("a_total 1\n"));
    expect(t.text).toBe("a_total 1\n");
    expect(t.body).toBeUndefined();
    const bad = decodeResponse(500, "text/plain", Buffer.from("upstream error"));
    expect(bad.text).toBeUndefined();
    const broken = decodeResponse(200, "application/json", Buffer.from("{oops"));
    expect(broken.body).toBeUndefined();
  });
});

describe("listAll", () => {
  const items = Array.from({ length: 5 }, (_, i) => ({ metadata: { name: `p${i}` } }));

  it("drains limit/continue pages to exhaustion and streams every page", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items);
    const pages: number[] = [];
    const out = await listAll(t, "/api/v1/pods", { limit: 2, onPage: (p) => void pages.push(p.items.length) });
    expect(out).toMatchObject({ pages: 3, items: 5, api_calls: 3, exhausted: true });
    expect(pages).toEqual([2, 2, 1]);
    expect(t.queriesFor("/api/v1/pods")).toEqual(["?limit=2", "?continue=c2&limit=2", "?continue=c4&limit=2"]);
  });

  it("ends unexhausted on an expired continue token (410)", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items).fault("/api/v1/pods", { expireContinue: true });
    const out = await listAll(t, "/api/v1/pods", { limit: 2, onPage: () => true });
    expect(out).toMatchObject({ pages: 1, items: 2, api_calls: 2, exhausted: false });
  });

  it("stops when a page consumer declines the next page", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items);
    const out = await listAll(t, "/api/v1/pods", { limit: 2, onPage: () => false });
    expect(out).toMatchObject({ pages: 1, exhausted: false });
  });

  it("returns a K8sApiError with the status on 403 and 404, keeping the call counted", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items).fault("/api/v1/pods", { status: 403 });
    const denied = await listAll(t, "/api/v1/pods", { onPage: () => true });
    expect(denied.error).toBeInstanceOf(K8sApiError);
    expect(denied).toMatchObject({ exhausted: false, api_calls: 1, pages: 0, error: { status: 403 } });
    const missing = await listAll(new FakeTransport(), "/api/v1/pods", { onPage: () => true });
    expect(missing.error?.status).toBe(404);
  });

  it("keeps the pages received before a mid-list failure", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items);
    let n = 0;
    t.get = (path, query, opts) => {
      n += 1;
      if (n === 2) return Promise.resolve({ status: 500, bytes: 0, sha256: "0".repeat(64), body: undefined });
      return FakeTransport.prototype.get.call(t, path, query, opts);
    };
    const out = await listAll(t, "/api/v1/pods", { limit: 2, onPage: () => true });
    expect(out).toMatchObject({ pages: 1, items: 2, api_calls: 2, exhausted: false, error: { status: 500 } });
  });
});

describe("InClusterTransport", () => {
  it("needs the in-cluster environment", async () => {
    await expect(InClusterTransport.fromEnv({}, tmpdir())).rejects.toThrow(/not in cluster/);
  });

  it("refuses a secrets path before touching the network or the token", async () => {
    const dir = makeTempDir("warden-sa-");
    writeFileSync(join(dir, "token"), "projected-token");
    const t = new InClusterTransport({
      host: "127.0.0.1",
      port: 1,
      ca: Buffer.alloc(0),
      tokenFile: join(dir, "token"),
    });
    await expect(t.get("/api/v1/namespaces/wardensec/secrets")).rejects.toBeInstanceOf(K8sPathError);
    await expect(t.get("/api/v1/pods/x/exec")).rejects.toBeInstanceOf(K8sPathError);
  });
});
