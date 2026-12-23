import { describe, expect, it } from "vitest";
import type { HttpRequest, Transport } from "../../awslite/http.js";
import { CANARY_NS, PROOF_NS } from "../cluster/names.js";
import type { KubeObject } from "../cluster/rbac.js";
import { lazyProofKube, ProofKube, RUN_KINDS } from "./kube.js";

const RUN = "r7k2m9qa";

function server(handle: (req: HttpRequest) => { status: number; body?: unknown }): {
  transport: Transport;
  seen: HttpRequest[];
} {
  const seen: HttpRequest[] = [];
  return {
    seen,
    transport: (req) => {
      seen.push(req);
      const r = handle(req);
      return Promise.resolve({
        status: r.status,
        headers: {},
        body: Buffer.from(r.body === undefined ? "" : JSON.stringify(r.body)),
      });
    },
  };
}
const kube = (s: ReturnType<typeof server>, over: Partial<ConstructorParameters<typeof ProofKube>[0]> = {}) =>
  new ProofKube({
    transport: s.transport,
    host: "api.example.test",
    token: () => Promise.resolve("tok"),
    sleep: () => Promise.resolve(),
    ...over,
  });

const pod = (ns: string, name: string): KubeObject => ({
  apiVersion: "v1",
  kind: "Pod",
  metadata: { name, namespace: ns, labels: { "wardensec-proof": RUN } },
});

describe("the lister's cluster list", () => {
  it("lists each kind the pack makes by the run's label and returns what carries it, with the bearer token", async () => {
    const s = server((req) => {
      if (req.path === "/api/v1/pods")
        return {
          status: 200,
          body: {
            items: [{ metadata: { name: "p", namespace: "ns", labels: { "wardensec-proof": RUN, other: "x" } } }],
            metadata: {},
          },
        };
      if (req.path.includes("validatingadmissionpolicies")) return { status: 404 };
      return { status: 200, body: { items: [], metadata: {} } };
    });
    const got = await kube(s).labelled("arn:aws:eks:eu-west-1:444455556666:cluster/prod", RUN);
    expect(got).toEqual([
      {
        cluster: "arn:aws:eks:eu-west-1:444455556666:cluster/prod",
        kind: "Pod",
        namespace: "ns",
        name: "p",
        labels: { "wardensec-proof": RUN, other: "x" },
      },
    ]);
    expect(s.seen.every((r) => r.method === "GET" && r.headers.authorization === "Bearer tok")).toBe(true);
    expect(
      s.seen.every((r) => decodeURIComponent(r.queryString).includes(`labelSelector=wardensec-proof=${RUN}`)),
    ).toBe(true);
    // Secrets are not among the kinds: a list of them would carry their data.
    expect(RUN_KINDS.map((k) => k.kind as string)).not.toContain("Secret");
    expect(s.seen.some((r) => r.path.endsWith("/secrets"))).toBe(false);
  });

  it("follows a continue token and refuses a forbidden session or a list that is not one", async () => {
    let n = 0;
    const paged = server((req) => {
      if (req.path !== "/api/v1/pods") return { status: 200, body: { items: [], metadata: {} } };
      n += 1;
      return n === 1
        ? { status: 200, body: { items: [{ metadata: { name: "a" } }], metadata: { continue: "c1" } } }
        : { status: 200, body: { items: [{ metadata: { name: "b" } }], metadata: {} } };
    });
    expect((await kube(paged).labelled("c", RUN)).map((o) => o.name)).toEqual(["a", "b"]);
    await expect(kube(server(() => ({ status: 403 }))).labelled("c", RUN)).rejects.toThrow(/KUBE_FORBIDDEN/);
    await expect(kube(server(() => ({ status: 200, body: { nope: 1 } }))).labelled("c", RUN)).rejects.toThrow(
      /KUBE_BAD_RESPONSE/,
    );
  });
});

describe("the canary's cluster port", () => {
  it("creates and removes only a Pod or Service in the two proof namespaces, and refuses anything else before a request", async () => {
    const s = server((req) => ({ status: req.method === "POST" ? 201 : 200, body: {} }));
    const c = kube(s).canary();
    await c.create([pod(PROOF_NS, "wdp-r7k2m9qa-canary")]);
    await c.remove([pod(CANARY_NS, "wdp-r7k2m9qa-canary-target")]);
    expect(s.seen.map((r) => `${r.method} ${r.path}`)).toEqual([
      `POST /api/v1/namespaces/${PROOF_NS}/pods`,
      `DELETE /api/v1/namespaces/${CANARY_NS}/pods/wdp-r7k2m9qa-canary-target`,
    ]);
    await expect(c.create([pod("kube-system", "x")])).rejects.toThrow(/not in a proof namespace/);
    await expect(c.create([{ ...pod(PROOF_NS, "x"), kind: "Secret" }])).rejects.toThrow(/not a canary kind/);
    await expect(c.create([{ ...pod(PROOF_NS, "x"), apiVersion: "apps/v1" }])).rejects.toThrow(/not a canary kind/);
    expect(s.seen).toHaveLength(2);
  });

  it("reads the Service's cluster IP and the backend pod's IP, and the probe pod's termination message once it ends", async () => {
    let polls = 0;
    const s = server((req) => {
      if (req.path === `/api/v1/namespaces/${CANARY_NS}/services`)
        return { status: 200, body: { items: [{ spec: { clusterIP: "10.100.0.9" } }] } };
      if (req.path === `/api/v1/namespaces/${CANARY_NS}/pods`)
        return { status: 200, body: { items: [{ status: { podIP: "10.0.5.7" } }] } };
      if (req.path === `/api/v1/namespaces/${PROOF_NS}/pods/wdp-r7k2m9qa-canary`) {
        polls += 1;
        return polls < 3
          ? { status: 200, body: { status: { containerStatuses: [{ state: { running: {} } }] } } }
          : {
              status: 200,
              body: { status: { containerStatuses: [{ state: { terminated: { message: '{"v":1}' } } }] } },
            };
      }
      return { status: 404 };
    });
    const c = kube(s).canary();
    expect(await c.addresses(RUN)).toEqual({ service: "10.100.0.9", pod: "10.0.5.7" });
    expect(await c.terminationMessage(PROOF_NS, "wdp-r7k2m9qa-canary")).toBe('{"v":1}');
    expect(polls).toBe(3);
    await expect(c.terminationMessage("default", "x")).rejects.toThrow(/not a canary pod/);
  });

  it("gives up on a pod that never ends, with null rather than a result", async () => {
    let now = 0;
    const s = server(() => ({ status: 200, body: { status: { containerStatuses: [{ state: { running: {} } }] } } }));
    const c = kube(s, {
      now: () => now,
      sleep: () => {
        now += 60_000;
        return Promise.resolve();
      },
    }).canary();
    expect(await c.terminationMessage(PROOF_NS, "wdp-r7k2m9qa-canary")).toBeNull();
  });

  it("opens the cluster only when a call first needs it", async () => {
    let opened = 0;
    const s = server(() => ({ status: 200, body: { items: [] } }));
    const lazy = lazyProofKube(() => {
      opened += 1;
      return Promise.resolve(kube(s));
    });
    expect(opened).toBe(0);
    await lazy.labelled("c", RUN);
    await lazy.canary().remove([]);
    expect(opened).toBe(2);
  });
});
