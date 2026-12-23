import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import { type AddressInfo, type Server as TcpServer, connect as tcpConnect, createServer as tcpServer } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import type { HttpRequest, HttpResponse, Transport } from "../../awslite/http.js";
import {
  collectionPath,
  endpointOf,
  FIELD_MANAGER,
  fence,
  KUBE_KINDS,
  KubeClient,
  KubeClientError,
  kubeTransport,
  objectPath,
  refOf,
} from "./client.js";

// The hands' Kubernetes client. A fake transport records each request; one case runs the real TLS transport
// against a loopback server to show the cluster CA is the only root.

const TLS = join(fileURLToPath(new URL(".", import.meta.url)), "../../awslite/__fixtures__/tls");

const cm = (over: Record<string, unknown> = {}) => ({
  apiVersion: "v1",
  kind: "ConfigMap",
  metadata: { name: "wardensec-config-0123456789abcdef", namespace: "wardensec" },
  data: { a: "b" },
  ...over,
});

function recording(answers: Array<{ status: number; body: unknown }>): { t: Transport; seen: HttpRequest[] } {
  const seen: HttpRequest[] = [];
  const t: Transport = async (req) => {
    await Promise.resolve();
    seen.push(req);
    const a = answers.shift();
    if (!a) throw new Error("no more answers");
    const r: HttpResponse = { status: a.status, headers: {}, body: Buffer.from(JSON.stringify(a.body)) };
    return r;
  };
  return { t, seen };
}

const client = (t: Transport) =>
  new KubeClient({ transport: t, host: "abc.gr7.eu-west-1.eks.amazonaws.com", token: async () => "k8s-aws-v1.tok" });

describe("addressing", () => {
  it("builds paths from the closed kind table only", () => {
    expect(objectPath(refOf(cm()))).toBe("/api/v1/namespaces/wardensec/configmaps/wardensec-config-0123456789abcdef");
    expect(
      objectPath(
        refOf({
          apiVersion: "admissionregistration.k8s.io/v1",
          kind: "ValidatingAdmissionPolicy",
          metadata: { name: "wardensec-images" },
        }),
      ),
    ).toBe("/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/wardensec-images");
    expect(collectionPath("Deployment", "wardensec")).toBe("/apis/apps/v1/namespaces/wardensec/deployments");
    expect(Object.keys(KUBE_KINDS)).not.toContain("Secret");
  });

  it("refuses a kind outside the table, another apiVersion, a bad name or a misplaced namespace", () => {
    const bad = [
      { apiVersion: "v1", kind: "Secret", metadata: { name: "x", namespace: "wardensec" } },
      cm({ apiVersion: "v2" }),
      cm({ metadata: { name: "../secrets/x", namespace: "wardensec" } }),
      cm({ metadata: { name: "x" } }),
      cm({ metadata: { name: "x", namespace: "warden/sec" } }),
      { apiVersion: "v1", kind: "Namespace", metadata: { name: "wardensec", namespace: "default" } },
      { apiVersion: "v1", kind: "toString", metadata: { name: "x" } },
    ];
    for (const b of bad) expect(() => refOf(b), JSON.stringify(b)).toThrow(KubeClientError);
  });
});

describe("requests", () => {
  it("GETs the API server's own EndpointSlice by its fixed path, and takes only that object", async () => {
    const slice = {
      apiVersion: "discovery.k8s.io/v1",
      kind: "EndpointSlice",
      metadata: { name: "kubernetes", namespace: "default" },
      addressType: "IPv4",
    };
    const { t, seen } = recording([
      { status: 200, body: slice },
      { status: 404, body: { kind: "Status" } },
      { status: 200, body: { ...slice, metadata: { name: "other", namespace: "default" } } },
      { status: 403, body: { kind: "Status" } },
    ]);
    const c = client(t);
    expect(await c.apiServerSlice()).toEqual(slice);
    expect(seen[0]?.method).toBe("GET");
    expect(seen[0]?.path).toBe("/apis/discovery.k8s.io/v1/namespaces/default/endpointslices/kubernetes");
    expect(await c.apiServerSlice()).toBeNull();
    await expect(c.apiServerSlice()).rejects.toMatchObject({ code: "KUBE_BAD_RESPONSE" });
    await expect(c.apiServerSlice()).rejects.toMatchObject({ code: "KUBE_FORBIDDEN" });
  });

  it("dry-runs a server-side apply with a JSON body, the gate's field manager and force=false", async () => {
    const { t, seen } = recording([{ status: 200, body: cm({ metadata: { ...cm().metadata, uid: "u" } }) }]);
    const out = await client(t).dryRunApply(cm());
    expect(out.ok).toBe(true);
    const req = seen[0] as HttpRequest;
    expect(req.method).toBe("PATCH");
    expect(req.queryString).toBe(`dryRun=All&fieldManager=${FIELD_MANAGER}&force=false`);
    expect(req.headers["content-type"]).toBe("application/apply-patch+yaml");
    expect(req.headers.authorization).toBe("Bearer k8s-aws-v1.tok");
    expect(JSON.parse(req.body.toString("utf8"))).toEqual(cm());
  });

  it("probes CREATE on the collection and treats a name collision as a failed probe", async () => {
    const { t, seen } = recording([{ status: 409, body: { reason: "AlreadyExists" } }]);
    expect(await client(t).dryRunApply(cm(), "create")).toMatchObject({
      ok: false,
      status: 409,
    });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({
      method: "POST",
      path: "/api/v1/namespaces/wardensec/configmaps",
      queryString: `dryRun=All&fieldManager=${FIELD_MANAGER}`,
      headers: { "content-type": "application/json" },
    });
  });

  it("sends a create-only POST and never PATCHes a name taken after review", async () => {
    const { t, seen } = recording([{ status: 409, body: { kind: "Status", reason: "AlreadyExists" } }]);
    expect(await client(t).create(cm())).toMatchObject({ ok: false, why: "conflict", reason: "AlreadyExists" });
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({
      method: "POST",
      path: "/api/v1/namespaces/wardensec/configmaps",
      queryString: `fieldManager=${FIELD_MANAGER}`,
    });
  });

  it("applies with the same request less the dry run: JSON body, the gate's manager, never forced", async () => {
    const { t, seen } = recording([
      { status: 201, body: cm({ metadata: { ...cm().metadata, uid: "u" } }) },
      { status: 409, body: { kind: "Status", reason: "Conflict", message: "conflict" } },
    ]);
    const c = client(t);
    expect((await c.apply(cm())).ok).toBe(true);
    expect(await c.apply(cm())).toMatchObject({ ok: false, why: "conflict", status: 409 });
    const req = seen[0] as HttpRequest;
    expect(req.method).toBe("PATCH");
    expect(req.path).toBe("/api/v1/namespaces/wardensec/configmaps/wardensec-config-0123456789abcdef");
    expect(req.queryString).toBe(`fieldManager=${FIELD_MANAGER}&force=false`);
    expect(req.headers["content-type"]).toBe("application/apply-patch+yaml");
    expect(JSON.parse(req.body.toString("utf8"))).toEqual(cm());
    expect(seen).toHaveLength(2); // a refusal is not retried
  });

  it("reports a conflict and an admission refusal, with the server's words fenced", async () => {
    const { t } = recording([
      { status: 409, body: { kind: "Status", reason: "Conflict", message: 'conflict with "helm"' } },
      { status: 422, body: { kind: "Status", reason: "Invalid\nX", message: "denied\u001b[31m by webhook\n" } },
    ]);
    const c = client(t);
    expect(await c.dryRunApply(cm())).toEqual({
      ok: false,
      why: "conflict",
      status: 409,
      reason: "Conflict",
      fenced: 'conflict with "helm"',
    });
    expect(await c.dryRunApply(cm())).toEqual({
      ok: false,
      why: "refused",
      status: 422,
      reason: "Unknown",
      fenced: "denied?[31m by webhook?",
    });
  });

  // An admission webhook the API server could not call (failurePolicy Fail, no pod behind its Service) is a 500
  // InternalError whose message names the webhook; any other 500 is the API server itself not answering.
  it("tells a webhook the API server could not call from any other 500, naming the webhook only when it is a DNS name", async () => {
    const failed = (name: string) =>
      `Internal error occurred: failed calling webhook "${name}": failed to call webhook: Post "https://aws-load-balancer-webhook-service.kube-system.svc:443/validate-elbv2-k8s-aws-v1beta1-targetgroupbinding?timeout=10s": no endpoints available for service "aws-load-balancer-webhook-service"`;
    const { t } = recording([
      {
        status: 500,
        body: { kind: "Status", reason: "InternalError", message: failed("vtargetgroupbinding.elbv2.k8s.aws") },
      },
      { status: 500, body: { kind: "Status", reason: "InternalError", message: failed("Not A Name") } },
      { status: 500, body: { kind: "Status", reason: "InternalError", message: "etcdserver: request timed out" } },
      { status: 500, body: { kind: "Status", reason: "InternalError", message: failed("mservice.elbv2.k8s.aws") } },
    ]);
    const c = client(t);
    expect(await c.dryRunApply(cm())).toEqual({
      ok: false,
      why: "webhook_unreachable",
      status: 500,
      reason: "InternalError",
      webhook: "vtargetgroupbinding.elbv2.k8s.aws",
      fenced: fence(failed("vtargetgroupbinding.elbv2.k8s.aws")),
    });
    expect(await c.dryRunApply(cm())).toMatchObject({ ok: false, why: "webhook_unreachable", webhook: null });
    await expect(c.dryRunApply(cm())).rejects.toMatchObject({ code: "KUBE_UNAVAILABLE" });
    expect(await c.apply(cm())).toMatchObject({ why: "webhook_unreachable", webhook: "mservice.elbv2.k8s.aws" });
    const plain = recording([
      { status: 500, body: { kind: "Status", message: failed("vtargetgroupbinding.elbv2.k8s.aws") } },
    ]);
    await expect(client(plain.t).get(refOf(cm()))).rejects.toMatchObject({ code: "KUBE_UNAVAILABLE" });
  });

  it("tells a missing namespace from any other 404, and lists nothing for an unserved kind", async () => {
    const { t } = recording([
      {
        status: 404,
        body: { kind: "Status", reason: "NotFound", details: { kind: "namespaces", name: "wardensec" } },
      },
      { status: 404, body: { kind: "Status", reason: "NotFound", details: { kind: "namespaces", name: "other" } } },
      { status: 404, body: { kind: "Status", reason: "NotFound" } },
    ]);
    const c = client(t);
    expect(await c.dryRunApply(cm())).toMatchObject({ ok: false, why: "namespace_missing" });
    expect(await c.dryRunApply(cm())).toMatchObject({ ok: false, why: "refused" });
    expect(await c.list("TargetGroupBinding", "wardensec")).toEqual([]);
  });

  it("GET returns null for a missing object and refuses an answer about another object", async () => {
    const { t } = recording([
      { status: 404, body: { kind: "Status" } },
      { status: 200, body: cm({ metadata: { name: "other", namespace: "wardensec" } }) },
    ]);
    const c = client(t);
    expect(await c.get(refOf(cm()))).toBeNull();
    await expect(c.get(refOf(cm()))).rejects.toMatchObject({ code: "KUBE_BAD_RESPONSE" });
  });

  it("maps 401, 5xx, non-JSON and a broken transport to the client's own codes", async () => {
    const cases: Array<[Transport, string]> = [
      [recording([{ status: 401, body: {} }]).t, "KUBE_UNAUTHORIZED"],
      [recording([{ status: 503, body: {} }]).t, "KUBE_UNAVAILABLE"],
      [() => Promise.resolve({ status: 200, headers: {}, body: Buffer.from("<html>") }), "KUBE_BAD_RESPONSE"],
      [() => Promise.reject(new Error("boom")), "KUBE_UNAVAILABLE"],
    ];
    for (const [t, code] of cases) await expect(client(t).get(refOf(cm()))).rejects.toMatchObject({ code });
  });

  it("lists names and managers across pages", async () => {
    const item = (name: string, managers: unknown[]) => ({
      metadata: { name, managedFields: managers.map((m) => ({ manager: m })) },
    });
    const { t, seen } = recording([
      { status: 200, body: { items: [item("a", ["kubectl", FIELD_MANAGER])], metadata: { continue: "c/1" } } },
      { status: 200, body: { items: [item("b", ["evil\nmanager"])], metadata: {} } },
    ]);
    expect(await client(t).list("ConfigMap", "wardensec")).toEqual([
      { name: "a", managers: ["kubectl", FIELD_MANAGER] },
      { name: "b", managers: ["(unprintable manager)"] },
    ]);
    expect(seen[1]?.queryString).toBe("limit=500&continue=c%2F1");
  });

  it("lists the workloads of a namespace read-only, and reads a container's log tail as text", async () => {
    const { t, seen } = recording([
      { status: 200, body: { items: [{ metadata: { name: "wardensec-lane" } }] } },
      { status: 200, body: { items: [] } },
      { status: 200, body: { items: [{ metadata: { name: "p" } }] } },
    ]);
    const got = await client(t).workloadObjects("wardensec");
    expect(got.deployments).toHaveLength(1);
    expect(got.jobs).toHaveLength(0);
    expect(got.pods).toHaveLength(1);
    expect(seen.every((r) => r.method === "GET")).toBe(true);
    expect(seen.map((r) => r.path).sort()).toEqual([
      "/api/v1/namespaces/wardensec/pods",
      "/apis/apps/v1/namespaces/wardensec/deployments",
      "/apis/batch/v1/namespaces/wardensec/jobs",
    ]);

    const log: string[] = [];
    const text: Transport = async (req) => {
      await Promise.resolve();
      log.push(`${req.path}?${req.queryString}`);
      return { status: 200, headers: {}, body: Buffer.from('{"level":"fatal","code":"X"}\n') };
    };
    expect(await client(text).logTail("wardensec", "wardensec-lane-abc", "container", true)).toBe(
      '{"level":"fatal","code":"X"}\n',
    );
    expect(log[0]).toBe(
      "/api/v1/namespaces/wardensec/pods/wardensec-lane-abc/log?container=container&tailLines=20&limitBytes=16384&previous=true",
    );
    expect(await client(text).logTail("wardensec", "Bad Pod", "container", false)).toBeNull();
    await expect(client(recording([{ status: 403, body: {} }]).t).workloadObjects("wardensec")).rejects.toMatchObject({
      code: "KUBE_FORBIDDEN",
    });
  });

  it("fences text to bounded printable ASCII", () => {
    expect(fence("a\u0000b c")).toBe("a?b?c");
    expect(fence("x".repeat(5000))).toHaveLength(1024);
    expect(fence(42)).toBe("");
  });
});

describe("the endpoint and its CA", () => {
  let server: Server | undefined;
  let proxy: TcpServer | undefined;
  afterEach(() => {
    server?.close();
    proxy?.close();
  });

  it("accepts only an https host and a PEM CA", () => {
    const ca = Buffer.from(readFileSync(join(TLS, "ca.pem"))).toString("base64");
    expect(endpointOf("https://abc.gr7.eu-west-1.eks.amazonaws.com", ca).port).toBe(443);
    for (const url of ["http://abc", "https://user@abc", "https://abc/path", "https://abc?x=1", "HTTPS://abc"]) {
      expect(() => endpointOf(url, ca), url).toThrow(KubeClientError);
    }
    expect(() => endpointOf("https://abc", Buffer.from("not a cert").toString("base64"))).toThrow(KubeClientError);
  });

  // DescribeCluster names the host in uppercase hex; the host is lowercased once, here, for every caller.
  it("accepts EKS's own uppercase-hex endpoint and yields its lowercase host", () => {
    const ca = Buffer.from(readFileSync(join(TLS, "ca.pem"))).toString("base64");
    const hex = "0123456789ABCDEF0123456789ABCDEF";
    const eks = endpointOf(`https://${hex}.gr7.eu-west-1.eks.amazonaws.com`, ca);
    expect(eks).toMatchObject({ host: `${hex.toLowerCase()}.gr7.eu-west-1.eks.amazonaws.com`, port: 443 });
    expect(endpointOf(`https://${hex}.GR7.EU-WEST-1.EKS.AMAZONAWS.COM:8443/`, ca)).toMatchObject({
      host: `${hex.toLowerCase()}.gr7.eu-west-1.eks.amazonaws.com`,
      port: 8443,
    });
    const lower = `${hex.toLowerCase()}.gr7.eu-west-1.eks.amazonaws.com`;
    expect(endpointOf(`https://${lower}`, ca).host).toBe(lower);
    // The shape stays strict: no path, user, query, other scheme, or letter outside ASCII that folds into it.
    for (const url of [
      `https://${hex}.gr7.eu-west-1.eks.amazonaws.com/path`,
      `https://USER@${hex}.gr7.eu-west-1.eks.amazonaws.com`,
      `HTTPS://${hex}.gr7.eu-west-1.eks.amazonaws.com`,
      `http://${hex}.gr7.eu-west-1.eks.amazonaws.com`,
      "https://\u212Aube.example",
      "https://EVIL_HOST.example",
    ]) {
      expect(() => endpointOf(url, ca), url).toThrow(KubeClientError);
    }
  });

  async function serve(cert: string): Promise<number> {
    server = createServer(
      { cert: readFileSync(join(TLS, `${cert}.pem`)), key: readFileSync(join(TLS, `${cert}.key.pem`)) },
      (_req, res) => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(cm()));
      },
    );
    await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
    return (server.address() as AddressInfo).port;
  }

  it("trusts the cluster CA and nothing else", async () => {
    const ca = Buffer.from(readFileSync(join(TLS, "ca.pem"))).toString("base64");
    const trusted = await serve("localhost");
    const ok = new KubeClient({
      transport: kubeTransport(endpointOf(`https://localhost:${trusted}`, ca), {}),
      host: "localhost",
      token: async () => "t",
    });
    expect(await ok.get(refOf(cm()))).toEqual(cm());
    server?.close();
    const stranger = await serve("stranger");
    const refused = new KubeClient({
      transport: kubeTransport(endpointOf(`https://localhost:${stranger}`, ca), {}),
      host: "localhost",
      token: async () => "t",
    });
    await expect(refused.get(refOf(cm()))).rejects.toMatchObject({ code: "KUBE_UNAVAILABLE" });
  });

  // A CONNECT proxy that records each request line and pipes the tunnel to the target untouched.
  async function connectProxy(lines: string[]): Promise<string> {
    proxy = tcpServer((s) => {
      s.on("error", () => undefined);
      s.once("data", (d) => {
        const head = d.toString("latin1");
        lines.push(head.split("\r\n")[0] ?? "");
        const m = /^CONNECT [^:]+:(\d+) /.exec(head);
        if (m === null) {
          s.end("HTTP/1.1 400 Bad Request\r\n\r\n");
          return;
        }
        const up = tcpConnect(Number(m[1]), "127.0.0.1", () => {
          s.write("HTTP/1.1 200 Connection established\r\n\r\n");
          s.pipe(up).pipe(s);
        });
        up.on("error", () => s.destroy());
      });
    });
    await new Promise<void>((r) => proxy?.listen(0, "127.0.0.1", r));
    return `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
  }
  const at = (port: number, env: Record<string, string>) =>
    new KubeClient({
      transport: kubeTransport(endpointOf(`https://localhost:${port}`, caB64()), env),
      host: "localhost",
      token: async () => "t",
    });
  const caB64 = () => Buffer.from(readFileSync(join(TLS, "ca.pem"))).toString("base64");

  it("tunnels through HTTPS_PROXY with the cluster CA still the only root", async () => {
    const lines: string[] = [];
    const url = await connectProxy(lines);
    const trusted = await serve("localhost");
    expect(await at(trusted, { HTTPS_PROXY: url }).get(refOf(cm()))).toEqual(cm());
    expect(lines).toEqual([`CONNECT localhost:${trusted} HTTP/1.1`]);
    server?.close();
    const stranger = await serve("stranger");
    await expect(at(stranger, { https_proxy: url }).get(refOf(cm()))).rejects.toMatchObject({
      code: "KUBE_UNAVAILABLE",
    });
    expect(lines).toEqual([`CONNECT localhost:${trusted} HTTP/1.1`, `CONNECT localhost:${stranger} HTTP/1.1`]);
  });

  it("goes direct when NO_PROXY names the host, and when no proxy is set", async () => {
    const lines: string[] = [];
    const url = await connectProxy(lines);
    const trusted = await serve("localhost");
    expect(await at(trusted, { HTTPS_PROXY: url, NO_PROXY: "localhost" }).get(refOf(cm()))).toEqual(cm());
    expect(await at(trusted, { HTTPS_PROXY: url, no_proxy: ".example,localhost" }).get(refOf(cm()))).toEqual(cm());
    expect(await at(trusted, {}).get(refOf(cm()))).toEqual(cm());
    expect(lines).toEqual([]);
  });
});

describe("the cluster prerequisites", () => {
  const esoObject = {
    apiVersion: "external-secrets.io/v1",
    kind: "ExternalSecret",
    metadata: { name: "wardensec-secrets", namespace: "wardensec" },
    spec: {},
  };
  const resourceList = (groupVersion: string, names: string[]) => ({
    kind: "APIResourceList",
    apiVersion: "v1",
    groupVersion,
    resources: names.map((name) => ({ name, namespaced: true, kind: "X", verbs: ["get"] })),
  });

  it("reads API discovery for one named group version: its resources, subresources left out, or null", async () => {
    const { t, seen } = recording([
      {
        status: 200,
        body: resourceList("external-secrets.io/v1", [
          "externalsecrets",
          "externalsecrets/status",
          "secretstores",
          "clustersecretstores",
        ]),
      },
      { status: 404, body: { kind: "Status", reason: "NotFound" } },
      { status: 403, body: { kind: "Status" } },
      { status: 200, body: resourceList("external-secrets.io/v1beta1", ["externalsecrets"]) },
      { status: 200, body: { kind: "Status" } },
    ]);
    const c = client(t);
    expect(await c.servedResources("external-secrets.io/v1")).toEqual([
      "clustersecretstores",
      "externalsecrets",
      "secretstores",
    ]);
    expect(seen[0]?.method).toBe("GET");
    expect(seen[0]?.path).toBe("/apis/external-secrets.io/v1");
    expect(await c.servedResources("external-secrets.io/v1")).toBeNull();
    await expect(c.servedResources("external-secrets.io/v1")).rejects.toMatchObject({ code: "KUBE_FORBIDDEN" });
    await expect(c.servedResources("external-secrets.io/v1")).rejects.toMatchObject({ code: "KUBE_BAD_RESPONSE" });
    await expect(c.servedResources("external-secrets.io/v1")).rejects.toMatchObject({ code: "KUBE_BAD_RESPONSE" });
  });

  it("asks discovery only for a named group version, never a path", async () => {
    const { t, seen } = recording([]);
    for (const bad of [
      "../api/v1",
      "external-secrets.io/v1/../../x",
      "external-secrets.io",
      "EXTERNAL-SECRETS/v1",
      "",
    ]) {
      await expect(client(t).servedResources(bad), bad).rejects.toMatchObject({ code: "KUBE_UNKNOWN_KIND" });
    }
    expect(seen).toHaveLength(0);
  });

  it("names the admission policy and binding of a denial only from the Status cause, and only one of them", async () => {
    const cause = (policy: string) =>
      `ValidatingAdmissionPolicy '${policy}' with binding '${policy}' denied request: Select only the approved.`;
    const status = (causes: unknown[]) => ({
      kind: "Status",
      status: "Failure",
      message: `secretstores "x" is forbidden: ${cause("wardensec-namespace")}`,
      reason: "Forbidden",
      details: { name: "x", kind: "secretstores", causes },
      code: 403,
    });
    const { t } = recording([
      { status: 403, body: status([{ message: cause("wardensec-namespace") }]) },
      // RBAC: the same Status with no cause.
      { status: 403, body: status([]) },
      { status: 403, body: status([{ message: cause("wardensec-namespace") }, { message: cause("wardensec-guard") }]) },
      { status: 403, body: status([{ message: cause("Not_A_Name") }]) },
      { status: 422, body: { ...status([{ message: cause("wardensec-namespace") }]), code: 422 } },
    ]);
    const c = client(t);
    expect(await c.dryRunApply(esoObject)).toMatchObject({
      ok: false,
      status: 403,
      admission: {
        policy: "wardensec-namespace",
        binding: "wardensec-namespace",
        message: "Select only the approved.",
      },
    });
    for (let i = 0; i < 4; i++) expect(await c.dryRunApply(esoObject)).not.toHaveProperty("admission");
  });

  it("tells an unserved kind from a missing namespace and from a refusal, a plain-text 404 included", async () => {
    const plain: Transport = () =>
      Promise.resolve({ status: 404, headers: {}, body: Buffer.from("404 page not found") });
    expect(await client(plain).dryRunApply(esoObject)).toMatchObject({ ok: false, why: "not_served", status: 404 });
    expect(await client(plain).apply(esoObject)).toMatchObject({ ok: false, why: "not_served", status: 404 });
    const { t } = recording([
      {
        status: 404,
        body: {
          kind: "Status",
          reason: "NotFound",
          message: "the server could not find the requested resource",
          details: {},
        },
      },
      {
        status: 404,
        body: { kind: "Status", reason: "NotFound", details: { kind: "namespaces", name: "wardensec" } },
      },
      { status: 422, body: { kind: "Status", reason: "Invalid" } },
    ]);
    const c = client(t);
    expect(await c.dryRunApply(esoObject)).toMatchObject({ ok: false, why: "not_served", reason: "NotFound" });
    expect(await c.dryRunApply(esoObject)).toMatchObject({ ok: false, why: "namespace_missing" });
    expect(await c.dryRunApply(esoObject)).toMatchObject({ ok: false, why: "refused" });
  });
});
