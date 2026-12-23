// biome-ignore lint/style/noRestrictedImports: the loopback test issues a short-lived certificate for its exact receiver name.
import { execFileSync } from "node:child_process";
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type IncomingHttpHeaders } from "node:http";
import { createServer as createPeer } from "node:https";
import { type AddressInfo, connect, type Server } from "node:net";
import { join } from "node:path";
import type { Duplex } from "node:stream";
import { getCACertificates, setDefaultCACertificates, type TLSSocket } from "node:tls";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { parseEgressConfig } from "../egress/config.js";
import { createEgressProxy } from "../egress/proxy.js";
import { fullEnv } from "../install/__fixtures__/value-env.js";
import { egressConfigText, gateDocs } from "../install/gate-docs.js";
import { FakeS3 } from "../lane/__fixtures__/fake-s3.js";
import { gateWebhook } from "../notify/deliver.js";
import { DeliveryBook, DeliveryRound, freshBook } from "../notify/delivery.js";
import { DeliveryStatement, SEND_TEST_DRAFT } from "../notify/destination.js";
import { sendSlackWebhook, slackWebhookFingerprint } from "../notify/slack-webhook.js";
import { LABEL_DOMAINS } from "../obs/labels.js";
import { ecsWebhookReader } from "../runtime/ecs-boot.js";
import { ECS_WEBHOOK_PREFIX } from "../runtime/ecs-paths.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { sendWebhooks } from "../witness/courier/run.js";
import {
  courierKeyId,
  pinnedPost,
  sendWebhook,
  stagedCourierSigner,
  verifyWebhook,
} from "../witness/courier/webhook.js";
import { deployedStageSeams } from "./lifecycle.js";
import { sendJsonWebhookTest } from "./push.js";

const pem = (file: string) => readFileSync(new URL(`../awslite/__fixtures__/tls/${file}.pem`, import.meta.url));
const target = { target_id: "C-0000000c", url: "https://elsewhere.invalid/in?room=one", format: "json" } as const;
const id = "D-ABCDEFGHJKMNPQRSTVWX";
const now = 1_760_000_000_000;
const signer = (() => {
  const key = stagedCourierSigner("test-only-courier-value".repeat(2));
  if (!key) throw new Error("missing fixture signer");
  return key;
})();

const servers: Server[] = [];
const sockets = new Set<Duplex>();
async function listen(server: Server) {
  servers.push(server);
  server.on("connection", (socket) => sockets.add(socket));
  await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
  return (server.address() as AddressInfo).port;
}

async function receiver(key: Buffer, cert: Buffer, redirect = false) {
  const posts: {
    method: string | undefined;
    url: string | undefined;
    headers: IncomingHttpHeaders;
    body: string;
    sni: string | false | null;
  }[] = [];
  const peer = createPeer({ key, cert }, (req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      posts.push({
        method: req.method,
        url: req.url,
        headers: req.headers,
        body,
        sni: (req.socket as TLSSocket).servername,
      });
      if (redirect) res.writeHead(302, { location: "/other" }).end();
      else res.writeHead(204).end();
    });
  });
  return { port: await listen(peer), posts };
}

async function loopback(mode: "accept" | "deny" | "stall" | "redirect" | "wrong-name" = "accept", denial = 403) {
  const tunnels: { url: string | undefined; headers: IncomingHttpHeaders }[] = [];
  const name = mode === "wrong-name" ? "localhost" : "elsewhere";
  const { port, posts } = await receiver(pem(`${name}.key`), pem(name), mode === "redirect");
  const proxy = createServer();
  proxy.on("connect", (req, downstream, head) => {
    tunnels.push({ url: req.url, headers: req.headers });
    if (mode === "stall") return;
    if (mode === "deny") {
      downstream.end(`HTTP/1.1 ${denial} Refused\r\nX-Private: hidden\r\n\r\n`);
      return;
    }
    const upstream = connect(port, "127.0.0.1", () => {
      downstream.write("HTTP/1.1 200 Connection Established\r\n\r\n");
      if (head.length) upstream.write(head);
      upstream.pipe(downstream).pipe(upstream);
    });
    sockets.add(upstream);
    upstream.on("error", () => downstream.destroy());
    downstream.on("error", () => upstream.destroy());
  });
  return { proxy: `http://127.0.0.1:${await listen(proxy)}`, tunnels, posts };
}

async function verifyPost(post: { headers: IncomingHttpHeaders; body: string }) {
  expect(
    await verifyWebhook({
      headers: {
        "wardensec-delivery": post.headers["wardensec-delivery"]?.toString(),
        "wardensec-signature": post.headers["wardensec-signature"]?.toString(),
      },
      body: post.body,
      publicKey: createPublicKey({ key: signer.spki, type: "spki", format: "der" }),
      nowS: now / 1000,
      recordFirst: () => true,
      expectTarget: target.target_id,
    }),
  ).toEqual({ ok: true, delivery_id: id, target_id: target.target_id });
}

function network(env: Record<string, string | undefined>) {
  const resolve = vi.fn(async () => [{ address: "169.254.169.254", family: 4 }]);
  return {
    ...deployedStageSeams(env).slackTransport,
    resolve,
    signer,
    now: () => now,
    release: "1.0.0",
    sleep: async () => undefined,
  };
}

describe("the deployed webhook network", () => {
  const saved = getCACertificates("default");
  beforeAll(() => setDefaultCACertificates([...saved, pem("ca").toString()]));
  afterAll(() => setDefaultCACertificates(saved));
  afterEach(async () => {
    for (const socket of sockets) socket.destroy();
    sockets.clear();
    await Promise.all(
      servers
        .splice(0)
        .filter((s) => s.listening)
        .map((s) => new Promise<void>((done) => s.close(() => done()))),
    );
  });

  it("sends the exact signed test through CONNECT without local target DNS or plaintext delivery headers", async () => {
    const { proxy, tunnels, posts } = await loopback();
    const deps = network({ HTTPS_PROXY: proxy });
    const sent = await sendJsonWebhookTest(
      {
        targets: [target],
        unstaged: [],
        body: () => null,
        newId: () => id,
        deps: () => ({
          ...deps,
          gate: (body) => gateWebhook(body, { packs: [], canaries: [], allowed_links: [] }),
          withheld: () => "withheld",
        }),
      },
      target.target_id,
      [slackWebhookFingerprint(target.url)],
    );
    expect(deps.resolve).not.toHaveBeenCalled();
    expect(tunnels).toEqual([
      { url: "elsewhere.invalid:443", headers: { host: "elsewhere.invalid:443", "proxy-connection": "close" } },
    ]);
    expect(sent).toMatchObject([{ outcome: "delivered", attempts: 1, withheld: false }]);
    expect(posts).toHaveLength(1);
    const post = posts[0];
    if (!post) throw new Error("missing POST");
    expect(post).toMatchObject({
      method: "POST",
      url: "/in?room=one",
      sni: "elsewhere.invalid",
      headers: {
        host: "elsewhere.invalid",
        "content-type": "application/json",
        "user-agent": "wardensec-courier/1.0.0",
        "content-length": String(Buffer.byteLength(post.body)),
        "wardensec-delivery": `${id}/${target.target_id}`,
        "wardensec-signature": expect.stringMatching(`^k=${courierKeyId(signer.spki)};t=${now / 1000};s=`),
      },
    });
    expect(post.body).toBe(
      JSON.stringify({
        text: SEND_TEST_DRAFT.subject,
        wardensec: { v: 2, type: "wardensec.test", delivery_id: id, target_id: target.target_id },
      }),
    );
    await verifyPost(post);
  });

  it.each(["eks", "ecs"] as const)(
    "delivers a signed webhook through the %s proxy and refuses an unlisted host before DNS",
    async (hosting) => {
      const host = "hooks.example.test";
      const env = fullEnv();
      env.outputs.hub = { ...env.outputs.hub, WebhookHosts: host };
      const docs = gateDocs(env);
      if (!docs.ok) throw new Error(docs.reasons.join(", "));
      const services = env.estate["network.endpointServices"];
      const accounts = env.estate["authority.watchAccounts"];
      if (!services?.ok || !accounts?.ok) throw new Error("missing network fixture");
      const text = egressConfigText({
        region: env.context.region,
        hosting: "eks",
        proxiedRegions: env.outputs.hub.ProxiedRegions?.split(",") ?? [],
        endpointServices: services.value as string[],
        s3ControlAccounts: accounts.value as string[],
        workloadHosts: [],
        webhookHosts: [host],
        console: true,
      });
      expect(docs.docs.egressConfig["egress.json"]).toBe(text);
      const parsed = parseEgressConfig(text);
      if (!parsed.ok) throw new Error(parsed.reason);
      const dir = makeTempDir("wd-webhook-tls-");
      execFileSync(
        "openssl",
        [
          "req",
          "-x509",
          "-newkey",
          "ec",
          "-pkeyopt",
          "ec_paramgen_curve:prime256v1",
          "-nodes",
          "-subj",
          "/CN=fixture",
          "-days",
          "1",
          "-addext",
          `subjectAltName=DNS:${host}`,
          "-keyout",
          "key.pem",
          "-out",
          "cert.pem",
        ],
        { cwd: dir, stdio: "ignore" },
      );
      const cert = readFileSync(join(dir, "cert.pem"));
      const peer = await receiver(readFileSync(join(dir, "key.pem")), cert);
      const resolve = vi.fn(async (_host: string) => ["10.0.0.1", "34.0.0.10"]);
      const dial = vi.fn((_ip: string, _port: number) => connect(peer.port, "127.0.0.1"));
      const bucket = "wardensec-release-111122223333-abcdefgh";
      const s3 = new FakeS3({ now: Date.now() });
      const publish = (seq: number, hosts: string) =>
        s3.putObjectIfAbsent(
          bucket,
          `${ECS_WEBHOOK_PREFIX + String(9999999999 - seq)}.json`,
          Buffer.from(JSON.stringify(hosts)),
        );
      const webhookAllowed = ecsWebhookReader(
        {
          getObject: s3.getObject.bind(s3),
          listObjects: (name, opts) => {
            expect(name).toBe(bucket);
            expect(opts).toEqual({ prefix: ECS_WEBHOOK_PREFIX, maxKeys: 1 });
            const entries = [...s3.objects.keys()]
              .sort()
              .slice(0, 1)
              .map((key) => ({ key, etag: "v1", size: 1, storageClass: "STANDARD", lastModified: new Date() }));
            const truncated = s3.objects.size > 1;
            return Promise.resolve({
              entries,
              nextContinuationToken: truncated ? "older" : null,
              truncated,
              date: null,
            });
          },
        },
        bucket,
        env.context.region,
      );
      const base = new Map(parsed.config.hosts);
      if (hosting === "ecs") base.delete(host);
      const proxy = createEgressProxy({
        config: { hosts: base },
        log: silentLog,
        resolve,
        dial,
        ...(hosting === "ecs" ? { webhookAllowed } : {}),
      });
      const prior = getCACertificates("default");
      try {
        setDefaultCACertificates([...prior, cert.toString()]);
        const port = await listen(proxy.server);
        const deps = network({ HTTPS_PROXY: `http://127.0.0.1:${port}` });
        const body = JSON.stringify({ text: SEND_TEST_DRAFT.subject });
        const send = (name: string) => sendWebhook({ ...target, url: `https://${name}/in` }, body, id, deps);
        if (hosting === "ecs") {
          expect(await webhookAllowed(host)).toBe(false);
          await publish(1, host);
        }
        expect(await send(host)).toEqual({ status: "delivered", http_status: 204, attempts: 1 });
        expect(await send(`other.${host}`)).toEqual({
          status: "refused",
          reason: "proxy_refused",
          http_status: 403,
          attempts: 1,
        });
        expect(deps.resolve).not.toHaveBeenCalled();
        expect(resolve.mock.calls).toEqual([[host]]);
        expect(dial.mock.calls).toEqual([["34.0.0.10", 443]]);
        expect(proxy.counters.refused).toBe(1);
        expect(LABEL_DOMAINS.host_class).toContain(parsed.config.hosts.get(host));
        expect(proxy.counters.connects.global_api.ok).toBe(1);
        expect(peer.posts).toMatchObject([{ method: "POST", sni: host, url: "/in", headers: { host }, body }]);
        const post = peer.posts[0];
        if (!post) throw new Error("missing signed POST");
        expect(post.body).toBe(body);
        await verifyPost(post);
        if (hosting === "ecs") {
          s3.readFails = true;
          expect(await webhookAllowed(host)).toBe(false);
          s3.readFails = false;
          await publish(2, "");
          expect(await send(host)).toMatchObject({ status: "refused", reason: "proxy_refused" });
          await publish(3, `${host},*.example.test`);
          expect(await webhookAllowed(host)).toBe(false);
          await publish(4, "hooks.slack.com");
          expect(await webhookAllowed("hooks.slack.com")).toBe(true);
          expect(await webhookAllowed(host)).toBe(false);
          expect(resolve).toHaveBeenCalledTimes(1);
          expect(peer.posts).toHaveLength(1);
        }
      } finally {
        setDefaultCACertificates(prior);
        await proxy.close(0);
      }
    },
  );

  it("uses the lower-case proxy for Slack and stops at a denied tunnel", async () => {
    const { proxy, tunnels, posts } = await loopback("deny");
    const deps = network({ https_proxy: proxy });
    const result = await sendSlackWebhook(
      {
        channel_id: target.target_id,
        url: "https://hooks.slack.com/services/T0ABC123/B0ABC123/abcdefghijklmnopqrstuvwx",
      },
      SEND_TEST_DRAFT,
      "notice",
      { ...deps, gate: { packs: [], canaries: [] } },
    );
    expect(tunnels.map((t) => t.url)).toEqual(["hooks.slack.com:443"]);
    expect(result).toMatchObject({ outcome: "refused", reason: "proxy_refused", attempts: 1 });
    const round = new DeliveryRound(freshBook(now, null), now);
    round.record(result, { route: "slack", draft: SEND_TEST_DRAFT, finished: null });
    const book = DeliveryBook.parse(round.book);
    expect(book.pending).toEqual([]);
    expect(book.targets[target.target_id]?.history).toMatchObject([{ outcome: "refused", reason: "status" }]);
    expect(JSON.stringify(result)).not.toMatch(/hidden|services|hooks\.slack/);
    expect(deps.resolve).not.toHaveBeenCalled();
    expect(posts).toEqual([]);
  });

  it("keeps a refused tunnel distinct from a delivered replacement message", async () => {
    const { proxy, tunnels } = await loopback("deny");
    const [result] = await sendWebhooks([target], {}, "run", {
      ...network({ HTTPS_PROXY: proxy }),
      gate: () => ({ ok: false, codes: ["PAYLOAD_INVALID"] }),
      withheld: () => "withheld",
      newId: () => id,
    });
    const statement = DeliveryStatement.parse(result);
    expect(statement).toMatchObject({ outcome: "refused", reason: "proxy_refused", attempts: 1, withheld: true });
    expect(tunnels).toHaveLength(1);
    const round = new DeliveryRound(freshBook(now, null), now);
    round.record(statement, null);
    expect(round.book.targets[target.target_id]).toMatchObject({
      last_delivered: null,
      failing_since: new Date(now).toISOString(),
      history: [{ outcome: "refused", reason: "status" }],
    });
  });

  it.each([400, 403, 405, 407])("reports CONNECT %i as a permanent proxy refusal after one attempt", async (status) => {
    const { proxy, tunnels, posts } = await loopback("deny", status);
    const deps = network({ HTTPS_PROXY: proxy });
    const sleep = vi.fn(async () => undefined);
    expect(await sendWebhook(target, "{}", id, { ...deps, sleep })).toEqual({
      status: "refused",
      reason: "proxy_refused",
      attempts: 1,
      http_status: status,
    });
    expect(sleep).not.toHaveBeenCalled();
    expect(tunnels).toHaveLength(1);
    expect(deps.resolve).not.toHaveBeenCalled();
    expect(posts).toEqual([]);
  });

  it.each([408, 425, 429, 502, 503])("retries transient CONNECT %i through the proxy only", async (status) => {
    const { proxy, tunnels } = await loopback("deny", status);
    const deps = network({ HTTPS_PROXY: proxy });
    expect(await sendWebhook(target, "{}", id, deps)).toEqual({ status: "failed", reason: "network", attempts: 3 });
    expect(tunnels).toHaveLength(3);
    expect(deps.resolve).not.toHaveBeenCalled();
  });

  it.each(["stall", "wrong-name", "redirect"] as const)("closes a %s without a direct retry", async (mode) => {
    const { proxy, tunnels, posts } = await loopback(mode);
    const deps = network({ HTTPS_PROXY: proxy, NO_PROXY: "elsewhere.invalid:80" });
    const result = await sendWebhook(target, "{}", id, { ...deps, timeoutMs: mode === "stall" ? 150 : 2000 });
    expect(deps.resolve).not.toHaveBeenCalled();
    if (mode === "redirect") {
      expect(result).toEqual({ status: "failed", reason: "redirect", attempts: 1, http_status: 302 });
      expect(posts.map((p) => p.url)).toEqual(["/in?room=one"]);
      expect(tunnels).toHaveLength(1);
    } else {
      expect(result).toEqual({ status: "failed", reason: "network", attempts: 3 });
      expect(tunnels).toHaveLength(3);
      expect(posts).toEqual([]);
    }
  });

  it("refuses unsafe target URLs before CONNECT", async () => {
    const { proxy, tunnels } = await loopback();
    const deps = network({ HTTPS_PROXY: proxy });
    for (const url of [
      "https://127.0.0.1",
      "https://10.0.0.1",
      "https://[::1]",
      "https://169.254.169.254",
      "https://localhost",
      "https://hooks.localhost",
      "https://kubernetes.default.svc",
      "https://hooks.cluster.local",
      "https://hooks.lan",
      "https://hooks.home.arpa",
      "https://hooks.-invalid",
      "https://metadata.internal",
      "https://elsewhere.invalid:444",
      "http://elsewhere.invalid",
      "https://user@elsewhere.invalid",
    ]) {
      expect(await sendWebhook({ ...target, url }, "{}", id, deps), url).toEqual({
        status: "refused",
        reason: "url",
        attempts: 0,
      });
    }
    expect(deps.resolve).not.toHaveBeenCalled();
    expect(tunnels).toEqual([]);
  });

  it("refuses an unchecked tunnel target at the socket boundary", async () => {
    const { proxy, tunnels } = await loopback();
    const request = {
      proxy,
      url: new URL(target.url),
      hostname: "elsewhere.invalid",
      headers: {},
      body: "{}",
      timeoutMs: 1000,
    };
    for (const fields of [
      { hostname: "127.0.0.1", url: new URL("https://127.0.0.1/") },
      { hostname: "elsewhere.test" },
      { url: new URL("http://elsewhere.invalid/") },
      { hostname: "test.local", url: new URL("https://test.local") },
      { proxy: `${proxy}/path` },
    ]) {
      await expect(pinnedPost({ ...request, ...fields })).rejects.toThrow("Invalid webhook tunnel");
    }
    expect(tunnels).toEqual([]);
  });

  it("rejects an invalid proxy without resolving or posting directly", async () => {
    for (const proxy of [
      "broken",
      "https://proxy.test",
      "http://proxy.test:0",
      "http://bad_host",
      "http://proxy.test:99999",
      "http://proxy.test/path",
      "http://user@proxy.test",
    ]) {
      const deps = network({ HTTPS_PROXY: proxy });
      expect(await sendWebhook(target, "{}", id, deps), proxy).toEqual({
        status: "failed",
        reason: "network",
        attempts: 0,
      });
      expect(deps.resolve).not.toHaveBeenCalled();
    }
  });

  it("pins all direct attempts once and rejects mixed public and private DNS answers, including NO_PROXY", async () => {
    const { proxy, tunnels } = await loopback();
    for (const env of [
      {},
      { HTTPS_PROXY: proxy, NO_PROXY: "elsewhere.invalid:443" },
      { https_proxy: proxy, no_proxy: ".invalid" },
    ]) {
      const deps = network(env);
      const publicAddress = { address: "34.0.0.10", family: 4 };
      deps.resolve.mockResolvedValueOnce([publicAddress, { address: "10.0.0.1", family: 4 }]);
      expect(await sendWebhook(target, "{}", id, deps)).toEqual({ status: "refused", reason: "address", attempts: 0 });
      const pins: (string | undefined)[] = [];
      deps.resolve.mockResolvedValueOnce([publicAddress]);
      expect(
        await sendWebhook(target, "{}", id, {
          ...deps,
          transport: (r) => {
            pins.push(r.address);
            return Promise.resolve({ status: pins.length === 1 ? 503 : 204 });
          },
        }),
      ).toEqual({ status: "delivered", attempts: 2, http_status: 204 });
      expect(pins).toEqual([publicAddress.address, publicAddress.address]);
      expect(deps.resolve).toHaveBeenCalledTimes(2);
    }
    expect(tunnels).toEqual([]);
  });
});
