// The courier's webhook ("Webhook" and "Sending"; H10, L4).
//
// One POST per message per target. The body is signed by the courier key over
//   sha256("wardensec.webhook.v2\0" ‖ target_id ‖ "\0" ‖ delivery_id ‖ "\0" ‖ t ‖ "\0" ‖ body)
// so a genuine all-clear sent to one target cannot be replayed to another, or later: a receiver rejects |now − t| > 300
// seconds and any delivery id it has already recorded (data/webhook/receiver-sample.json). There is no shared secret.
//
// The HTTP proxy pins the first public DNS answer for CONNECT. Direct sends require every answer to be public and
// pin the first. Both use the original name for TLS and Host. No redirect is followed or response body read.
// Three attempts at 0, 2 and 8 seconds on network errors and 5xx; a 4xx or a redirect is final. Later retries are the
// courier's retry tick, not this file's.
//
// tools/import-boundaries.test.ts keeps the Witness package-free. src/awslite/proxy.ts uses only Node builtins.
// The caller supplies gateWebhook and the fixed text that replaces a refused body.

import {
  createECDH,
  createHash,
  createPrivateKey,
  createPublicKey,
  hkdfSync,
  type KeyObject,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import { type RequestOptions, request } from "node:https";
import { BlockList, isIP } from "node:net";
import { ConnectTunnelAgent, TunnelRefused } from "../../awslite/proxy.js";

export const WEBHOOK_SIGNATURE_DOMAIN = "wardensec.webhook.v2";
export const WEBHOOK_MAX_SKEW_S = 300;
export const WEBHOOK_TIMEOUT_MS = 5_000;
export const WEBHOOK_RETRY_DELAYS_MS = [0, 2_000, 8_000] as const;
export const WEBHOOK_URL_MAX_CHARS = 512;

export type WebhookFormat = "chat" | "json";

/** A report channel's webhook, as the courier holds it after opening the sealed address. */
export interface WebhookTarget {
  readonly target_id: string;
  readonly url: string;
  readonly format: WebhookFormat;
}

/** The courier key: its SPKI (DER) and a signature over a message, ECDSA P-256 with SHA-256, DER-encoded. */
export interface CourierSigner {
  readonly spki: Buffer;
  sign(message: Buffer): Promise<Buffer>;
}

// ---------------------------------------------------------------------------------------------------------------
// The courier key at launch
//
// The push step in the scanner is the sender, and it signs in-process with the
// keepers' staged `webhook_signing_key`: the value a keeper signed by its sha256, which the gate proved and wrote to
// the push step's Secret (src/gate/openings.ts). There is no KMS key and no IAM grant. The P-256 key is derived from
// that value, so it never leaves the pod as a key, the same staged value always gives the same public key, and rotating
// is staging a new value. The public key is published by the push step (src/run/push.ts courierKeyFile) for receivers.

/** HKDF's salt and info for the courier key: a staged value derives this key and no other. */
export const COURIER_KEY_SALT = "wardensec.courier.v1";
export const COURIER_KEY_INFO = "p-256 signing key";
/** The shortest staged value the push step will sign with (the console's own floor, channels.ts). */
export const COURIER_SECRET_MIN_CHARS = 32;
// The P-256 group order: a derived scalar is reduced into [1, n - 1].
const P256_N = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

const b64url = (b: Buffer): string => b.toString("base64url");

/**
 * The courier signer for one staged signing key: ECDSA P-256 over SHA-256, DER signatures, the key derived by HKDF-SHA256
 * from the value. Null for a value shorter than COURIER_SECRET_MIN_CHARS, so a stub never signs.
 */
export function stagedCourierSigner(secret: string): CourierSigner | null {
  if (typeof secret !== "string" || secret.length < COURIER_SECRET_MIN_CHARS) return null;
  const okm = Buffer.from(hkdfSync("sha256", Buffer.from(secret, "utf8"), COURIER_KEY_SALT, COURIER_KEY_INFO, 48));
  const d = (BigInt(`0x${okm.toString("hex")}`) % (P256_N - 1n)) + 1n;
  const raw = Buffer.from(d.toString(16).padStart(64, "0"), "hex");
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(raw);
  const point = ecdh.getPublicKey();
  const key = createPrivateKey({
    key: {
      kty: "EC",
      crv: "P-256",
      d: b64url(raw),
      x: b64url(point.subarray(1, 33)),
      y: b64url(point.subarray(33, 65)),
    },
    format: "jwk",
  });
  const spki = createPublicKey(key).export({ type: "spki", format: "der" });
  return Object.freeze({ spki, sign: (message: Buffer) => Promise.resolve(sign("sha256", message, key)) });
}

/** The courier key as a receiver holds it: SPKI PEM. */
export function courierPublicKeyPem(spki: Buffer): string {
  return createPublicKey({ key: spki, format: "der", type: "spki" }).export({ type: "spki", format: "pem" }).toString();
}

// ---------------------------------------------------------------------------------------------------------------
// The signature

/** The exact bytes the courier signs. `t` is whole seconds since 1970. */
export function signedMessage(targetId: string, deliveryId: string, t: number, body: string): Buffer {
  return Buffer.concat([
    Buffer.from(`${WEBHOOK_SIGNATURE_DOMAIN}\0${targetId}\0${deliveryId}\0${t}\0`, "utf8"),
    Buffer.from(body, "utf8"),
  ]);
}

/** The key id a receiver pins: the first 16 hex characters of sha256 over the courier key's SPKI. */
export function courierKeyId(spki: Buffer): string {
  return createHash("sha256").update(spki).digest("hex").slice(0, 16);
}

const SIGNATURE_HEADER = /^k=([0-9a-f]{16});t=([0-9]{1,12});s=([A-Za-z0-9_-]{1,200})$/;

export type WebhookVerdict =
  | { readonly ok: true; readonly delivery_id: string; readonly target_id: string }
  | { readonly ok: false; readonly why: "header" | "key" | "time" | "replayed" | "target" | "signature" };

export interface VerifyInput {
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly body: string;
  readonly publicKey: KeyObject;
  readonly nowS: number;
  /**
   * Records the delivery id and answers true only the first time, as one atomic step (an insert on a unique key, or
   * SET NX). A separate check then write would let two copies of one delivery both pass.
   */
  readonly recordFirst: (deliveryId: string) => boolean | Promise<boolean>;
  /** The receiver's own target id, handed over with the courier key when the channel is added. Required: a delivery
   * signed for another target is that target's, however valid its signature (/H10).
   */
  readonly expectTarget: string;
}

/**
 * The receiver's check, as the receiver sample gives it. Exported so the two can never disagree. The id is recorded only
 * once every other check has passed, so a forgery or a stale delivery never spends a genuine id.
 */
export async function verifyWebhook(i: VerifyInput): Promise<WebhookVerdict> {
  const m = SIGNATURE_HEADER.exec(i.headers["wardensec-signature"] ?? "");
  const d = /^([A-Za-z0-9_-]{1,40})\/([A-Za-z0-9_-]{1,40})$/.exec(i.headers["wardensec-delivery"] ?? "");
  if (m === null || d === null) return { ok: false, why: "header" };
  const [, k, t, s] = m as unknown as [string, string, string, string];
  const [, deliveryId, targetId] = d as unknown as [string, string, string];
  const spki = i.publicKey.export({ type: "spki", format: "der" });
  if (k !== courierKeyId(spki)) return { ok: false, why: "key" };
  if (Math.abs(i.nowS - Number(t)) > WEBHOOK_MAX_SKEW_S) return { ok: false, why: "time" };
  if (i.expectTarget !== targetId) return { ok: false, why: "target" };
  const message = signedMessage(targetId, deliveryId, Number(t), i.body);
  if (!verify("sha256", message, i.publicKey, Buffer.from(s, "base64url"))) return { ok: false, why: "signature" };
  if ((await i.recordFirst(deliveryId)) !== true) return { ok: false, why: "replayed" };
  return { ok: true, delivery_id: deliveryId, target_id: targetId };
}

/** Parse a PEM public key, for a receiver that holds the courier key as text. */
export function courierPublicKey(pem: string): KeyObject {
  return createPublicKey(pem);
}

// ---------------------------------------------------------------------------------------------------------------
// Ids

// The product's own ids (destination.ts COURIER_ID): never twelve digits or thirty-two hex characters in a row, which
// the gate reads as an account number or a keyed hash, and would withhold.
const COURIER_ID = /^(?![\s\S]*[0-9]{12})(?![\s\S]*[0-9a-fA-F]{32})[A-Za-z0-9_-]{1,40}$/;

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/**
 * A fresh delivery id: "D-" and 20 Crockford base32 characters (100 random bits). Upper case and digits only, like a
 * ULID, so the gate's entropy detector never reads it as a key; drawn again until it is a courier id.
 */
export function newDeliveryId(random: (n: number) => Buffer = randomBytes): string {
  for (;;) {
    const id = `D-${[...random(20)].map((b) => CROCKFORD[b & 31]).join("")}`;
    if (COURIER_ID.test(id)) return id;
  }
}

// ---------------------------------------------------------------------------------------------------------------
// The URL rule and the address rule

export type WebhookUrlCheck = { readonly ok: true; readonly url: URL } | { readonly ok: false; readonly why: string };

/** https only, port 443 or none, a DNS host with at least one dot, no IP literal, no userinfo, at most 512 characters. */
export function checkWebhookUrl(raw: string): WebhookUrlCheck {
  if (raw.length > WEBHOOK_URL_MAX_CHARS) return { ok: false, why: "too_long" };
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return { ok: false, why: "not_a_url" };
  }
  if (url.protocol !== "https:") return { ok: false, why: "not_https" };
  if (url.port !== "" && url.port !== "443") return { ok: false, why: "port" };
  if (url.username !== "" || url.password !== "") return { ok: false, why: "userinfo" };
  const host = url.hostname;
  if (host.startsWith("[") || isIP(host) !== 0) return { ok: false, why: "ip_literal" };
  // The WHATWG parser turns "0x7f000001" and "2130706433" into dotted quads, which isIP then sees; a name whose last
  // label is all digits is refused anyway, since no public suffix is.
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$/.test(host)) {
    return { ok: false, why: "host" };
  }
  return { ok: true, url };
}

// Two lists, one per family: a BlockList matches an IPv4 address against its IPv4-mapped IPv6 rules, so one list
// holding ::ffff:0:0/96 would refuse every IPv4 address.
const NOT_PUBLIC_V4 = new BlockList();
const NOT_PUBLIC_V6 = new BlockList();
for (const [net, bits] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
] as const) {
  NOT_PUBLIC_V4.addSubnet(net, bits, "ipv4");
}
for (const [net, bits] of [
  ["::", 128],
  ["::1", 128],
  ["::", 96],
  ["::ffff:0:0", 96],
  ["64:ff9b::", 96],
  ["64:ff9b:1::", 48],
  ["100::", 64],
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["fc00::", 7],
  ["fe80::", 10],
  ["fec0::", 10],
  ["ff00::", 8],
] as const) {
  NOT_PUBLIC_V6.addSubnet(net, bits, "ipv6");
}

/** A public unicast address: not loopback, link-local, private, shared, reserved, documentation, multicast or mapped. */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 0) return false;
  return family === 4 ? !NOT_PUBLIC_V4.check(address, "ipv4") : !NOT_PUBLIC_V6.check(address, "ipv6");
}

// ---------------------------------------------------------------------------------------------------------------
// The pinned transport

type WebhookPin =
  | { readonly address: string; readonly family: 4 | 6; readonly proxy?: never }
  | { readonly proxy: string; readonly address?: never; readonly family?: never };

export type PinnedRequest = WebhookPin & {
  readonly url: URL;
  /** The original name: TLS SNI, certificate check and Host. */
  readonly hostname: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly timeoutMs: number;
  /** Aborted, the request is torn down, or never starts. */
  readonly signal?: AbortSignal;
};

const PROXY_AUTHORITY = /^http:\/\/(?:\[[0-9a-f:]+\]|[a-z0-9.-]+)(?::[0-9]+)?\/?$/i;
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

function proxyOrigin(raw: string): string | null {
  const proxy = PROXY_AUTHORITY.test(raw) ? URL.parse(raw) : null;
  if (!proxy || proxy.port === "0" || proxy.hostname.length > 253) return null;
  if (!proxy.hostname.startsWith("[") && !proxy.hostname.split(".").every((l) => DNS_LABEL.test(l))) return null;
  return proxy.origin;
}

function proxyTarget(host: string): boolean {
  return (
    !/(?:^|\.)(?:localhost|local|internal|svc|lan|home\.arpa)$/.test(host) &&
    host.split(".").every((l) => DNS_LABEL.test(l))
  );
}

function connection(r: PinnedRequest): Pick<RequestOptions, "agent" | "lookup"> {
  if (r.proxy !== undefined) {
    if (
      r.hostname !== r.url.hostname ||
      !checkWebhookUrl(r.url.href).ok ||
      !proxyTarget(r.hostname) ||
      !proxyOrigin(r.proxy)
    ) {
      throw new Error("Invalid webhook tunnel");
    }
    return { agent: new ConnectTunnelAgent(r.proxy, r.timeoutMs, { keepAlive: false, maxSockets: 1 }) };
  }
  return {
    agent: false,
    lookup: (_host, opts, cb) => {
      if (opts.all) cb(null, [{ address: r.address, family: r.family }]);
      else cb(null, r.address, r.family);
    },
  };
}

/**
 * One POST to the pinned address. Resolves with the status as soon as the response head arrives; the body is never
 * read, and the connection is destroyed. A redirect is a status like any other: nothing here follows it. Rejects on
 * any network error, a TLS failure (the name is always checked against the certificate) or the timeout.
 */
export function pinnedPost(r: PinnedRequest): Promise<{ status: number }> {
  return new Promise((resolve, reject) => {
    if (r.signal?.aborted) {
      reject(new Error("aborted"));
      return;
    }
    let settled = false;
    const done = (fn: () => void): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      r.signal?.removeEventListener("abort", onAbort);
      fn();
    };
    // A request still waiting for its tunnel reports no error when it is destroyed, so this settles by itself.
    const onAbort = (): void => {
      const e = new Error("aborted");
      req.destroy(e);
      done(() => reject(e));
    };
    const req = request(
      {
        protocol: "https:",
        hostname: r.hostname,
        servername: r.hostname,
        port: r.url.port === "" ? 443 : Number(r.url.port),
        path: `${r.url.pathname}${r.url.search}`,
        method: "POST",
        headers: { ...r.headers, host: r.url.host, "content-length": String(Buffer.byteLength(r.body)) },
        rejectUnauthorized: true,
        ...connection(r),
      },
      (res) => {
        const status = res.statusCode ?? 0;
        // Never read: the body could be endless, and nothing in it is ours to trust.
        res.destroy();
        req.destroy();
        done(() => resolve({ status }));
      },
    );
    const timer = setTimeout(() => {
      req.destroy(new Error("timeout"));
    }, r.timeoutMs);
    r.signal?.addEventListener("abort", onAbort, { once: true });
    req.on("error", (e) => done(() => reject(e)));
    req.end(r.body);
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Sending

export interface ResolvedAddress {
  readonly address: string;
  readonly family: number;
}

export interface WebhookNetwork {
  readonly proxyFor?: (hostname: string) => string | null;
  readonly resolve: (hostname: string) => Promise<readonly ResolvedAddress[]>;
  readonly transport: (r: PinnedRequest) => Promise<{ status: number }>;
  /** Aborted, nothing starts, nothing is waited for, and a request in flight is torn down. */
  readonly signal?: AbortSignal;
}

type WebhookRoute =
  | { readonly ok: true; readonly pin: WebhookPin }
  | { readonly ok: false; readonly reason: "url" | "address" | "resolve" | "network" };

/** Choose once per delivery. Only a direct destination is resolved here. */
export async function webhookRoute(url: URL, deps: WebhookNetwork): Promise<WebhookRoute> {
  const host = url.hostname;
  const raw = deps.proxyFor?.(host);
  if (raw != null) {
    if (!proxyTarget(host)) return { ok: false, reason: "url" };
    const proxy = proxyOrigin(raw);
    return proxy === null ? { ok: false, reason: "network" } : { ok: true, pin: { proxy } };
  }
  let answers: readonly ResolvedAddress[];
  try {
    answers = await deps.resolve(host);
  } catch {
    return { ok: false, reason: "resolve" };
  }
  const first = answers[0];
  if (!first) return { ok: false, reason: "resolve" };
  if (!answers.every((a) => isPublicAddress(a.address))) return { ok: false, reason: "address" };
  return { ok: true, pin: { address: first.address, family: isIP(first.address) === 6 ? 6 : 4 } };
}

export interface WebhookDeps extends WebhookNetwork {
  readonly signer: CourierSigner;
  readonly companion?: CourierSigner & { readonly algorithm: "ml-dsa-87" };
  readonly release: string;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  readonly timeoutMs?: number;
  /** The instant (epoch ms, by `now`) past which nothing starts and nothing is waited for. Absent, there is none. */
  readonly deadline?: number;
  /** One request and no retry: the caller keeps its own tries, each with a delivery id of its own. */
  readonly singleAttempt?: true;
}

/** Settles with `work`, or rejects once `ms` have passed or `signal` aborts: work that never answers holds nobody. */
export async function within<T>(work: Promise<T>, ms: number | null, signal?: AbortSignal): Promise<T> {
  if (ms === null && signal === undefined) return await work;
  let timer: NodeJS.Timeout | undefined;
  let onAbort: (() => void) | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<never>((_, reject) => {
        if (ms !== null) timer = setTimeout(() => reject(new Error("deadline")), Math.max(1, ms));
        onAbort = () => reject(new Error("aborted"));
        if (signal?.aborted) onAbort();
        else signal?.addEventListener("abort", onAbort, { once: true });
      }),
    ]);
  } finally {
    clearTimeout(timer);
    if (onAbort !== undefined) signal?.removeEventListener("abort", onAbort);
  }
}

/** A permanent CONNECT refusal is final. Timeouts, early requests and throttling can clear on retry. */
export function proxyRefusalStatus(error: unknown): number | undefined {
  if (!(error instanceof TunnelRefused)) return undefined;
  const status = error.status;
  return status !== undefined && status >= 400 && status < 500 && status !== 408 && status !== 425 && status !== 429
    ? status
    : undefined;
}

export type WebhookSendOutcome =
  | {
      readonly status: "refused";
      readonly reason: "proxy_refused";
      readonly attempts: number;
      readonly http_status: number;
    }
  | { readonly status: "delivered"; readonly attempts: number; readonly http_status: number }
  | {
      readonly status: "failed";
      readonly reason: "resolve" | "network" | "status" | "redirect";
      readonly attempts: number;
      readonly http_status?: number;
    }
  | { readonly status: "refused"; readonly reason: "url" | "address"; readonly attempts: 0 };

/** Sends `payload` to one target: URL rule, one resolution, the address rule, then one to three signed attempts. */
export async function sendWebhook(
  target: WebhookTarget,
  payload: string,
  deliveryId: string,
  deps: WebhookDeps,
): Promise<WebhookSendOutcome> {
  const checked = checkWebhookUrl(target.url);
  if (!checked.ok) return { status: "refused", reason: "url", attempts: 0 };
  const hostname = checked.url.hostname;
  const left = (): number | null => (deps.deadline === undefined ? null : deps.deadline - deps.now());
  const passed = (delay: number): boolean => {
    const ms = left();
    return deps.signal?.aborted === true || (ms !== null && delay >= ms);
  };
  if (passed(0)) return { status: "failed", reason: "network", attempts: 0 };
  const route = await within(webhookRoute(checked.url, deps), left(), deps.signal).catch(
    () => ({ ok: false, reason: "resolve" }) as const,
  );
  if (!route.ok) {
    const { reason } = route;
    return reason === "address" || reason === "url"
      ? { status: "refused", reason, attempts: 0 }
      : { status: "failed", reason, attempts: 0 };
  }
  const keyId = courierKeyId(deps.signer.spki);

  let last: WebhookSendOutcome = { status: "failed", reason: "network", attempts: 0 };
  const delays = deps.singleAttempt === true ? [0] : WEBHOOK_RETRY_DELAYS_MS;
  for (const [index, delay] of delays.entries()) {
    if (passed(delay)) return last;
    if (delay > 0) await within(deps.sleep(delay), null, deps.signal).catch(() => undefined);
    const attempts = index + 1;
    // Signed per attempt: a retry carries its own time.
    const t = Math.floor(deps.now() / 1000);
    const sig = await deps.signer.sign(signedMessage(target.target_id, deliveryId, t, payload));
    const pair: Record<string, string> = {};
    if (deps.companion) {
      const { spki, algorithm } = deps.companion;
      const message = signedMessage(target.target_id, deliveryId, t, payload);
      if (
        algorithm !== "ml-dsa-87" ||
        spki.length !== 2614 ||
        spki.subarray(0, 22).toString("hex") !== "30820a32300b060960864801650304031303820a2100"
      )
        throw new Error("Invalid webhook companion key");
      const pq = createPublicKey({ key: spki, format: "der", type: "spki" });
      const signature = await deps.companion.sign(message);
      if (signature.length !== 4627 || !verify(null, message, pq, signature))
        throw new Error("Invalid webhook companion signature");
      pair["wardensec-signatures"] =
        `alg=P-256;k=${keyId};t=${t};s=${sig.toString("base64url")},alg=${algorithm};k=${courierKeyId(spki)};t=${t};s=${signature.toString("base64url")}`;
    }
    const headers = {
      ...pair,
      "content-type": "application/json",
      "user-agent": `wardensec-courier/${deps.release}`,
      "wardensec-delivery": `${deliveryId}/${target.target_id}`,
      "wardensec-signature": `k=${keyId};t=${t};s=${sig.toString("base64url")}`,
    };
    // The wait and the signing may have used up the time.
    if (passed(0)) return last;
    const timeoutMs = Math.max(1, Math.min(deps.timeoutMs ?? WEBHOOK_TIMEOUT_MS, left() ?? Number.POSITIVE_INFINITY));
    let status: number;
    try {
      ({ status } = await within(
        deps.transport({
          url: checked.url,
          hostname,
          ...route.pin,
          headers,
          body: payload,
          timeoutMs,
          ...(deps.signal === undefined ? {} : { signal: deps.signal }),
        }),
        left(),
        deps.signal,
      ));
    } catch (error) {
      const denied = proxyRefusalStatus(error);
      if (denied !== undefined) return { status: "refused", reason: "proxy_refused", attempts, http_status: denied };
      last = { status: "failed", reason: "network", attempts };
      continue;
    }
    if (status >= 200 && status < 300) return { status: "delivered", attempts, http_status: status };
    if (status >= 300 && status < 400) return { status: "failed", reason: "redirect", attempts, http_status: status };
    last = { status: "failed", reason: "status", attempts, http_status: status };
    if (status < 500) return last;
  }
  return last;
}

// ---------------------------------------------------------------------------------------------------------------
// The gated delivery

/** The body a target receives: `{text}` for a chat target, the whole body for json (destination.ts webhookBytes). */
export function webhookPayload(body: { readonly text: string }, format: WebhookFormat): string {
  return format === "chat" ? JSON.stringify({ text: body.text }) : JSON.stringify(body);
}

/** The gate's verdict, as src/notify/deliver.ts gateWebhook returns it. */
export type WebhookGateVerdict =
  | { readonly ok: true; readonly body: { readonly text: string } }
  | { readonly ok: false; readonly codes: readonly string[] };

export interface DeliverWebhookDeps extends WebhookDeps {
  readonly gate: (body: unknown) => WebhookGateVerdict;
  /** The fixed withheld sentence for the refusal's codes (deliver.ts withheldText). */
  readonly withheld: (codes: readonly string[]) => string;
}

export type WebhookDelivery = WebhookSendOutcome &
  ({ readonly withheld: false } | { readonly withheld: true; readonly codes: readonly string[] });

/**
 * Gate, then send. A refused body is replaced by `{text: <withheld sentence>}`, signed and sent the same way, and the
 * outcome says it was withheld, so the caller opens its finding: a report is never silently dropped.
 */
export async function deliverWebhook(
  i: { readonly target: WebhookTarget; readonly body: unknown; readonly delivery_id: string },
  deps: DeliverWebhookDeps,
): Promise<WebhookDelivery> {
  const verdict = deps.gate(i.body);
  if (verdict.ok) {
    const sent = await sendWebhook(i.target, webhookPayload(verdict.body, i.target.format), i.delivery_id, deps);
    return { ...sent, withheld: false };
  }
  const text = deps.withheld(verdict.codes);
  const sent = await sendWebhook(i.target, JSON.stringify({ text }), i.delivery_id, deps);
  return { ...sent, withheld: true, codes: [...verdict.codes] };
}
