// The egress proxy's configuration: the exact hosts the proxy lets a CONNECT reach on 443, each with its host class.
// The gate derives it at every apply from its own reads (src/install/gate-docs.ts) and the chart mounts it as the
// content-addressed ConfigMap wardensec-egress-config-<sha16>; the proxy reads it once at start.
//
// One format, one writer and one parser, both here. The gate's trust-path zip carries this file, so it imports only the
// one JSON parse: no package, no logger, no clock. The parser fails closed: a document that is not exactly what
// formatEgressConfig writes (version, keys, host grammar, class, byte order, size) is refused whole, and a proxy with no
// valid document does not start. There is no wildcard, no suffix match, no port and no path: an entry admits one host on 443.

import { parseUnknown } from "../json/parse.js";

/** The host classes the proxy counts connections and bytes by (the catalogue's `host_class` label domain). */
export const HOST_CLASS = ["sts", "s3", "logs", "regional_api", "global_api", "model_router"] as const;
export type HostClass = (typeof HOST_CLASS)[number];

const GLOBAL_API_SERVICES: ReadonlySet<string> = new Set(["iam", "organizations", "account", "ce"]);
/** The class of host an API call ("service:Action") goes out to, so a failed read can say where it went. */
export function apiHostClass(api: string): HostClass {
  const service = api.split(":")[0] ?? "";
  if (service === "sts" || service === "logs") return service;
  if (service === "s3" || service === "s3-control") return "s3";
  return GLOBAL_API_SERVICES.has(service) ? "global_api" : "regional_api";
}

/** The ConfigMap key the document lives under, and the file the egress pod reads. */
export const EGRESS_CONFIG_KEY = "egress.json";
export const EGRESS_CONFIG_DIR = "/etc/wardensec-egress";
export const EGRESS_CONFIG_PATH = `${EGRESS_CONFIG_DIR}/${EGRESS_CONFIG_KEY}`;
/** The port the proxy listens on (Service wardensec-egress, the pods' HTTPS_PROXY). */
export const EGRESS_LISTEN_PORT = 3128;
/** The one upstream port: CONNECT to anything else is refused. */
export const EGRESS_UPSTREAM_PORT = 443;

export const EGRESS_CONFIG_VERSION = 1;
/** Ceilings: a real document lists a few hundred hosts in a few tens of kilobytes. */
export const EGRESS_CONFIG_MAX_BYTES = 512 * 1024;
export const EGRESS_CONFIG_MAX_HOSTS = 4096;

export interface EgressEntry {
  readonly host: string;
  readonly class: HostClass;
}
export interface EgressConfig {
  readonly hosts: ReadonlyMap<string, HostClass>;
}

// A DNS name of two or more labels, lower case, at most 253 octets, whose last label is not all digits (an address
// literal is never a host on the list).
const LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
const HOST_NAME = new RegExp(`^${LABEL}(\\.${LABEL})+$`);
export function isEgressHostName(h: string): boolean {
  return h.length <= 253 && HOST_NAME.test(h) && !/\.[0-9]+$/.test(h);
}

const isHostClass = (v: unknown): v is HostClass =>
  typeof v === "string" && (HOST_CLASS as readonly string[]).includes(v);
const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/**
 * The document for these entries: each host once, in byte order, one class each. Throws on a host that is not a host
 * name, a class outside HOST_CLASS, a host listed under two classes, or more hosts than the ceiling: the writer never
 * produces a document the parser would refuse.
 */
export function formatEgressConfig(entries: readonly EgressEntry[]): string {
  const by = new Map<string, HostClass>();
  for (const e of entries) {
    if (!isEgressHostName(e.host)) throw new Error("egress config: not a host name");
    if (!isHostClass(e.class)) throw new Error("egress config: not a host class");
    const had = by.get(e.host);
    if (had !== undefined && had !== e.class) throw new Error("egress config: a host under two classes");
    by.set(e.host, e.class);
  }
  if (by.size === 0 || by.size > EGRESS_CONFIG_MAX_HOSTS) throw new Error("egress config: host count out of range");
  const hosts = [...by.keys()].sort(byteOrder).map((host) => ({ host, class: by.get(host) as HostClass }));
  const text = `${JSON.stringify({ v: EGRESS_CONFIG_VERSION, hosts })}\n`;
  if (text.length > EGRESS_CONFIG_MAX_BYTES) throw new Error("egress config: too large");
  return text;
}

/** Why a document was refused: closed words, never the document's own text. */
export const EGRESS_CONFIG_REFUSALS = [
  "too_large",
  "not_json",
  "not_object",
  "version",
  "keys",
  "host_count",
  "entry",
  "host_name",
  "host_class",
  "order",
] as const;
export type EgressConfigRefusal = (typeof EGRESS_CONFIG_REFUSALS)[number];

export type EgressConfigParse =
  | { readonly ok: true; readonly config: EgressConfig }
  | { readonly ok: false; readonly reason: EgressConfigRefusal };

const exactKeys = (o: object, keys: readonly string[]): boolean => {
  const own = Object.keys(o);
  return own.length === keys.length && keys.every((k) => Object.hasOwn(o, k));
};
const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** The document as the proxy's allowlist, or the first reason it is refused. */
export function parseEgressConfig(text: string): EgressConfigParse {
  const no = (reason: EgressConfigRefusal): EgressConfigParse => ({ ok: false, reason });
  if (typeof text !== "string" || text.length > EGRESS_CONFIG_MAX_BYTES) return no("too_large");
  let doc: unknown;
  try {
    doc = parseUnknown(text);
  } catch {
    return no("not_json");
  }
  if (!isRecord(doc)) return no("not_object");
  if (!exactKeys(doc, ["v", "hosts"])) return no("keys");
  if (doc.v !== EGRESS_CONFIG_VERSION) return no("version");
  const list = doc.hosts;
  if (!Array.isArray(list) || list.length === 0 || list.length > EGRESS_CONFIG_MAX_HOSTS) return no("host_count");
  const hosts = new Map<string, HostClass>();
  let prev = "";
  for (const e of list) {
    if (!isRecord(e) || !exactKeys(e, ["host", "class"])) return no("entry");
    const { host, class: cls } = e;
    if (typeof host !== "string" || !isEgressHostName(host)) return no("host_name");
    if (!isHostClass(cls)) return no("host_class");
    if (prev !== "" && !(prev < host)) return no("order");
    prev = host;
    hosts.set(host, cls);
  }
  return { ok: true, config: { hosts } };
}
