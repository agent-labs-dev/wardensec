import { type EventConn, type HOST_FORMS, TLS_CIPHERS, TLS_VERSIONS } from "../model/index.js";

// The connection facts of one CloudTrail record, decided here while the raw record is in memory: what AWS wrote
// about the TLS session, the endpoint and the credential.

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v !== "" ? v : undefined;
}

function oneOf<T extends string>(list: readonly T[], v: string | undefined): T | undefined {
  if (v === undefined) return undefined;
  return (list as readonly string[]).includes(v) ? (v as T) : ("other" as T);
}

const SERVICE = "[a-z0-9-]{1,63}";
const REGION = "[a-z]{2}(?:-[a-z]+)+-[0-9]";

/** A host header's form; never the host. */
export function hostForm(host: string): (typeof HOST_FORMS)[number] {
  const h = host.toLowerCase().replace(/:[0-9]+$/, "");
  if (/(^|\.)vpce(-[a-z0-9]+)?\./.test(h) || h.includes(".vpce.")) return "vpce";
  if (new RegExp(`^${SERVICE}-fips\\.(${REGION}\\.)?amazonaws\\.com$`).test(h)) return "fips";
  if (new RegExp(`^${SERVICE}\\.(${REGION}\\.)?api\\.aws$`).test(h)) return "dualstack";
  if (new RegExp(`^${SERVICE}\\.dualstack\\.(${REGION}\\.)?amazonaws\\.com$`).test(h)) return "dualstack";
  if (new RegExp(`^${SERVICE}\\.${REGION}\\.amazonaws\\.com$`).test(h)) return "regional";
  if (new RegExp(`^${SERVICE}\\.amazonaws\\.com$`).test(h)) return "global";
  return "other";
}

/** The connection facts of a raw record. */
export function connOf(raw: Record<string, unknown>): EventConn {
  const tls = isObject(raw.tlsDetails) ? raw.tlsDetails : {};
  const identity = isObject(raw.userIdentity) ? raw.userIdentity : {};
  const key = str(identity.accessKeyId);
  const version = oneOf(TLS_VERSIONS, str(tls.tlsVersion));
  const cipher = oneOf(TLS_CIPHERS, str(tls.cipherSuite));
  const host = str(tls.clientProvidedHostHeader);
  return {
    ...(version === undefined ? {} : { tls: version }),
    ...(cipher === undefined ? {} : { cipher }),
    ...(host === undefined ? {} : { host: hostForm(host) }),
    vpce: str(raw.vpcEndpointId) !== undefined,
    key:
      key === undefined ? "none" : key.startsWith("ASIA") ? "temporary" : key.startsWith("AKIA") ? "long_term" : "none",
    console: raw.sessionCredentialFromConsole === true || raw.sessionCredentialFromConsole === "true",
  };
}
