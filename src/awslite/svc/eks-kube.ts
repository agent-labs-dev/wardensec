import { X509Certificate } from "node:crypto";
import { type RequestOptions, request } from "node:https";
import { isIPv4 } from "node:net";
import { isObject, type JsonObject, parseJson } from "../json.js";
import { collectPages } from "../protocol.js";
import type { Ec2Client } from "./ec2.js";
import { eksClient } from "./eks.js";
import { clusterOfArn, eksEndpointUrl, eksToken } from "./eks-token.js";
import type { ServiceOptions } from "./service.js";

const SERVICE = "eks";

type Dial = (options: RequestOptions, body: string) => Promise<{ status: number; text: string }>;

// Do not follow redirects, resolve the public hostname or put a bearer credential in an exception.
const dial: Dial = (options, body) =>
  new Promise((resolve, reject) => {
    const failed = () => reject(new Error("Kubernetes response unavailable"));
    const req = request(options, (res) => {
      const chunks: Buffer[] = [];
      let length = 0;
      res.on("data", (chunk: Buffer) => {
        length += chunk.length;
        if (length > 4 * 1024 * 1024) res.destroy(new Error("response too large"));
        else chunks.push(chunk);
      });
      res.once("error", failed);
      res.once("end", () => {
        if (!res.complete || !res.statusCode) return failed();
        resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString("utf8") });
      });
    });
    const timer = setTimeout(() => req.destroy(new Error("deadline")), 10_000);
    req.once("close", () => clearTimeout(timer));
    req.once("error", failed);
    req.end(body);
  });

export function kubeApi(
  arn: string,
  opts: ServiceOptions,
  ec2: Pick<Ec2Client, "describeNetworkInterfaces">,
  send: Dial = dial,
  beforeSend?: () => Promise<void>,
) {
  const cluster = clusterOfArn(arn);
  if (cluster.region !== opts.region || opts.host !== undefined) throw new RangeError("Unexpected cluster");
  const eks = eksClient(opts);

  async function call(method: string, path: string, body?: JsonObject) {
    const c = await eks.describeCluster(cluster.name);
    if (
      !(
        c.arn === arn &&
        c.name === cluster.name &&
        c.status === "ACTIVE" &&
        c.endpointPrivateAccess &&
        c.endpoint &&
        c.certificateAuthority &&
        c.vpcId &&
        c.clusterSecurityGroupId
      )
    )
      throw new RangeError("ClusterIdentityUnread");
    const servername = eksEndpointUrl(arn, c.endpoint).hostname;
    const ca = c.certificateAuthority;
    if (!new X509Certificate(ca).ca) throw new RangeError("ClusterAuthorityUnread");
    const description = `Amazon ${SERVICE.toUpperCase()} ${cluster.name}`;
    const filters = [
      { name: "vpc-id", values: [c.vpcId] },
      { name: "description", values: [description] },
      { name: "requester-managed", values: ["true"] },
    ] as const;
    const enis = await collectPages((token) => ec2.describeNetworkInterfaces({ filters }, token), {
      maxPages: 8,
      maxItems: 64,
    });
    const addresses = enis.flatMap((n) => {
      const ip = n.privateIpAddress;
      if (
        n.vpcId !== c.vpcId ||
        n.description !== description ||
        !n.requesterManaged ||
        n.status !== "in-use" ||
        n.interfaceType !== "interface" ||
        !n.subnetId ||
        !c.subnetIds.includes(n.subnetId) ||
        !n.groups.some((g) => g.groupId === c.clusterSecurityGroupId) ||
        !ip ||
        !isIPv4(ip) ||
        !/^(?:10|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|172\.(?:1[6-9]|2\d|3[01])|192\.168)\./.test(ip)
      )
        return [];
      return [ip];
    });
    if (!addresses.length) throw new RangeError("PrivateEndpointUnread");
    const now = opts.now?.() ?? new Date();
    const token = eksToken(opts.credentials(), cluster, now);
    if (!(token.reuseUntil > now)) throw new RangeError("SessionExpired");
    const payload = body ? JSON.stringify(body) : "";
    const headers = {
      host: servername,
      authorization: `Bearer ${token.token}`,
      accept: "application/json",
      ...(body
        ? {
            "content-type": method === "PATCH" ? "application/merge-patch+json" : "application/json",
            "content-length": Buffer.byteLength(payload),
          }
        : {}),
    };
    if (method !== "GET") await beforeSend?.();
    const response = await send(
      {
        host: addresses[Math.floor(now.getTime() / 1000) % addresses.length],
        port: 443,
        servername,
        ca,
        rejectUnauthorized: true,
        agent: false,
        method,
        path,
        headers,
      },
      payload,
    );
    if (method === "GET" && response.status === 404) {
      const status = parseJson(response.text);
      if (isObject(status) && status.kind === "Status" && status.reason === "NotFound" && status.code === 404)
        return null;
    }
    if ([400, 401, 403, 404, 409, 422].includes(response.status))
      throw Object.assign(new Error("Kubernetes refused the request"), {
        kind: "client",
        code: `Kubernetes${response.status}`,
      });
    if (response.status < 200 || response.status >= 300) throw new Error("Kubernetes response unavailable");
    if (method !== "GET") return null;
    const result = parseJson(response.text);
    if (!isObject(result)) throw new RangeError("KubernetesObjectUnread");
    return result;
  }
  return {
    getObject: (path: string) => call("GET", path),
    async write(method: "PATCH" | "POST" | "DELETE", path: string, body: JsonObject) {
      await call(method, path, body);
    },
  };
}
