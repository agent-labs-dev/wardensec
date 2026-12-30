import type { ProxyEnv } from "../../awslite/proxy.js";
import type { Credentials } from "../../awslite/sigv4.js";
import type { Cluster } from "../../awslite/svc/eks.js";
import {
  abortError,
  assertReadablePath,
  buildQuery,
  decodeResponse,
  K8sByteBudgetError,
  type K8sGetOptions,
  type K8sTransport,
  MAX_RESPONSE_BYTES,
} from "../../collectors/k8s/client.js";
import { eksEndpointUrl } from "../../install/kube/endpoint.js";
import { clusterOfArn, tokenSource } from "../../install/kube/token.js";
import { createAgents, HttpError, request } from "../../net/http.js";
import { USER_AGENT } from "../../version.js";

const REQUEST_TIMEOUT_MS = 5_000;

interface EksEndpoint {
  url: URL;
  ca: string;
}

function verifiedEndpoint(optedInArn: string, cluster: Cluster): EksEndpoint {
  const selected = clusterOfArn(optedInArn);
  if (
    cluster.arn !== optedInArn ||
    cluster.name !== selected.name ||
    cluster.status !== "ACTIVE" ||
    cluster.endpoint === null ||
    cluster.certificateAuthority === null ||
    cluster.certificateAuthority.length === 0
  )
    throw new Error("The selected EKS cluster has no verified API endpoint.");
  const url = eksEndpointUrl(optedInArn, cluster.endpoint);
  return { url, ca: cluster.certificateAuthority.toString("utf8") };
}

export type EndpointReading = { reachable: boolean; observed_at: string };

/** Run from the scanner network. An authentication refusal still proves that TLS reached the selected endpoint. */
export async function probeEksEndpoint(
  optedInArn: string,
  cluster: Cluster,
  env: ProxyEnv,
  signal?: AbortSignal,
): Promise<EndpointReading> {
  const endpoint = verifiedEndpoint(optedInArn, cluster);
  let reachable = false;
  try {
    const result = await request(
      new URL("/version", endpoint.url),
      {
        ca: endpoint.ca,
        rejectUnauthorized: true,
        timeoutMs: REQUEST_TIMEOUT_MS,
        maxBytes: 64 * 1024,
        ...(signal === undefined ? {} : { signal }),
      },
      env,
    );
    reachable = result.status === 200 || result.status === 401 || result.status === 403;
  } catch (error) {
    if (!(error instanceof HttpError) || signal?.aborted === true) throw error;
  }
  return { reachable, observed_at: new Date().toISOString() };
}

export function eksK8sTransport(
  optedInArn: string,
  cluster: Cluster,
  credentials: () => Promise<Credentials>,
  env: ProxyEnv,
): K8sTransport {
  const endpoint = verifiedEndpoint(optedInArn, cluster);
  return httpsK8sTransport(endpoint, tokenSource(credentials, clusterOfArn(optedInArn)), env);
}

export function httpsK8sTransport(
  endpoint: { url: URL; ca: string },
  token: () => Promise<string>,
  env: ProxyEnv,
): K8sTransport {
  if (endpoint.url.protocol !== "https:" || endpoint.ca.length === 0) {
    throw new Error("The Kubernetes API transport requires HTTPS and the cluster certificate authority.");
  }
  const origin = endpoint.url.origin;
  const ca = endpoint.ca;
  const agents = createAgents(env, { keepAlive: true, maxSockets: 8 });
  return {
    clusterCa: ca,
    async get(path: string, query?: Readonly<Record<string, string>>, opts: K8sGetOptions = {}) {
      assertReadablePath(path);
      if (opts.signal?.aborted) throw abortError(opts.signal.reason);
      const bearer = await token();
      if (opts.signal?.aborted) throw abortError(opts.signal.reason);
      try {
        opts.onDispatch?.();
        const res = await request(
          new URL(`${path}${buildQuery(query)}`, origin),
          {
            agents,
            ca,
            rejectUnauthorized: true,
            headers: {
              Authorization: `Bearer ${bearer}`,
              Accept: opts.accept ?? "application/json",
              "User-Agent": USER_AGENT,
            },
            timeoutMs: REQUEST_TIMEOUT_MS,
            maxBytes: Math.min(opts.maxBytes ?? MAX_RESPONSE_BYTES, MAX_RESPONSE_BYTES),
            ...(opts.signal === undefined ? {} : { signal: opts.signal }),
            ...(opts.onData === undefined ? {} : { onData: opts.onData }),
          },
          env,
        );
        return decodeResponse(res.status, res.headers, res.body);
      } catch (error) {
        if (error instanceof HttpError && error.code === "BodyTooLarge") throw new K8sByteBudgetError(path);
        throw error;
      }
    },
  };
}
