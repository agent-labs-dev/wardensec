import { createRequestHandler, type ProxyEnv } from "../net/http.js";

// Each factory shares one tunnel budget across destinations.
export const SCAN_PROXY_SOCKETS = 64;

export function scanRequestHandler(env: ProxyEnv) {
  return createRequestHandler(env, { maxProxySockets: SCAN_PROXY_SOCKETS });
}
