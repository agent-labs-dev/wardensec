// The egress allowlist ConfigMap checked against the content address its name carries (PROXY_ALLOWLIST_DRIFT).

import { configSha16 } from "../chart/sha16.js";

const EGRESS_CONFIG_NAME = /^wardensec-egress-config-([0-9a-f]{16})$/;

// null for any other name. The address covers the whole data map, so an extra key is drift; the chart writes no binary.
export function egressConfigContentAddressed(
  name: string,
  data: Readonly<Record<string, string>> | undefined,
  binaryData: Readonly<Record<string, string>> | undefined,
): boolean | null {
  const named = EGRESS_CONFIG_NAME.exec(name);
  if (named === null) return null;
  if (data === undefined || (binaryData !== undefined && Object.keys(binaryData).length > 0)) return false;
  try {
    return configSha16({ ...data }) === named[1];
  } catch {
    return false;
  }
}

export interface EgressConfigsSeen {
  // The ConfigMap list ran to its end.
  readonly listed: boolean;
  readonly seen: number;
  readonly drifted: number;
}
