// The egress proxy's allowlist as the release states it: the gate's document and the hosts it admits, read with the
// proxy's own parser.
//   npx tsx tools/egress-allowlist.ts <home-region> [<proxied-region>,...] [<account>,...]

import { pathToFileURL } from "node:url";
import { type EgressEntry, HOST_CLASS, type HostClass, parseEgressConfig } from "../src/egress/config.js";
import { egressConfigText, egressHosts } from "../src/install/gate-docs.js";

export { HOST_CLASS, type HostClass };

export interface AllowlistInputs {
  readonly region: string;
  readonly proxiedRegions: readonly string[];
  readonly endpointServices: readonly string[];
  readonly workloadHosts: readonly string[];
  readonly console: boolean;
  readonly s3ControlAccounts: readonly string[];
}

/** The document the gate writes into ConfigMap wardensec-egress-config-<sha16> for these inputs. */
export function proxyAllowlistText(i: AllowlistInputs): string {
  return egressConfigText(i);
}

/** The entries a document admits, in its own order; throws on a document the proxy would refuse. */
export function allowlistEntries(text: string): EgressEntry[] {
  const p = parseEgressConfig(text);
  if (!p.ok) throw new Error(`egress allowlist refused: ${p.reason}`);
  return [...p.config.hosts].map(([host, cls]) => ({ host, class: cls }));
}

/** The hosts a document admits, sorted. */
export function allowlistHosts(text: string): string[] {
  return allowlistEntries(text).map((e) => e.host);
}

/** The hosts these inputs allow, as the derivation lists them (each once, sorted). */
export function proxyAllowlistHosts(i: AllowlistInputs): string[] {
  return egressHosts(i);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [region, proxied = "", accounts = ""] = process.argv.slice(2);
  if (region === undefined) {
    process.stderr.write("usage: egress-allowlist.ts <home-region> [<proxied-region>,...] [<account>,...]\n");
    process.exit(64);
  }
  process.stdout.write(
    proxyAllowlistText({
      region,
      proxiedRegions: proxied === "" ? [] : proxied.split(","),
      endpointServices: [],
      workloadHosts: [],
      console: true,
      s3ControlAccounts: accounts === "" ? [] : accounts.split(","),
    }),
  );
}
