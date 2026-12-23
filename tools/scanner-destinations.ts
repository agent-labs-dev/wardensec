import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { buildSync } from "esbuild";

// The full and hourly commands share the lifecycle; tick also has its own entry. Discover both client
// families from their emitted code, including collectors which bypass the scanner's client factory.
export function scannerDestinations(home: string, region: string, account: string): ReadonlyMap<string, string> {
  const hosts = new Map<string, string>();
  const sdk = createRequire(import.meta.url);
  for (const pkg of packages) {
    const modules = sdk(pkg) as Record<
      string,
      new (config: {
        region: string;
      }) => {
        config: { endpointProvider(params: Record<string, string | boolean>): { url: URL } };
        destroy(): void;
      }
    >;
    const name = Object.keys(modules).find((name) => name.endsWith("Client") && !name.startsWith("__"));
    const Client = name && modules[name];
    if (!Client) throw new Error(`missing SDK client: ${pkg}`);
    const service = pkg.split("client-")[1];
    const target = service === "s3" || service === "s3-control" ? home : region;
    const client = new Client({ region: target });
    try {
      hosts.set(
        pkg,
        client.config.endpointProvider({
          Region: target,
          AccountId: account,
          RequiresAccountId: true,
          UseDualStack: false,
          UseFIPS: false,
        }).url.hostname,
      );
    } finally {
      client.destroy();
    }
  }
  for (const [path, prefix] of lite) {
    // Model binding and logging checks, observability checks and finding imports use the home region.
    const target = prefix === "bedrock" || prefix === "oam" || prefix === "securityhub" ? home : region;
    const signingRegion = prefix === "account" || prefix === "ce" ? "us-east-1" : target;
    const host = prefix === "iam" ? "iam.amazonaws.com" : `${prefix}.${signingRegion}.amazonaws.com`;
    hosts.set(path, globalHosts.get(path) ?? host);
  }
  return hosts;
}

const built = buildSync({
  entryPoints: ["src/run/lifecycle.ts", "src/run/tick.ts"],
  bundle: true,
  write: false,
  outdir: "out",
  platform: "node",
  format: "esm",
  packages: "external",
  metafile: true,
});
const outputs = Object.values(built.metafile.outputs);
const packages = new Set(
  outputs.flatMap((output) => output.imports.map((i) => i.path).filter((path) => path.startsWith("@aws-sdk/client-"))),
);
const lite = new Map<string, string>();
const globalHosts = new Map<string, string>();
for (const output of outputs)
  for (const [path, bytes] of Object.entries(output.inputs)) {
    if (!bytes.bytesInOutput || !path.startsWith("src/awslite/svc/") || lite.has(path)) continue;
    if (path.endsWith("/physical-id.ts") || path.endsWith("/service.ts")) continue;
    const source = readFileSync(path, "utf8");
    // Match the client's commercial global endpoint, independently of its signing Region.
    const global = /globalEndpoint\(\s*"([\w.-]+\.amazonaws\.com)"/.exec(source)?.[1];
    if (global) globalHosts.set(path, global);
    const prefix = path.endsWith("/bedrock-runtime.ts")
      ? "bedrock-runtime"
      : (/(?:clientOptions|serviceEndpoint|partitionEndpoint)\(\s*"([\w-]+)"/.exec(source)?.[1] ??
        /const (?:SERVICE|service) = "([\w-]+)"/.exec(source)?.[1]);
    if (!prefix) throw new Error(`scanner client endpoint could not be identified: ${path}`);
    lite.set(path, prefix);
  }
