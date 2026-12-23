import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { SdkLoader } from "../aws-call.js";

// Test-only: the REAL AWS SDK, offline. A fake loader (src/setup/__fixtures__/sdk.ts) answers for the SDK and so
// never runs what the SDK does to the configuration it is given; this loader hands Warden the real client classes,
// each constructed with exactly the configuration Warden builds plus one thing: a requestHandler (the SDK's own option)
// that records the signed request and answers it, so nothing reaches the network.
//
// Packages resolve from the setup tree (setup/node_modules, what /opt/wardensec carries) when it is installed
// (`npm ci --prefix setup`), else from the deployed tree's node_modules; a package in neither is `null`.

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const SETUP_TREE = join(ROOT, "setup", "node_modules");
const fromSetup = createRequire(join(SETUP_TREE, "resolve.js"));
const fromRoot = createRequire(join(ROOT, "package.json"));

/** Where `pkg` resolves for these tests: the setup tree first, then the deployed tree; null when neither has it. */
export function realSdkPath(pkg: string): { file: string; tree: "setup" | "root" } | null {
  try {
    return { file: fromSetup.resolve(pkg), tree: "setup" };
  } catch {
    // A package can have metadata in the setup tree without a usable client entry point.
  }
  try {
    return { file: fromRoot.resolve(pkg), tree: "root" };
  } catch {
    return null;
  }
}

/** Production's `import(pkg)` of the same file. */
export async function importRealSdk(pkg: string): Promise<Record<string, unknown>> {
  const at = realSdkPath(pkg);
  if (at === null) throw new Error(`${pkg} is installed in neither tree`);
  return (await import(pathToFileURL(at.file).href)) as Record<string, unknown>;
}

/** The request as the SDK put it on the wire, signed. */
export interface SentRequest {
  method: string;
  hostname: string;
  path: string;
  headers: Record<string, string>;
  body: string;
}

/** What the stub answers: a status, headers and a body, or a thrown error (a refused connection, say). */
export type StubAnswer = { status: number; headers?: Record<string, string>; body?: string } | { throws: Error };

/** The SDK's requestHandler option, answering every request from `answer` and recording it. */
export function stubRequestHandler(answer: (req: SentRequest) => StubAnswer) {
  const sent: SentRequest[] = [];
  const handler = {
    metadata: { handlerProtocol: "http/1.1" },
    handle(request: {
      method: string;
      hostname: string;
      path: string;
      query?: Record<string, unknown>;
      headers: Record<string, string>;
      body?: unknown;
    }) {
      const body =
        typeof request.body === "string"
          ? request.body
          : request.body instanceof Uint8Array
            ? Buffer.from(request.body).toString("utf8")
            : "";
      const req: SentRequest = {
        method: request.method,
        hostname: request.hostname,
        path: request.path,
        headers: Object.fromEntries(Object.entries(request.headers).map(([k, v]) => [k.toLowerCase(), v])),
        body,
      };
      sent.push(req);
      const a = answer(req);
      if ("throws" in a) return Promise.reject(a.throws);
      return Promise.resolve({
        response: {
          statusCode: a.status,
          reason: "",
          headers: a.headers ?? {},
          body: Readable.from([Buffer.from(a.body ?? "", "utf8")]),
        },
      });
    },
    updateHttpClientConfig: () => undefined,
    httpHandlerConfigs: () => ({}),
    destroy: () => undefined,
  };
  return { handler, sent };
}

/** Every configuration Warden handed a real client's constructor, in order. */
export interface Constructed {
  client: string;
  config: Record<string, unknown>;
}

/**
 * A loader of the real packages whose client classes are the real ones with `requestHandler` added to the
 * configuration Warden builds (and nothing else changed). Non-client exports (commands, the credential chain) are the
 * real ones untouched.
 */
export function realSdkLoader(handler: unknown): { loader: SdkLoader; constructed: Constructed[] } {
  const constructed: Constructed[] = [];
  const loader: SdkLoader = async (pkg) => {
    const mod = await importRealSdk(pkg);
    const out: Record<string, unknown> = { ...mod };
    for (const [name, value] of Object.entries(mod)) {
      if (!/Client$/.test(name) || typeof value !== "function") continue;
      const Real = value as new (config: Record<string, unknown>) => object;
      if (typeof (Real.prototype as { send?: unknown }).send !== "function") continue;
      out[name] = class extends Real {
        constructor(config: Record<string, unknown>) {
          constructed.push({ client: name, config });
          super({ ...config, requestHandler: handler });
        }
      };
    }
    return out;
  };
  return { loader, constructed };
}

/** STS GetCallerIdentity's documented answer (query protocol, XML), for a full round trip through the real parser. */
export function callerIdentityXml(arn: string, account: string): string {
  return [
    '<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">',
    "  <GetCallerIdentityResult>",
    `    <Arn>${arn}</Arn>`,
    "    <UserId>AROAEXAMPLEUSERID:you</UserId>",
    `    <Account>${account}</Account>`,
    "  </GetCallerIdentityResult>",
    "  <ResponseMetadata><RequestId>01234567-89ab-cdef-0123-456789abcdef</RequestId></ResponseMetadata>",
    "</GetCallerIdentityResponse>",
  ].join("\n");
}
