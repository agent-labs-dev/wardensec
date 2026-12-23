import type { HttpRequest, HttpResponse } from "../../awslite/http.js";
import { INSTALLER_KEY } from "../../install/__fixtures__/uninstall-policy.js";
import { answer, jsonAnswer, xmlAnswer } from "../../testing/__fixtures__/awslite-fake.js";
import { SdkError } from "./sdk.js";

// Test-only: the administrator's session ending part way through a run, over the uninstall estate. From the moment
// `ends` first answers true for a call, every call signed with that session is answered as AWS answers an expired one
// (ExpiredToken, ExpiredTokenException, or EC2's RequestExpired), through the SDK door and the signed transport alike.
// The Wardensec-Installer session assumed from it has an end of its own, so it keeps working unless the test says
// otherwise; no new one can be assumed.

export interface SessionCall {
  /** The SDK's IAM service name, or the first label of the signed request's host. */
  readonly service: string;
  /** The SDK or JSON action, or `<METHOD> <path>` for a REST request. */
  readonly action: string;
  readonly input: Readonly<Record<string, unknown>>;
}

interface Estate {
  readonly loader: (pkg: string) => Promise<unknown>;
  readonly transport: (req: HttpRequest) => Promise<HttpResponse>;
}

function expiredAnswer(req: HttpRequest): HttpResponse {
  const service = req.host.split(".")[0] ?? "";
  if (service === "sts")
    return xmlAnswer("<ErrorResponse><Error><Code>ExpiredToken</Code></Error></ErrorResponse>", 403);
  if (req.host.includes(".s3.")) return xmlAnswer("<Error><Code>ExpiredToken</Code></Error>", 400);
  if (service === "lambda" || service === "scheduler")
    return answer(403, JSON.stringify({ message: "The security token included in the request is expired" }), {
      "content-type": "application/json",
      "x-amzn-errortype": "ExpiredTokenException",
    });
  return jsonAnswer({ __type: "ExpiredTokenException" }, 400);
}

const sdkExpired = (service: string) =>
  service === "client-ec2" ? new SdkError("RequestExpired", 400) : new SdkError("ExpiredToken", 400);

export function expiringSession(
  e: Estate,
  ends: (call: SessionCall) => boolean,
  o: { readonly installerToo?: boolean } = {},
) {
  let over = false;
  /** The calls made with the expired session after it ended: what the run still tried. */
  const refused: SessionCall[] = [];
  const spent = (call: SessionCall, installer: boolean): boolean => {
    over ||= ends(call);
    if (!over || (installer && o.installerToo !== true)) return false;
    refused.push(call);
    return true;
  };
  const loader = async (pkg: string): Promise<unknown> => {
    const exports = await e.loader(pkg);
    if (!pkg.startsWith("@aws-sdk/client-") || typeof exports !== "object" || exports === null) return exports;
    const service = pkg.slice("@aws-sdk/".length);
    return new Proxy(exports, {
      get(target, prop) {
        const original: unknown = Reflect.get(target, prop);
        if (typeof prop !== "string" || !prop.endsWith("Client") || typeof original !== "function") return original;
        type Command = { action: string; input: Record<string, unknown> };
        const Client = original as new (opts: unknown) => { send(cmd: Command): Promise<unknown> };
        return class extends Client {
          readonly #installer: boolean;
          constructor(opts: { credentials?: { accessKeyId?: string } }) {
            super(opts);
            this.#installer = opts.credentials?.accessKeyId === INSTALLER_KEY;
          }
          override send(cmd: Command): Promise<unknown> {
            const call = { service: service.slice("client-".length), action: cmd.action, input: cmd.input };
            return spent(call, this.#installer) ? Promise.reject(sdkExpired(service)) : super.send(cmd);
          }
        };
      },
    });
  };
  const transport = (req: HttpRequest): Promise<HttpResponse> => {
    const target = req.headers["x-amz-target"];
    const body = req.body.toString("utf8");
    const call = {
      service: req.host.split(".")[0] ?? "",
      action: target === undefined ? `${req.method} ${req.path}` : target.slice(target.indexOf(".") + 1),
      input: body.startsWith("{") ? (JSON.parse(body) as Record<string, unknown>) : {},
    };
    if (call.input.op === "uninstall.attempt.report") delete call.input.token;
    const installer = req.headers.authorization?.includes(`Credential=${INSTALLER_KEY}/`) === true;
    return spent(call, installer) ? Promise.resolve(expiredAnswer(req)) : e.transport(req);
  };
  return { loader, transport, refused, over: () => over };
}

/**
 * Test-only: an IAM user's MFA sign-in on a fake clock, renewed through the one port. The installer trust honours a
 * code for `windowMs` after it is entered; every renewal is a fresh code. `leases` are the deploy-window leases the
 * run holds; the port's close protocol closes them, and an issuance while one is open is recorded as a fault.
 */
export function expiringMfaSession(o: {
  readonly clock: { t: number };
  readonly windowMs: number;
  readonly identity: { account: string; partition: string; principal: string; planSha: string };
}) {
  let started = o.clock.t;
  const leases = new Set<string>();
  const events: string[] = [];
  return {
    events,
    leases,
    started: () => started,
    end: () => started + o.windowMs,
    /** Records a call the run makes with this session: a fault when the code is past the trust's window. */
    call(name: string) {
      events.push(o.clock.t - started >= o.windowMs ? `EXPIRED ${name}` : name);
    },
    port(overrides: Partial<{ account: string; partition: string; principal: string; planSha: string }> = {}) {
      return {
        mode: "iam_user_mfa" as const,
        reconcile: async () => "settled" as const,
        closeLeases: () => {
          for (const lease of leases) events.push(`close ${lease}`);
          leases.clear();
          return Promise.resolve(0);
        },
        issue: () => {
          events.push(leases.size > 0 ? "ISSUED WITH A LEASE OPEN" : "issue");
          started = o.clock.t;
          return Promise.resolve({
            kind: "issued" as const,
            issuance: { ...o.identity, ...overrides, expiresAtMs: started + o.windowMs },
          });
        },
      };
    },
  };
}
