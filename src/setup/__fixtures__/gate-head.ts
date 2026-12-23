import { vi } from "vitest";
import { type HttpRequest, type HttpResponse, headerObject, type Transport } from "../../awslite/http.js";
import { CONTEXT, ENV, HeadWorld, POOL, startingValues } from "../../gate/__fixtures__/head-world.js";
import { invokeGate } from "../../gate/handler.js";
import { FIXTURE_ROOT_1 } from "../../release/__fixtures__/root-1.js";
import { CREDS, REQUEST_ID, SERVER_DATE } from "../../testing/__fixtures__/awslite-fake.js";
import { type GateInvoke, lambdaGateInvoke } from "../gate-client.js";

// Test-only: the install gate head as setup reaches it, end to end. Setup's own Lambda Invoke (awslite, signed with a
// session) goes out on a transport whose Lambda endpoint runs the gate's real handler over the fake estate of
// src/gate/__fixtures__/head-world.ts; every other request is that estate's. No stub stands in for the gate.

// These fixtures exercise the original request/response and shared planner against a recorded writer. The unmocked
// production Gate transport is tested separately and only forwards evidence reads.
vi.mock("../../gate/cloudformation-read-only.js", () => ({
  readOnlyCloudFormation: (client: unknown) => client,
  stackEvidenceTransport: (send: unknown) => send,
}));

export { HeadWorld } from "../../gate/__fixtures__/head-world.js";

/** An install after genesis: hub, edge and gate stacks live and the snapshot signed. */
export function foundedWorld(release?: HeadWorld["rel"]): HeadWorld {
  const w = new HeadWorld(release);
  w.stack("hub", startingValues("hub", { ProxiedRegions: "eu-west-1" }));
  w.stack("edge", startingValues("edge"), { UserPoolId: POOL });
  w.stack("gate", startingValues("gate", { GateBootstrap: "no", AuthorityBucket: ENV.AUTHORITY_BUCKET }));
  // No licence: these suites sign no policy, and keep the shipped licence keys.
  w.genesis({ license: false });
  return w;
}

export interface HeadAt {
  readonly invoke: GateInvoke;
  /** The payloads setup sent the gate, in order. */
  readonly sent: Record<string, unknown>[];
  /** The Lambda requests as they left setup. */
  readonly invokes: HttpRequest[];
}

/** Setup's invoke of `wardensec-gate:live`, answered by the gate's own handler over `w`, at the estate's clock. */
export function gateHeadAt(w: HeadWorld, at: () => number = () => w.L.t + 60_000): HeadAt {
  const sent: Record<string, unknown>[] = [];
  const invokes: HttpRequest[] = [];
  let seed = 0;
  const transport: Transport = async (req): Promise<HttpResponse> => {
    if (req.host !== "lambda.eu-west-1.amazonaws.com") return w.transport(req);
    invokes.push(req);
    const payload = JSON.parse(req.body.toString("utf8")) as Record<string, unknown>;
    sent.push(payload);
    const answer = await invokeGate(payload, CONTEXT, ENV, {
      transport: w.transport,
      allowTestRoots: true,
      builtInRoot: FIXTURE_ROOT_1,
      now: at,
      random: (n) => {
        seed += 1;
        return new Uint8Array(n).fill(seed % 251);
      },
      sleep: () => Promise.resolve(),
    });
    return {
      status: 200,
      headers: headerObject([
        "Date",
        SERVER_DATE,
        "x-amzn-RequestId",
        REQUEST_ID,
        "content-type",
        "application/json",
        "X-Amz-Executed-Version",
        "7",
      ]),
      body: Buffer.from(JSON.stringify(answer), "utf8"),
    };
  };
  return {
    invoke: lambdaGateInvoke({ region: "eu-west-1", credentials: async () => CREDS, transport }),
    sent,
    invokes,
  };
}
