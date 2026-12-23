import { type HttpRequest, type HttpResponse, headerObject, type Transport } from "../../awslite/http.js";
import type { Credentials } from "../../awslite/sigv4.js";
import { CONTEXT, ENV, HeadWorld, startingValues } from "../../gate/__fixtures__/head-world.js";
import { invokeGate } from "../../gate/handler.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import { FIXTURE_ROOT_1 } from "../../release/__fixtures__/root-1.js";
import { type GateInvoke, lambdaGateInvoke } from "../../setup/gate-client.js";
import { REQUEST_ID, SERVER_DATE } from "./awslite-fake.js";

// Test-only: a first install's estate between A02 and genesis, as the install gate (its real handler, src/gate/
// handler.ts, over src/gate/__fixtures__/head-world.ts) and setup's installer session both meet it.
//
// - A02 has run: wardensec-base and wardensec-gate exist, the gate with GateBootstrap "yes", AuthorityBucket and
//   NodeRoleArn empty, created at `createdAt`, running the release's own gate zip. No other stack exists yet.
// - The installer boundary is modelled (Wardensec-Boundary-Installer: DenyStackWrites): any CloudFormation write
//   signed with the installer's session is AccessDenied, on the wire and through setup's AWS door. The gate's own
//   requests carry the gate role's session, so its change sets go through.
// - The gate's environment follows its stack, as a stack update sets the function's variables: AUTHORITY_BUCKET is
//   the gate stack's AuthorityBucket parameter at each invocation.
// Nothing here is built into the product.

/** The installer's session: not the gate role's. */
export const INSTALLER_CREDS: Credentials = {
  accessKeyId: "WDSTINSTALLERSESSN01",
  secretAccessKey: "installerinstallerinstallerinstallerinst",
  sessionToken: "installersessiontoken",
};

const CFN_WRITES = /^(Create|Execute|Update|Delete|Continue|Cancel|Rollback|Set|Signal|Import|Tag|Untag)/;

export class BootstrapEstate {
  readonly world: HeadWorld;
  /** The CloudFormation writes the installer's session tried, each refused. */
  readonly installerDenied: string[] = [];
  /** The payloads setup sent the gate, in order. */
  readonly sent: Record<string, unknown>[] = [];
  private seed = 0;

  constructor(
    /** When A02 created the gate stack (ms). */
    readonly createdAt: number = new Date("2026-10-05T10:00:00Z").getTime(),
    world = new HeadWorld(),
  ) {
    this.world = world;
    const w = world;
    const zip = (w.rel.m.files["wardensec-gate.zip"] as { sha256: string }).sha256;
    w.stack(
      "gate",
      startingValues("gate", { GateBootstrap: "yes", AuthorityBucket: "", NodeRoleArn: "", GateZipSha256: zip }),
      {},
      new Date(createdAt).toISOString().replace(/\.\d{3}Z$/, "Z"),
    );
    w.stack("base", startingValues("base", { NodeRoleArn: "" }));
    // What CloudFormation reports once each first-install stack is created.
    w.outputsOnCreate.set(STACK_NAMES.cluster, {
      NodeInstanceRoleArn: "arn:aws:iam::111122223333:role/wardensec-cluster-NodeRole-ABC123",
    });
    w.outputsOnCreate.set(STACK_NAMES.hub, { AuthorityBucketName: ENV.AUTHORITY_BUCKET });
  }

  /** The release the gate runs. */
  get releaseSha256(): string {
    return this.world.rel.sha;
  }

  /** The wire as the installer's session meets it: the estate, with every CloudFormation write it signs refused. */
  readonly transport: Transport = async (req: HttpRequest): Promise<HttpResponse> => {
    if (req.host.startsWith("cloudformation.") && this.signedByInstaller(req)) {
      const action = /(?:^|&)Action=([A-Za-z]+)/.exec(req.body.toString("utf8"))?.[1] ?? "";
      if (CFN_WRITES.test(action)) {
        this.installerDenied.push(action);
        return answer(
          403,
          `<ErrorResponse><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>explicit deny in a permissions boundary</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`,
          "text/xml",
        );
      }
    }
    return await this.world.transport(req);
  };

  private signedByInstaller(req: HttpRequest): boolean {
    return (req.headers.authorization ?? "").includes(`Credential=${INSTALLER_CREDS.accessKeyId}/`);
  }

  /** Setup's Lambda Invoke of `wardensec-gate:live` with the installer's session, answered by the gate's handler. */
  invokeAt(at: () => number, sleep: (ms: number) => Promise<void> = () => Promise.resolve()): GateInvoke {
    const transport: Transport = async (req) => {
      if (req.host !== "lambda.eu-west-1.amazonaws.com") return await this.transport(req);
      const payload = JSON.parse(req.body.toString("utf8")) as Record<string, unknown>;
      this.sent.push(payload);
      const env = { ...ENV, AUTHORITY_BUCKET: this.world.live("gate").AuthorityBucket ?? "" };
      const out = await invokeGate(payload, CONTEXT, env, {
        transport: this.world.transport,
        allowTestRoots: true,
        builtInRoot: FIXTURE_ROOT_1,
        now: at,
        random: (n) => {
          this.seed += 1;
          return new Uint8Array(n).fill(this.seed % 251);
        },
        sleep,
      });
      return answer(200, JSON.stringify(out), "application/json", ["X-Amz-Executed-Version", "7"]);
    };
    return lambdaGateInvoke({ region: "eu-west-1", credentials: async () => INSTALLER_CREDS, transport });
  }

  /**
   * Setup's AWS door as the installer's session: DescribeStacks reads the estate, and every CloudFormation write is
   * refused by the boundary, as it would be in AWS.
   */
  readonly aws: AwsCaller & { readonly calls: string[] } = (() => {
    const calls: string[] = [];
    const world = () => this.world;
    const denied = this.installerDenied;
    return {
      calls,
      call(service, action, input, output) {
        return Promise.resolve().then(() => answerCall(service, action, input, output));
      },
    };
    function answerCall<T>(
      service: string,
      action: string,
      input: Readonly<Record<string, unknown>>,
      output: { parse(v: unknown): T },
    ): T {
      calls.push(`${service}:${action}`);
      if (service === "cloudformation" && CFN_WRITES.test(action)) {
        denied.push(action);
        throw new AwsCallError(service, action, "AccessDenied", 403, "explicit deny in a permissions boundary");
      }
      if (service === "cloudformation" && action === "DescribeStacks") {
        const s = world().stacks.get(String(input.StackName));
        if (s === undefined) throw new AwsCallError(service, action, "ValidationError", 400);
        const pairs = (o: Record<string, string>, k: string, v: string) =>
          Object.entries(o).map(([a, b]) => ({ [k]: a, [v]: b }));
        return output.parse({
          Stacks: [
            {
              StackId: s.id,
              StackName: String(input.StackName),
              CreationTime: new Date(s.created ?? "2026-09-01T10:00:00Z"),
              StackStatus: s.status,
              Parameters: pairs(s.params, "ParameterKey", "ParameterValue"),
              Outputs: pairs(s.outputs, "OutputKey", "OutputValue"),
            },
          ],
        });
      }
      throw new AwsCallError(service, action, "UnsupportedInFake", 400);
    }
  })();
}

function answer(status: number, body: string, contentType: string, extra: string[] = []): HttpResponse {
  return {
    status,
    headers: headerObject(["Date", SERVER_DATE, "x-amzn-RequestId", REQUEST_ID, "content-type", contentType, ...extra]),
    body: Buffer.from(body, "utf8"),
  };
}
