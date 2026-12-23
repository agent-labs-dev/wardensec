import { AwsError, errorKind, httpsTransport, type Transport } from "../../awslite/http.js";
import { ProtocolInputError } from "../../awslite/protocol.js";
import { type QueryInput, queryClient } from "../../awslite/query.js";
import { req, str, struct } from "../../awslite/shape.js";
import { hasControlCharacter, sign, uriEncode } from "../../awslite/sigv4.js";
import { clientOptions, type ServiceOptions } from "../../awslite/svc/service.js";
import { childNamed, parseXmlBody } from "../../awslite/xml.js";

// The retire function's own deletes. Only this tree holds them: the
// shared awslite clients the head, the hands and the watchers use carry no delete, so nothing outside
// src/gate/retire/** can reach one (src/gate/import-graph.test.ts). Each call is one operation over awslite's protocol
// layer, with its inputs checked before any request and nothing of the answer kept but what the step counts.
//
// - CloudFormation DeleteStack of one `wardensec-*` stack by ARN, under Wardensec-Deploy;
// - S3 DeleteObject of one version of one key of the release bucket (a delete marker is a version too);

const STACK_ID =
  /^arn:aws(?:-[a-z]+)*:cloudformation:([a-z0-9-]+):([0-9]{12}):stack\/wardensec-(?:[a-z][-a-z0-9]{0,100}|defend-cluster-[A-Za-z0-9][A-Za-z0-9-]{0,99})\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const ROLE_ARN = /^arn:aws(-[a-z]+)*:iam::\d{12}:role\/Wardensec-Deploy(?:V2)?$/;
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const VERSION_ID = /^[\x21-\x7e]{1,1024}$/;
const REGION = /^[a-z]{2}(-[a-z0-9]+){1,3}-\d{1,2}$/;
/** CloudFormation's ClientRequestToken pattern. */
const CLIENT_TOKEN = /^[a-zA-Z0-9][-a-zA-Z0-9]{0,127}$/;

export class RetireStackAbsent extends Error {
  override readonly name = "RetireStackAbsent";
}

/** An exact DescribeStacks absence is specific to the retire reader. The shared AWS querier retains no server message. */
export function retireStackReadTransport(transport: Transport = httpsTransport()): Transport {
  return async (request) => {
    const result = await transport(request);
    if (result.status !== 400) return result;
    const fields = new URLSearchParams(request.body.toString("utf8"));
    const name = fields.get("StackName");
    if (fields.get("Action") !== "DescribeStacks" || name === null) return result;
    let absent: boolean;
    try {
      const root = parseXmlBody(result.body);
      const error = root.name === "ErrorResponse" ? childNamed(root, "Error", "error") : undefined;
      absent =
        error !== undefined &&
        childNamed(error, "Code", "code")?.text === "ValidationError" &&
        childNamed(error, "Message", "message")?.text === `Stack with id ${name} does not exist`;
    } catch {
      return result;
    }
    if (absent) throw new RetireStackAbsent("the exact stack does not exist");
    return result;
  };
}

/**
 * DeleteStack: CloudFormation then deletes the stack under the role named, which the caller passes it, every event of
 * the delete carrying `clientToken`.
 */
type RetireCfnOptions = ServiceOptions & {
  /** Runs after CloudFormation accepts the delete and before the window records its acknowledgement. */
  readonly onDeleteAccepted?: (id: string) => void;
  dispatch?: <T>(operation: string, send: () => Promise<T>, region: string, input: QueryInput) => Promise<T>;
};

/** One delete client per Region an approved stack stands in: the home, the global Region and each regional forwarder's. */
export function retireCfnIn(
  opts: RetireCfnOptions,
  installedRole: string,
): (region: string) => ReturnType<typeof retireCfn> {
  const clients = new Map<string, ReturnType<typeof retireCfn>>();
  return (region) => {
    const held = clients.get(region) ?? retireCfn({ ...opts, region }, installedRole);
    clients.set(region, held);
    return held;
  };
}

export function retireCfn(
  opts: RetireCfnOptions,
  installedRole: string,
): {
  deleteStack(id: string, roleArn: string, clientToken: string, confirmAttempt: () => Promise<void>): Promise<void>;
  unprotectStack(id: string, roleArn: string): Promise<void>;
} {
  const client = queryClient({ ...clientOptions("cloudformation", opts), version: "2010-05-15", flavor: "query" });
  const check = (id: string, roleArn: string) => {
    const stack = STACK_ID.exec(id);
    if (stack?.[1] !== opts.region || roleArn.split(":")[4] !== stack[2] || roleArn.split(":")[1] !== id.split(":")[1])
      throw new ProtocolInputError("the uninstall acts on an exact wardensec stack in its own account and Region");
    if (roleArn !== installedRole || !ROLE_ARN.test(roleArn))
      throw new ProtocolInputError(`the uninstall deletes under ${installedRole.split("/").at(-1)} only`);
  };
  const dispatch = opts.dispatch ?? (<T>(_operation: string, send: () => Promise<T>) => send());
  return {
    async unprotectStack(id, roleArn) {
      check(id, roleArn);
      const input = { StackName: id, EnableTerminationProtection: false };
      const r = await dispatch(
        "UpdateTerminationProtection",
        () => client.call("UpdateTerminationProtection", input, struct({ StackId: req(str()) })),
        opts.region,
        input,
      );
      if (r.value.StackId !== id) throw new ProtocolInputError("the protection response named a different stack");
    },
    async deleteStack(id, roleArn, clientToken, confirmAttempt) {
      check(id, roleArn);
      if (!CLIENT_TOKEN.test(clientToken))
        throw new ProtocolInputError("the delete's client request token is malformed");
      const input = { StackName: id, RoleARN: roleArn, ClientRequestToken: clientToken };
      await dispatch(
        "DeleteStack",
        async () => {
          await confirmAttempt();
          await client.call("DeleteStack", input, struct({}));
          opts.onDeleteAccepted?.(id);
        },
        opts.region,
        input,
      );
    },
  };
}

let shared: Transport | null = null;

/** S3 DeleteObject of one version: 204 whether the version existed or not, so a re-run resumes. */
export function retireS3(opts: ServiceOptions, expectedBucketOwner?: string) {
  if (!REGION.test(opts.region)) throw new ProtocolInputError("region is not a region name");
  const suffix = opts.dnsSuffix ?? "amazonaws.com";
  const now = opts.now ?? (() => new Date());
  return {
    async deleteVersion(bucket: string, key: string, versionId: string): Promise<void> {
      if (!BUCKET.test(bucket)) throw new ProtocolInputError("bucket is malformed");
      if (key.length < 1 || Buffer.byteLength(key) > 1024 || hasControlCharacter(key)) {
        throw new ProtocolInputError("key is malformed");
      }
      if (!VERSION_ID.test(versionId)) throw new ProtocolInputError("version id is malformed");
      const signed = sign(
        {
          method: "DELETE",
          host: `${bucket}.s3.${opts.region}.${suffix}`,
          path: `/${uriEncode(key, true)}`,
          query: [["versionId", versionId]],
          headers: expectedBucketOwner === undefined ? {} : { "x-amz-expected-bucket-owner": expectedBucketOwner },
          body: new Uint8Array(),
        },
        opts.credentials(),
        { region: opts.region, service: "s3", at: now() },
        { s3: true },
      );
      shared ??= httpsTransport();
      const res = await (opts.transport ?? shared)({
        method: signed.method,
        host: signed.host,
        path: signed.path,
        queryString: signed.queryString,
        headers: signed.headers,
        body: signed.body,
        maxResponseBytes: 64 * 1024,
        deadlineMs: opts.deadlineMs ?? 15_000,
      });
      if (res.status !== 204 && res.status !== 200) {
        throw new AwsError(
          "s3",
          "DeleteObject",
          errorKind(res.status, "DeleteFailed"),
          res.status,
          "DeleteFailed",
          null,
        );
      }
    },
  };
}
