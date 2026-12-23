import { createHash } from "node:crypto";
import { Readable } from "node:stream";
import { GetObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { describe, expect, it } from "vitest";
import type { Transport } from "../awslite/http.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { lambdaVersionsClient } from "../awslite/svc/lambda-versions.js";
import { gateAliasProof } from "../gate/code-pin.js";
import { installHosting } from "../verifier/inputs.js";
import { type SetupAws, setupAws } from "./aws.js";
import { readGateZipPin } from "./gate-transition.js";

const body = Buffer.from("verified release bytes");
const digest = createHash("sha256").update(body).digest("hex");
const bucket = "wardensec-release-111122223333-abcd2345";
const account = "111122223333";

describe("the installed gate's code pin", () => {
  it("binds the actual bytes and their version, and refuses a substituted body or missing version", async () => {
    let bytes = body;
    let version = "3/L4kqtJlcpXr+oDVBH40Nr8X8gdRQBpUMLUo==";
    const aws: SetupAws = {
      call: (_service, _action, input, schema) => {
        expect(input).toEqual({ Bucket: bucket, Key: `sha256/${digest}`, ExpectedBucketOwner: account });
        return Promise.resolve(
          schema.parse({
            Body: { transformToByteArray: () => Promise.resolve(bytes) },
            VersionId: version,
            ContentLength: body.length,
          }),
        );
      },
    };
    const zip = { name: "wardensec-gate.zip", sha256: digest, bytes: body.length };
    expect(await readGateZipPin(aws, bucket, account, zip)).toEqual({
      GateZipKey: "stock",
      GateZipSha256: digest,
      GateZipVersion: version,
    });
    expect(await readGateZipPin(aws, bucket, account, zip, version)).not.toBeNull();
    expect(await readGateZipPin(aws, bucket, account, zip, "other-version")).toBeNull();
    bytes = Buffer.alloc(body.length);
    expect(await readGateZipPin(aws, bucket, account, zip)).toBeNull();
    bytes = body;
    version = "null";
    expect(await readGateZipPin(aws, bucket, account, zip)).toBeNull();
  });

  it("keeps an opaque response version verbatim through the installer's S3 SDK", async () => {
    const version = "3/L4kqtJlcpXr+oDVBH40Nr8X8gdRQBpUMLUo==";
    class FixtureS3 extends S3Client {
      constructor({ region }: { region: string }) {
        super({
          region,
          credentials: { accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "fixture".repeat(6) },
          requestHandler: {
            handle: (request: {
              hostname: string;
              path: string;
              headers: Record<string, string>;
              query?: Record<string, unknown>;
            }) => {
              expect(request.hostname).toBe(`${bucket}.s3.eu-west-1.amazonaws.com`);
              expect(request.path).toBe(`/sha256/${digest}`);
              expect(request.headers["x-amz-expected-bucket-owner"]).toBe(account);
              expect(request.query?.versionId).toBeUndefined();
              return Promise.resolve({
                response: {
                  statusCode: 200,
                  headers: { "content-length": String(body.length), "x-amz-version-id": version },
                  body: Readable.from([body]),
                },
              });
            },
          },
        });
      }
    }
    const aws = setupAws({ region: "eu-west-1", loader: async () => ({ S3Client: FixtureS3, GetObjectCommand }) });
    const zip = { name: "wardensec-gate.zip", sha256: digest, bytes: body.length };
    const read = await readGateZipPin(aws, bucket, account, zip, version);
    expect(read?.GateZipVersion).toBe(version);
    expect(await readGateZipPin(aws, bucket, account, zip, version.replace("+", " "))).toBeNull();
  });

  it("reads four live aliases and refuses split routing or a substituted published version", async () => {
    const primary = "7";
    let codeVersion = primary;
    let split = false;
    let substituted = false;
    const listed = new Set<string>();
    const transport: Transport = (req) => {
      const name = req.path.split("/")[3] ?? "";
      const arn = `arn:aws:lambda:eu-west-1:${account}:function:${name}`;
      const alias = req.path.endsWith("/aliases/live");
      // Both reads name the function alone: no qualifier, so IAM asks for the unqualified function ARN.
      expect(req.queryString).not.toMatch(/Qualifier/);
      if (!alias) {
        expect(req.path).toBe(`/2015-03-31/functions/${name}/versions`);
        listed.add(name);
      }
      const answer = alias
        ? {
            AliasArn: `${arn}:live`,
            Name: "live",
            FunctionVersion: primary,
            RevisionId: "r01",
            ...(split && name === "wardensec-gate-kube"
              ? { RoutingConfig: { AdditionalVersionWeights: { "6": 0.1 } } }
              : {}),
          }
        : {
            Versions: [
              { FunctionName: name, Version: "$LATEST", CodeSha256: Buffer.alloc(32, 9).toString("base64") },
              {
                FunctionName: name,
                Version: codeVersion,
                CodeSha256: (substituted ? Buffer.alloc(32, 3) : Buffer.from(digest, "hex")).toString("base64"),
              },
            ],
          };
      return Promise.resolve({ status: 200, headers: {}, body: Buffer.from(JSON.stringify(answer)) });
    };
    const opts = {
      region: "eu-west-1",
      credentials: () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "fixture".repeat(6) }),
      transport,
    };
    const reads = { aliases: lambdaClient(opts), versions: lambdaVersionsClient(opts) };
    expect(await gateAliasProof(reads, digest, installHosting("eks"))).toEqual({ kind: "proven" });
    expect([...listed]).toEqual([
      "wardensec-gate",
      "wardensec-gate-kube",
      "wardensec-gate-retire",
      "wardensec-gate-retire-kube",
    ]);
    split = true;
    expect((await gateAliasProof(reads, digest, installHosting("eks"))).kind).toBe("mismatch");
    split = false;
    // Version 7 published from other code.
    substituted = true;
    expect((await gateAliasProof(reads, digest, installHosting("eks"))).kind).toBe("mismatch");
    substituted = false;
    // The alias names version 7 and the complete list holds only version 6: a moved alias, refused as one.
    codeVersion = "6";
    expect(await gateAliasProof(reads, digest, installHosting("eks"))).toEqual({
      kind: "mismatch",
      read: "function alias",
      expected: "present",
      observed: "absent",
    });
  });
});
