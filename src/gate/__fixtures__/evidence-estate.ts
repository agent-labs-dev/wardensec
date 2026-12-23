import { createHash } from "node:crypto";
import { vi } from "vitest";
import { memberOperationId } from "../../applier/member.js";
import {
  boundOutcomeIndex,
  outcomeBytes,
  outcomeIndexBytes,
  outcomeIndexKey,
  outcomeKey,
} from "../../applier/outcome.js";
import { deploymentOutcomeRequest, peerOutcome, verifyUnsentBatch } from "../../applier/outcome-request.js";
import { claimDisposition, refusalKey } from "../../applier/submission.js";
import { finalObservation } from "../../applier/terminal-closure.js";
import { canon } from "../../authority/kernel/canon.js";
import { isObject, isSha256, type JsonObject } from "../../authority/kernel/kinds/read.js";
import { AwsError } from "../../awslite/http.js";
import { cloudFormationClient } from "../../awslite/svc/cloudformation.js";
import * as lambda from "../../awslite/svc/lambda.js";
import { approvedScopeLists, type ScopeOpenings, scopeUnion } from "../../install/approval-scopes.js";
import {
  type DeploymentIntent,
  deploymentIntentSha256,
  readDeploymentIntent,
} from "../../install/deployment-intent.js";

const sdkClient = lambda.lambdaClient;
const digest = (text: string) => createHash("sha256").update(text).digest("hex");

export class EvidenceEstate {
  signedExpiry?: (approval: string) => Promise<{ commitment: string; preparation: string } | null>;
  readonly legacyClaims = new Set<string>();
  readonly claimed = new Set<string>();
  readonly terminal = new Map<string, string>();
  unread = (_intent: DeploymentIntent) => false;
  readonly objects = new Map<string, Buffer>();
  private readonly events = new Map<
    string,
    { stackId: string; logicalResourceId: string; clientRequestToken: string; approval: string }
  >();

  constructor(
    private account: string,
    private region: string,
    private install: string,
    private status: (name: string) => string | undefined,
    private earliest: () => Promise<number>,
    private retired: (approval: string, intent: DeploymentIntent) => Promise<boolean>,
    private signedBody: (approval: string) => JsonObject,
    private stackCloud?: (region: string) => ReturnType<typeof cloudFormationClient>,
  ) {}

  readonly invoked: string[] = [];
  closureWriteFails = false;
  writerBusy = false;
  index(approval: string, hashes: readonly string[], openings: ScopeOpenings = []) {
    const body = this.signedBody(approval);
    const scopes = approvedScopeLists(body, [hashes, ...openings]);
    const stage = body.defend_deployment;
    const preparation = isObject(stage) && isSha256(stage.preparation_sha256) ? stage.preparation_sha256 : null;
    this.objects.set(outcomeIndexKey(approval), outcomeIndexBytes(approval, scopeUnion(scopes), preparation, scopes));
  }
  record(approval: string, text: string, operation?: { stackId: string; token: string }) {
    const intent = readDeploymentIntent(text);
    if (!intent) throw new Error("invalid fixture deployment");
    const hash = deploymentIntentSha256(intent);
    const key = outcomeKey(approval, hash);
    this.claimed.add(key);
    const target = intent.target;
    if (target.kind === "member-instances") {
      this.objects.set(key, outcomeBytes(approval, intent, 1, target.stackset_id, null, digest("{}")));
      return;
    }
    const stackId =
      operation?.stackId ?? `arn:aws:cloudformation:${intent.region}:${this.account}:stack/${target.name}/1111`;
    const token = operation?.token ?? `wardensec-${digest(approval + hash).slice(0, 16)}`;
    this.events.set(key, { stackId, logicalResourceId: target.name, clientRequestToken: token, approval });
    this.objects.set(key, outcomeBytes(approval, intent, 1, stackId, token, intent.template_sha256, "applied"));
  }

  failedMember(approval: string, intent: DeploymentIntent) {
    if (intent.target.kind !== "member-instances") throw new Error("expected a member operation");
    const hash = deploymentIntentSha256(intent);
    this.index(approval, [hash]);
    const operation = memberOperationId(intent, undefined, approval);
    this.objects.set(
      `claims/member-pending/${approval}/${hash}.json`,
      Buffer.from(
        canon({
          v: 2,
          intent_sha256: hash,
          stackset_id: intent.target.stackset_id,
          operation,
        }),
      ),
    );
  }

  remove(approval: string, intent: DeploymentIntent) {
    const key = outcomeKey(approval, deploymentIntentSha256(intent));
    this.objects.delete(key);
    this.events.delete(key);
  }

  connect() {
    vi.stubEnv("AWS_REGION", this.region);
    vi.spyOn(lambda, "lambdaClient").mockImplementation((opts) => {
      const client = sdkClient(opts);
      if (opts.transport) return client;
      const serve: typeof client.invoke = async (name, qualifier, request) => {
        if (typeof request.approval_sha256 === "string") this.invoked.push(request.approval_sha256);
        if (name === "wardensec-applier" && qualifier === null && request.op === "verify-unsent" && this.signedExpiry) {
          const result = await verifyUnsentBatch(
            request,
            this.signedExpiry,
            async (approval, intent) =>
              JSON.parse(
                await serve(name, qualifier, {
                  op: "outcome",
                  intent: canon(intent),
                  approval_sha256: approval,
                  verify_start: true,
                }),
              ),
            (key, bytes) => {
              this.objects.set(key, bytes);
              return Promise.resolve();
            },
          );
          return JSON.stringify(result);
        }
        if (name !== "wardensec-applier" || qualifier !== null || request.op !== "outcome")
          throw new Error("unexpected invoke");
        const intent = readDeploymentIntent(String(request.intent));
        if (!intent) throw new Error("invalid outcome query");
        const target = intent.target;
        const cfn = cloudFormationClient({
          ...opts,
          transport: () => Promise.reject(new Error("unexpected CloudFormation read")),
        });
        // One simulated invocation reads the same ledger while checking its index and closure.
        const signedBodies = new Map<string, JsonObject>();
        const signedBody = (approval: string): JsonObject => {
          let body = signedBodies.get(approval);
          if (body === undefined) {
            body = this.signedBody(approval);
            signedBodies.set(approval, body);
          }
          return body;
        };
        const observe = () =>
          deploymentOutcomeRequest(
            request,
            this.account,
            this.region,
            this.install,
            {
              getObject: (bucket, key) => {
                if (bucket !== `wardensec-apply-${this.account}-${this.region}-${this.install}` || this.unread(intent))
                  return Promise.reject(new Error("unavailable journal"));
                const body = this.objects.get(key);
                if (!body) return Promise.reject(new AwsError("s3", "GetObject", "not_found", 404, "NoSuchKey", null));
                return Promise.resolve({
                  body,
                  versionId: null,
                  etag: null,
                  lastModified: new Date(0),
                  storageClass: "STANDARD",
                  contentType: null,
                  checksumSha256: null,
                  objectLockMode: null,
                  objectLockRetainUntil: null,
                  date: null,
                });
              },
              putObjectIfAbsent: (_bucket, key, body) => {
                if (JSON.parse(Buffer.from(body).toString()).state !== "not-accepted")
                  throw Error("fixture final outcome already recorded");
                if (this.objects.has(key)) return Promise.resolve({ ok: false, reason: "exists", date: null });
                this.objects.set(key, Buffer.from(body));
                return Promise.resolve({ ok: true, date: null, versionId: "fixture", etag: null });
              },
            },
            () => ({
              ...(this.stackCloud?.(intent.region) ?? cfn),
              describeStackEvents: async (stackId) => ({
                next: null,
                items: [...this.events.values()]
                  .filter((e) => e.stackId === stackId)
                  .map((e) => ({
                    ...e,
                    resourceType: "AWS::CloudFormation::Stack",
                    resourceStatus: this.terminal.get(e.approval) ?? this.status(e.logicalResourceId) ?? null,
                  })),
              }),
              describeStackSetOperation: async (stackSetId, operationId) => ({
                status: "FAILED",
                stackSetId,
                operationId,
              }),
              describeStackSet: () => {
                if (target.kind !== "member-instances") return Promise.reject(new Error("unexpected StackSet"));
                return Promise.resolve({
                  name: target.name,
                  id: target.stackset_id,
                  arn: `arn:aws:cloudformation:${this.region}:${this.account}:stackset/${target.stackset_id}`,
                  status: "ACTIVE",
                  template: "{}",
                  administrationRole: `arn:aws:iam::${this.account}:role/Wardensec-MemberAdmin`,
                  executionRole: "Wardensec-MemberExec",
                  permissionModel: "SELF_MANAGED",
                  parameters: Object.entries(intent.parameters).map(([key, value]) => ({ key, value })),
                  tags: [{ key: "wardensec:member-executor", value: this.install }],
                });
              },
              describeStackInstance: async () => ({
                status: "CURRENT",
                overrides: request.verify_start === true ? { DefendEnabled: "no" } : ({} as Record<string, string>),
              }),
            }),
            this.earliest,
            (row, approval) => {
              const hash = deploymentIntentSha256(row);
              if (this.legacyClaims.has(outcomeKey(approval, hash))) return Promise.resolve("legacy");
              const refused = this.objects.get(refusalKey(approval, hash));
              if (refused && claimDisposition(refused, approval, row) === "refused")
                return Promise.resolve({ refusal: refused.toString() });
              return Promise.resolve(this.claimed.has(outcomeKey(approval, hash)) ? "submission" : "absent");
            },
            this.retired,
            (approval, bytes) => Promise.resolve(boundOutcomeIndex(bytes, approval, signedBody(approval))),
            (approval, hash, bytes) => {
              const rows = scopeUnion(approvedScopeLists(signedBody(approval), JSON.parse(bytes.toString()).scopes));
              if (!rows.includes(hash)) throw Error("invalid scope");
              return Promise.resolve(rows.length);
            },
          );
        const reply = await finalObservation(
          observe,
          () => Promise.resolve(this.writerBusy ? null : () => Promise.resolve()),
          (key) => Promise.resolve(this.objects.get(key) ?? null),
          (key, body) => {
            if (this.closureWriteFails) throw Error("interrupted closure write");
            if (!this.objects.has(key)) this.objects.set(key, body);
            return Promise.resolve();
          },
          () => Date.now(),
          () => Promise.resolve(false),
          async (approval, bytes) => boundOutcomeIndex(bytes, approval, signedBody(approval)),
        );
        return JSON.stringify(peerOutcome(reply));
      };
      return sdkClient({
        ...opts,
        credentials: () => ({ accessKeyId: "ASIAFIXTURE", secretAccessKey: "fixture-secret" }),
        transport: async (req) => {
          if (req.path !== "/2015-03-31/functions/wardensec-applier/invocations" || req.queryString)
            throw Error("unexpected applier peer");
          return {
            status: 200,
            headers: {},
            body: Buffer.from(await serve("wardensec-applier", null, JSON.parse(req.body.toString()))),
          };
        },
      });
    });
  }
}
