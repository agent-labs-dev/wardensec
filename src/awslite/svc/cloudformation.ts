import { AwsError } from "../http.js";
import type { Page } from "../protocol.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { type QueryInput, queryClient } from "../query.js";
import { bool, list, opt, req, str, struct, time } from "../shape.js";
import { requireApprovedStackTags } from "../stack-tags.js";
import type { XmlLimits } from "../xml.js";
import { physicalId } from "./physical-id.js";
import { ARN, checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// CloudFormation (query, 2010-05-15): the two reads the reader role's `Plane` statement allows and the updater reads
// before it plans: DescribeStacks and GetTemplate; and one named resource of a stack (DescribeStackResources). A template is returned as the text AWS holds, never parsed here;
// parameter and output values are data.

const VERSION = "2010-05-15";

const STACK_NAME = /^[A-Za-z][-A-Za-z0-9]{0,127}$/;
const STACK_ID =
  /^arn:aws(-[a-z]+)*:cloudformation:[a-z0-9-]{1,32}:\d{12}:stack\/[A-Za-z][-A-Za-z0-9]{0,127}\/[0-9a-f-]{36}$/;
const CHANGE_SET =
  /^([A-Za-z][-A-Za-z0-9]{0,127}|arn:aws(-[a-z]+)*:cloudformation:[a-z0-9-]{1,32}:\d{12}:changeSet\/[A-Za-z][-A-Za-z0-9]{0,127}\/[0-9a-f-]{36})$/;
const STATUS = /^[A-Z_]{1,64}$/;
const CHANGE_SET_ARN =
  /^arn:aws(-[a-z]+)*:cloudformation:[a-z0-9-]{1,32}:\d{12}:changeSet\/[A-Za-z][-A-Za-z0-9]{0,127}\/[0-9a-f-]{36}$/;
const CHANGE_SET_NAME = /^[A-Za-z][-A-Za-z0-9]{0,127}$/;
const CAPABILITY = /^CAPABILITY_(IAM|NAMED_IAM|AUTO_EXPAND)$/;
const TAG_KEY = /^[ -~]{1,128}$/;
const LOGICAL_ID = /^[A-Za-z0-9]{1,255}$/;
const RESOURCE_TYPE = /^[A-Za-z0-9:_@.-]{1,256}$/;
// The statuses of a stack that exists: ListStacks keeps deleted stacks for ninety days, so the census asks for these.
const LIVE_STATUSES = [
  "CREATE_IN_PROGRESS",
  "CREATE_COMPLETE",
  "ROLLBACK_IN_PROGRESS",
  "ROLLBACK_FAILED",
  "ROLLBACK_COMPLETE",
  "DELETE_IN_PROGRESS",
  "DELETE_FAILED",
  "UPDATE_IN_PROGRESS",
  "UPDATE_COMPLETE_CLEANUP_IN_PROGRESS",
  "UPDATE_COMPLETE",
  "UPDATE_FAILED",
  "UPDATE_ROLLBACK_IN_PROGRESS",
  "UPDATE_ROLLBACK_FAILED",
  "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS",
  "UPDATE_ROLLBACK_COMPLETE",
  "REVIEW_IN_PROGRESS",
  "IMPORT_IN_PROGRESS",
  "IMPORT_COMPLETE",
  "IMPORT_ROLLBACK_IN_PROGRESS",
  "IMPORT_ROLLBACK_FAILED",
  "IMPORT_ROLLBACK_COMPLETE",
];

// A template held in S3 is up to 1 MB; escaped into XML it can grow.
const TEMPLATE_CHARS = 1_048_576;
const TEMPLATE_LIMITS: XmlLimits = Object.freeze({ maxDepth: 16, maxElements: 10_000, maxTextChars: TEMPLATE_CHARS });
const TEMPLATE_BYTES = 8 * 1024 * 1024;

/** Its presence prevents stack refactoring. The policy itself permits normal updates. */
export const PERMISSIVE_STACK_POLICY =
  '{"Statement":[{"Effect":"Allow","Action":"Update:*","Principal":"*","Resource":"*"}]}';

// A stack the gate deploys: STACK_NAME with the wardensec- prefix. A Defend cluster stack carries its EKS cluster's
// name, which may hold upper case.
const WARDEN_STACK = /^wardensec-[A-Za-z0-9][-A-Za-z0-9]{0,116}$/;
const STACK_LIMITS: XmlLimits = Object.freeze({ maxDepth: 16, maxElements: 200_000, maxTextChars: 65_536 });

export type TemplateStage = "Original" | "Processed";

export interface StackParameter {
  readonly key: string;
  readonly value: string | null;
}

/** A stack's parameters by key; CloudFormation omits ParameterValue when a parameter's value is the empty string. */
export function stackParameterMap(parameters: readonly StackParameter[]): Record<string, string> {
  return Object.fromEntries(parameters.map((p) => [p.key, p.value ?? ""]));
}

export interface StackOutput {
  readonly key: string;
  readonly value: string | null;
  readonly exportName: string | null;
}

export interface Stack {
  readonly stackId: string;
  readonly stackName: string;
  readonly stackStatus: string;
  readonly creationTime: Date;
  readonly lastUpdatedTime: Date | null;
  readonly changeSetId: string | null;
  readonly roleArn: string | null;
  readonly enableTerminationProtection: boolean;
  readonly driftStatus: string | null;
  readonly capabilities: readonly string[];
  readonly parameters: readonly StackParameter[];
  readonly outputs: readonly StackOutput[];
  readonly tags: readonly { readonly key: string; readonly value: string }[];
}

export interface StackSummary {
  readonly stackId: string;
  readonly stackName: string;
  readonly stackStatus: string;
}

export interface StackResourceSummary {
  readonly logicalResourceId: string;
  /** Absent while a resource is being created and after a failed create. */
  readonly physicalResourceId: string | null;
  readonly resourceType: string;
  readonly resourceStatus: string;
}

/** One stack event: the ClientRequestToken of the operation that made it, null when it carries none. */
export interface StackEventSummary {
  readonly timestamp?: Date | null;
  readonly stackId?: string | null;
  readonly clientRequestToken: string | null;
  /** The resource, its status and AWS's reason (including an explicit deny the gate names); null where absent. */
  readonly logicalResourceId?: string | null;
  readonly resourceType?: string | null;
  readonly resourceStatus?: string | null;
  readonly resourceStatusReason?: string | null;
}

export interface Template {
  readonly templateBody: string;
  readonly stagesAvailable: readonly string[];
}

/** CreateChangeSet's input as the gate sends it (src/gate/apply/cfn-plan.ts `CreateChangeSetInput`). */
export interface ChangeSetRequest {
  readonly StackName: string;
  readonly ChangeSetName: string;
  readonly ChangeSetType: "CREATE" | "UPDATE";
  readonly ClientToken: string;
  readonly RoleARN?: string;
  readonly Capabilities: readonly string[];
  readonly Tags?: readonly { readonly Key: string; readonly Value: string }[];
  readonly Parameters: readonly { readonly ParameterKey: string; readonly ParameterValue: string }[];
  readonly Description: string;
  readonly IncludeNestedStacks: false;
  readonly TemplateBody?: string;
  readonly TemplateURL?: string;
}

/** One change of a change set, as DescribeChangeSet (IncludePropertyValues) reports it. All of it is AWS's text. */
export interface ChangeSetChange {
  readonly action: string;
  readonly logicalId: string;
  readonly resourceType: string;
  readonly replacement: string | null;
  readonly scope?: readonly string[];
  readonly beforeContext?: string;
  readonly afterContext?: string;
  readonly details: readonly {
    readonly attribute: string | null;
    readonly name: string | null;
    readonly requiresRecreation: string | null;
    readonly path: string | null;
    readonly beforeValue: string | null;
    readonly afterValue: string | null;
    readonly attributeChangeType: string | null;
    readonly evaluation: string | null;
    readonly changeSource: string | null;
    readonly causingEntity: string | null;
  }[];
}

export interface StackOperationEvent {
  readonly stackId: string | null;
  readonly operationId: string | null;
  readonly operationType: string | null;
  readonly clientRequestToken: string | null;
  readonly time: Date | null;
}

export interface ChangeSetSummary {
  readonly changeSetId: string;
  readonly changeSetName: string;
  readonly stackId: string;
  readonly stackName: string;
  readonly status: string;
  readonly executionStatus: string | null;
}

/** One page of DescribeChangeSet. */
export interface ChangeSetDescription {
  readonly changeSetId: string;
  readonly changeSetName: string;
  readonly stackId: string;
  readonly stackName: string;
  readonly description: string | null;
  readonly status: string;
  readonly statusReason: string | null;
  readonly executionStatus: string | null;
  readonly parameters: readonly { readonly ParameterKey: string; readonly ParameterValue: string }[];
  readonly capabilities: readonly string[];
  readonly notificationArns: readonly string[];
  readonly tags?: readonly { readonly Key: string; readonly Value: string }[];
  readonly includeNestedStacks: boolean;
  readonly importExistingResources?: boolean;
  readonly onStackFailure?: string;
  readonly changes: readonly ChangeSetChange[];
  readonly next: string | null;
}

export interface CloudFormationClient {
  // The names of the stacks that exist (not deleted): the census the install footprint walks.
  listStacks(token: string | null): Promise<Page<StackSummary>>;
  // Every resource of one stack, a page at a time. A stack that does not exist is an AwsError (ValidationError).
  listStackResources(stack: string, token: string | null): Promise<Page<StackResourceSummary>>;
  // One logical resource of one stack, both named in full, so the answer is never cut at DescribeStackResources'
  // hundred-resource bound. A stack that does not exist is an AwsError (ValidationError).
  describeStackResources(stack: string, logicalResourceId: string): Promise<readonly StackResourceSummary[]>;
  describeStackResourceList(stack: string): Promise<readonly StackResourceSummary[]>;
  // `stack` null lists every stack that is not deleted.
  describeStacks(stack: string | null, token: string | null): Promise<Page<Stack>>;
  // the deploy window's closers: a stack's events, newest first, a page at a time.
  describeStackEvents(stack: string, token: string | null): Promise<Page<StackEventSummary>>;
  describeStackOperations(
    stackId: string,
    token: string | null,
    proposalArn?: string,
  ): Promise<Page<StackOperationEvent>>;
  // `stack` may be null when `changeSetName` is a change set's ARN, which names its stack.
  getTemplate(
    stack: string | null,
    opts?: { readonly stage?: TemplateStage; readonly changeSetName?: string },
  ): Promise<Template>;
  // the gate's head only: a change set's create, its description (a page of changes) and its execution.
  createChangeSet(input: ChangeSetRequest): Promise<{ readonly id: string; readonly stackId: string }>;
  listChangeSets(stack: string, token: string | null): Promise<Page<ChangeSetSummary>>;
  describeChangeSet(changeSet: string, token: string | null, stackId?: string): Promise<ChangeSetDescription>;
  // `clientToken` is the operation's ClientRequestToken, which every event the operation makes carries.
  executeChangeSet(changeSetArn: string, clientToken: string, exactStackId?: string): Promise<void>;
  // the gate's head only: a change set it made and read and will not execute, by its ARN. CloudFormation refuses the
  // delete of one that is executing.
  deleteChangeSet(changeSet: string, stackId?: string): Promise<void>;
  // the gate's head only: a wardensec- stack its plan finds in UPDATE_ROLLBACK_FAILED rolled back to its last
  // complete state, every resource handled (no ResourcesToSkip), under the role the stack already runs as.
  continueUpdateRollback(stack: string, clientToken: string, roleArn?: string): Promise<void>;
  // the gate's bell only: a wardensec- stack's stack policy (null when it has none), and the one policy it sets,
  // PERMISSIVE_STACK_POLICY, which refuses no update and makes CloudFormation refuse a refactor of the stack.
  getStackPolicy(stack: string): Promise<string | null>;
  setPermissiveStackPolicy(stack: string): Promise<void>;
  // the gate's head only: the member-defend StackSet's instances, an override of their parameters, and the operation's
  // status.
  listStackInstances(stackSet: string, token: string | null): Promise<Page<StackInstanceSummary>>;
  describeStackSet(name: string): Promise<StackSetRead>;
  /** One instance's parameter overrides, by key. */
  describeStackInstance(
    stackSet: string,
    account: string,
    region: string,
  ): Promise<{ readonly overrides: Readonly<Record<string, string>>; readonly status: string | null }>;
  updateStackInstances(input: StackInstancesUpdate): Promise<{ readonly operationId: string }>;
  describeStackSetOperation(
    stackSet: string,
    operationId: string,
  ): Promise<{ readonly status: string; readonly operationId: string | null; readonly stackSetId: string | null }>;
  listStackSetOperationResults(
    stackSet: string,
    operationId: string,
    token: string | null,
  ): Promise<Page<StackInstanceSummary>>;
}

/** One instance of a StackSet: where it is, and how it stands. */
export interface StackInstanceSummary {
  readonly account: string;
  readonly region: string;
  readonly status: string | null;
}

export interface StackSetRead {
  readonly id: string;
  readonly arn: string;
  readonly name: string;
  readonly status: string;
  readonly template: string;
  readonly administrationRole: string;
  readonly executionRole: string;
  readonly permissionModel: string;
  readonly parameters: readonly { readonly key: string; readonly value: string | null }[];
  readonly tags: readonly { readonly key: string; readonly value: string }[];
}

/** UpdateStackInstances for named accounts and Regions, overriding exactly these parameters. */
export interface StackInstancesUpdate {
  readonly stackSet: string;
  readonly accounts: readonly string[];
  readonly regions: readonly string[];
  readonly overrides: readonly { readonly key: string; readonly value?: string }[];
  /** Idempotency: one operation per id. */
  readonly operationId: string;
}

const STACK_SET_NAME = /^[A-Za-z][-A-Za-z0-9]{0,127}$/;
const STACK_SET_REF = /^[A-Za-z][-A-Za-z0-9]{0,127}(?::[A-Fa-f0-9-]{36})?$/;
const ACCOUNT_ID = /^[0-9]{12}$/;
const REGION_NAME = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const OPERATION_ID = /^[a-zA-Z0-9][-a-zA-Z0-9]{0,127}$/;
const PARAM_KEY = /^[A-Za-z0-9]{1,255}$/;

const Text = str({ maxLength: 4096 });

const STACK = struct({
  StackId: req(str({ pattern: STACK_ID })),
  StackName: req(str({ pattern: STACK_NAME })),
  ChangeSetId: opt(str({ pattern: ARN })),
  StackStatus: req(str({ pattern: STATUS })),
  CreationTime: req(time()),
  LastUpdatedTime: opt(time()),
  RoleARN: opt(str({ pattern: ARN })),
  EnableTerminationProtection: opt(bool()),
  DriftInformation: opt(struct({ StackDriftStatus: opt(str({ pattern: STATUS })) })),
  Capabilities: opt(list(str({ pattern: STATUS }), { maxItems: 8 })),
  Parameters: opt(
    list(struct({ ParameterKey: req(str({ maxLength: 255 })), ParameterValue: opt(Text) }), { maxItems: 200 }),
  ),
  Outputs: opt(
    list(
      struct({
        OutputKey: req(str({ maxLength: 255 })),
        OutputValue: opt(Text),
        ExportName: opt(str({ maxLength: 255 })),
      }),
      { maxItems: 200 },
    ),
  ),
  Tags: opt(list(struct({ Key: req(str({ maxLength: 128 })), Value: req(str({ maxLength: 256 })) }), { maxItems: 50 })),
});

function stack(v: string): string {
  if (typeof v === "string" && (STACK_NAME.test(v) || STACK_ID.test(v))) return v;
  throw new ProtocolInputError("stack is not a stack name or id");
}

/** CloudFormation's ClientRequestToken pattern. */
const CLIENT_TOKEN = /^[a-zA-Z0-9][-a-zA-Z0-9]{0,127}$/;

function clientToken(v: string): string {
  return checkPattern(v, CLIENT_TOKEN, "client request token");
}

function changeSetArn(v: string): string {
  if (typeof v === "string" && CHANGE_SET_ARN.test(v)) return v;
  throw new ProtocolInputError("the change set is not named by its ARN");
}

const PARAMETER = struct({ ParameterKey: req(str({ maxLength: 255 })), ParameterValue: opt(Text) });
const TAG = struct({ Key: req(str({ maxLength: 128 })), Value: req(str({ maxLength: 256 })) });
const Long = str({ maxLength: 65_536 });
const ResourceAttribute = str({
  pattern: /^(CreationPolicy|DeletionPolicy|Metadata|Properties|Tags|UpdatePolicy|UpdateReplacePolicy)$/,
});
const CHANGE = struct({
  Type: opt(str({ pattern: /^[A-Za-z]{1,32}$/ })),
  ResourceChange: opt(
    struct({
      Action: opt(str({ maxLength: 64 })),
      LogicalResourceId: opt(str({ maxLength: 255 })),
      ResourceType: opt(str({ maxLength: 256 })),
      Replacement: opt(str({ maxLength: 64 })),
      Scope: opt(list(ResourceAttribute, { maxItems: 7 })),
      BeforeContext: opt(str({ maxLength: STACK_LIMITS.maxTextChars })),
      AfterContext: opt(str({ maxLength: STACK_LIMITS.maxTextChars })),
      Details: opt(
        list(
          struct({
            Target: opt(
              struct({
                Attribute: opt(ResourceAttribute),
                Name: opt(str({ maxLength: 1024 })),
                RequiresRecreation: opt(str({ pattern: /^(Never|Conditionally|Always)$/ })),
                Path: opt(str({ maxLength: 4096 })),
                BeforeValue: opt(Long),
                AfterValue: opt(Long),
                AttributeChangeType: opt(str({ pattern: /^(Add|Remove|Modify|SyncWithActual)$/ })),
              }),
            ),
            Evaluation: opt(str({ pattern: /^(Static|Dynamic)$/ })),
            ChangeSource: opt(
              str({
                pattern:
                  /^(ResourceReference|ParameterReference|ResourceAttribute|DirectModification|Automatic|NoModification)$/,
              }),
            ),
            CausingEntity: opt(str({ maxLength: 4096 })),
          }),
          { maxItems: 500 },
        ),
      ),
    }),
  ),
});

/** Throws unless every field of a change set request is one the gate sends. */
function checkChangeSet(i: ChangeSetRequest): void {
  stack(i.StackName);
  if (!CHANGE_SET_NAME.test(i.ChangeSetName) || i.ClientToken !== i.ChangeSetName) {
    throw new ProtocolInputError("the change set name is malformed, or is not its client token");
  }
  if (i.ChangeSetType !== "CREATE" && i.ChangeSetType !== "UPDATE") {
    throw new ProtocolInputError("the change set type is CREATE or UPDATE");
  }
  if (i.RoleARN !== undefined) checkPattern(i.RoleARN, ARN, "role");
  if (i.Capabilities.length > 3 || !i.Capabilities.every((c) => CAPABILITY.test(c))) {
    throw new ProtocolInputError("a capability is not one CloudFormation names");
  }
  requireApprovedStackTags(i.ChangeSetType, Object.hasOwn(i, "Tags"));
  if (i.Tags && (i.Tags.length > 50 || !i.Tags.every((t) => TAG_KEY.test(t.Key) && t.Value.length <= 256))) {
    throw new ProtocolInputError("a tag is malformed");
  }
  if (
    i.Parameters.length > 200 ||
    !i.Parameters.every((p) => STACK_NAME.test(p.ParameterKey) && p.ParameterValue.length <= 4096)
  ) {
    throw new ProtocolInputError("a parameter is malformed");
  }
  if (i.Description.length > 1024) throw new ProtocolInputError("the description is longer than 1,024 characters");
  if (i.IncludeNestedStacks !== false) throw new ProtocolInputError("the gate never includes nested stacks");
  if ((i.TemplateBody === undefined) === (i.TemplateURL === undefined)) {
    throw new ProtocolInputError("a change set carries exactly one of TemplateBody and TemplateURL");
  }
  if (i.TemplateURL !== undefined && !/^https:\/\/[!-~]{1,1024}$/.test(i.TemplateURL)) {
    throw new ProtocolInputError("the template URL is malformed");
  }
}

export function cloudFormationClient(
  opts: ServiceOptions & {
    dispatch?: <T>(operation: string, send: () => Promise<T>, region: string, input: QueryInput) => Promise<T>;
  },
): CloudFormationClient {
  const raw = queryClient({ ...clientOptions("cloudformation", opts), version: VERSION, flavor: "query" });
  const client: typeof raw = {
    call(operation, input, output, options) {
      const send = () => raw.call(operation, input, output, options);
      return opts.dispatch ? opts.dispatch(operation, send, opts.region, input) : send();
    },
  };

  async function describeResources(name: string, logical?: string): Promise<readonly StackResourceSummary[]> {
    const asked = stack(name);
    const id = logical === undefined ? undefined : checkPattern(logical, LOGICAL_ID, "logical resource id");
    const r = await client.call(
      "DescribeStackResources",
      { StackName: asked, LogicalResourceId: id },
      struct({
        StackResources: opt(
          list(
            struct({
              StackName: req(str({ pattern: STACK_NAME })),
              StackId: opt(str({ pattern: STACK_ID })),
              LogicalResourceId: req(str({ pattern: LOGICAL_ID })),
              PhysicalResourceId: opt(str({ maxLength: STACK_LIMITS.maxTextChars })),
              ResourceType: req(str({ pattern: RESOURCE_TYPE })),
              ResourceStatus: req(str({ pattern: STATUS })),
            }),
            { maxItems: 100 },
          ),
        ),
      }),
      { xmlLimits: STACK_LIMITS, maxResponseBytes: 1024 * 1024 },
    );
    // An answer about another stack or another resource than the one asked for is not this read's answer.
    const byName = STACK_NAME.test(asked);
    return (r.value.StackResources ?? []).map((x) => {
      if ((id !== undefined && x.LogicalResourceId !== id) || (byName ? x.StackName !== asked : x.StackId !== asked))
        throw malformedAnswer("cloudformation", "DescribeStackResources", r);
      return {
        logicalResourceId: x.LogicalResourceId,
        physicalResourceId: x.PhysicalResourceId === null ? null : physicalId(x.PhysicalResourceId),
        resourceType: x.ResourceType,
        resourceStatus: x.ResourceStatus,
      };
    });
  }

  return {
    async listStacks(token) {
      const r = await client.call(
        "ListStacks",
        { NextToken: checkToken(token, 1024), StackStatusFilter: LIVE_STATUSES },
        struct({
          StackSummaries: opt(
            list(
              struct({
                StackId: req(str({ pattern: STACK_ID })),
                StackName: req(str({ pattern: STACK_NAME })),
                StackStatus: req(str({ pattern: STATUS })),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
        { xmlLimits: STACK_LIMITS, maxResponseBytes: 8 * 1024 * 1024 },
      );
      return {
        items: (r.value.StackSummaries ?? []).map((s) => ({
          stackId: s.StackId,
          stackName: s.StackName,
          stackStatus: s.StackStatus,
        })),
        next: r.value.NextToken,
      };
    },

    async listStackResources(name, token) {
      const r = await client.call(
        "ListStackResources",
        { StackName: stack(name), NextToken: checkToken(token, 1024) },
        struct({
          StackResourceSummaries: opt(
            list(
              struct({
                LogicalResourceId: req(str({ pattern: LOGICAL_ID })),
                PhysicalResourceId: opt(str({ maxLength: STACK_LIMITS.maxTextChars })),
                ResourceType: req(str({ pattern: RESOURCE_TYPE })),
                ResourceStatus: req(str({ pattern: STATUS })),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
        { xmlLimits: STACK_LIMITS, maxResponseBytes: 8 * 1024 * 1024 },
      );
      return {
        items: (r.value.StackResourceSummaries ?? []).map((x) => ({
          logicalResourceId: x.LogicalResourceId,
          physicalResourceId: x.PhysicalResourceId === null ? null : physicalId(x.PhysicalResourceId),
          resourceType: x.ResourceType,
          resourceStatus: x.ResourceStatus,
        })),
        next: r.value.NextToken,
      };
    },

    describeStackResources: (name, logical) => describeResources(name, logical),
    describeStackResourceList: (name) => describeResources(name),

    async describeStacks(name, token) {
      const r = await client.call(
        "DescribeStacks",
        { StackName: name === null ? undefined : stack(name), NextToken: checkToken(token, 1024) },
        struct({ Stacks: opt(list(STACK, { maxItems: 1000 })), NextToken: opt(str({ maxLength: 1024 })) }),
        { xmlLimits: STACK_LIMITS, maxResponseBytes: 8 * 1024 * 1024 },
      );
      return {
        items: (r.value.Stacks ?? []).map((s) => ({
          stackId: s.StackId,
          stackName: s.StackName,
          stackStatus: s.StackStatus,
          creationTime: s.CreationTime,
          lastUpdatedTime: s.LastUpdatedTime,
          changeSetId: s.ChangeSetId,
          roleArn: s.RoleARN,
          enableTerminationProtection: s.EnableTerminationProtection ?? false,
          driftStatus: s.DriftInformation?.StackDriftStatus ?? null,
          capabilities: [...(s.Capabilities ?? [])],
          parameters: (s.Parameters ?? []).map((p) => ({ key: p.ParameterKey, value: p.ParameterValue })),
          outputs: (s.Outputs ?? []).map((o) => ({ key: o.OutputKey, value: o.OutputValue, exportName: o.ExportName })),
          tags: (s.Tags ?? []).map((t) => ({ key: t.Key, value: t.Value })),
        })),
        next: r.value.NextToken,
      };
    },

    async getTemplate(name, o = {}) {
      if (o.stage !== undefined && o.stage !== "Original" && o.stage !== "Processed") {
        throw new ProtocolInputError("template stage is Original or Processed");
      }
      if (name === null && (o.changeSetName === undefined || !CHANGE_SET_ARN.test(o.changeSetName))) {
        throw new ProtocolInputError("a template without its stack is read by its change set's ARN");
      }
      const r = await client.call(
        "GetTemplate",
        {
          StackName: name === null ? undefined : stack(name),
          ChangeSetName:
            o.changeSetName === undefined ? undefined : checkPattern(o.changeSetName, CHANGE_SET, "change set"),
          TemplateStage: o.stage,
        },
        struct({
          TemplateBody: req(str({ maxLength: TEMPLATE_CHARS })),
          StagesAvailable: opt(list(str({ pattern: /^(Original|Processed)$/ }), { maxItems: 2 })),
        }),
        { xmlLimits: TEMPLATE_LIMITS, maxResponseBytes: TEMPLATE_BYTES },
      );
      return { templateBody: r.value.TemplateBody, stagesAvailable: [...(r.value.StagesAvailable ?? [])] };
    },

    async createChangeSet(i) {
      checkChangeSet(i);
      // Members in the model's order (CreateChangeSetInput).
      const r = await client.call(
        "CreateChangeSet",
        {
          StackName: i.StackName,
          TemplateBody: i.TemplateBody,
          TemplateURL: i.TemplateURL,
          Parameters: i.Parameters.map((p) => ({ ParameterKey: p.ParameterKey, ParameterValue: p.ParameterValue })),
          Capabilities: [...i.Capabilities],
          RoleARN: i.RoleARN,
          ...(i.Tags === undefined ? {} : { Tags: i.Tags.map((t) => ({ Key: t.Key, Value: t.Value })) }),
          ChangeSetName: i.ChangeSetName,
          ClientToken: i.ClientToken,
          Description: i.Description,
          ChangeSetType: i.ChangeSetType,
          IncludeNestedStacks: i.IncludeNestedStacks,
        },
        struct({ Id: req(str({ pattern: CHANGE_SET_ARN })), StackId: req(str({ pattern: STACK_ID })) }),
      );
      return { id: r.value.Id, stackId: r.value.StackId };
    },

    async listChangeSets(id, token) {
      const r = await client.call(
        "ListChangeSets",
        { StackName: checkPattern(id, STACK_ID, "stack id"), NextToken: checkToken(token, 1024) },
        struct({
          Summaries: opt(
            list(
              struct({
                ChangeSetId: req(str({ pattern: CHANGE_SET_ARN })),
                ChangeSetName: req(str({ pattern: CHANGE_SET_NAME })),
                StackId: req(str({ pattern: STACK_ID })),
                StackName: req(str({ pattern: STACK_NAME })),
                Status: req(str({ pattern: STATUS })),
                ExecutionStatus: opt(str({ pattern: STATUS })),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
        { xmlLimits: STACK_LIMITS, maxResponseBytes: 1024 * 1024 },
      );
      return {
        items: (r.value.Summaries ?? []).map((s) => ({
          changeSetId: s.ChangeSetId,
          changeSetName: s.ChangeSetName,
          stackId: s.StackId,
          stackName: s.StackName,
          status: s.Status,
          executionStatus: s.ExecutionStatus,
        })),
        next: r.value.NextToken,
      };
    },

    async describeChangeSet(changeSet, token, stackId) {
      const r = await client.call(
        "DescribeChangeSet",
        {
          ChangeSetName:
            stackId === undefined ? changeSetArn(changeSet) : checkPattern(changeSet, CHANGE_SET_NAME, "change set"),
          StackName: stackId === undefined ? undefined : checkPattern(stackId, STACK_ID, "stack id"),
          NextToken: checkToken(token, 1024),
          IncludePropertyValues: true,
        },
        struct({
          ChangeSetId: req(str({ pattern: CHANGE_SET_ARN })),
          ChangeSetName: req(str({ pattern: CHANGE_SET_NAME })),
          StackId: req(str({ pattern: STACK_ID })),
          StackName: req(str({ pattern: STACK_NAME })),
          Description: opt(str({ maxLength: 1024 })),
          Status: req(str({ pattern: STATUS })),
          StatusReason: opt(Text),
          ExecutionStatus: opt(str({ pattern: STATUS })),
          Parameters: opt(list(PARAMETER, { maxItems: 200 })),
          Capabilities: opt(list(str({ pattern: STATUS }), { maxItems: 8 })),
          NotificationARNs: opt(list(str({ pattern: ARN }), { maxItems: 5 })),
          Tags: opt(list(TAG, { maxItems: 50 })),
          IncludeNestedStacks: opt(bool()),
          ImportExistingResources: opt(bool()),
          OnStackFailure: opt(str({ pattern: STATUS })),
          Changes: opt(list(CHANGE, { maxItems: 1000 })),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
        { xmlLimits: STACK_LIMITS, maxResponseBytes: 8 * 1024 * 1024 },
      );
      const v = r.value;
      return {
        changeSetId: v.ChangeSetId,
        changeSetName: v.ChangeSetName,
        stackId: v.StackId,
        stackName: v.StackName,
        description: v.Description,
        status: v.Status,
        statusReason: v.StatusReason,
        executionStatus: v.ExecutionStatus,
        parameters: (v.Parameters ?? []).map((p) => ({
          ParameterKey: p.ParameterKey,
          ParameterValue: p.ParameterValue ?? "",
        })),
        capabilities: [...(v.Capabilities ?? [])],
        notificationArns: [...(v.NotificationARNs ?? [])],
        ...(v.Tags == null ? {} : { tags: v.Tags.map((t) => ({ Key: t.Key, Value: t.Value })) }),
        includeNestedStacks: v.IncludeNestedStacks ?? false,
        ...(v.ImportExistingResources == null ? {} : { importExistingResources: v.ImportExistingResources }),
        ...(v.OnStackFailure == null ? {} : { onStackFailure: v.OnStackFailure }),
        changes: (v.Changes ?? []).map((c) => {
          const rc = c.ResourceChange;
          return {
            action: rc?.Action ?? "",
            logicalId: rc?.LogicalResourceId ?? "",
            resourceType: rc?.ResourceType ?? "",
            replacement: rc?.Replacement ?? null,
            ...(rc?.Scope == null ? {} : { scope: rc.Scope }),
            ...((rc?.LogicalResourceId === "GateRole" ||
              rc?.LogicalResourceId === "Alb" ||
              v.StackName === "wardensec-edge") &&
            rc?.BeforeContext != null &&
            rc.AfterContext != null
              ? { beforeContext: rc.BeforeContext, afterContext: rc.AfterContext }
              : {}),
            details: (rc?.Details ?? []).map((d) => ({
              attribute: d.Target?.Attribute ?? null,
              name: d.Target?.Name ?? null,
              requiresRecreation: d.Target?.RequiresRecreation ?? null,
              path: d.Target?.Path ?? null,
              beforeValue: d.Target?.BeforeValue ?? null,
              afterValue: d.Target?.AfterValue ?? null,
              attributeChangeType: d.Target?.AttributeChangeType ?? null,
              evaluation: d.Evaluation ?? null,
              changeSource: d.ChangeSource ?? null,
              causingEntity: d.CausingEntity ?? null,
            })),
          };
        }),
        next: v.NextToken,
      };
    },

    async describeStackOperations(id, token, proposalArn) {
      const r = await client.call(
        "DescribeEvents",
        {
          StackName: checkPattern(id, STACK_ID, "stack id"),
          ...(proposalArn === undefined ? {} : { ChangeSetName: changeSetArn(proposalArn) }),
          NextToken: checkToken(token, 1024),
        },
        struct({
          OperationEvents: opt(
            list(
              struct({
                StackId: opt(str({ pattern: STACK_ID })),
                OperationId: opt(str({ maxLength: 256 })),
                OperationType: opt(str({ pattern: STATUS })),
                ClientRequestToken: opt(str({ pattern: CLIENT_TOKEN })),
                Timestamp: opt(time()),
                StartTime: opt(time()),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
        { xmlLimits: STACK_LIMITS, maxResponseBytes: 8 * 1024 * 1024 },
      );
      return {
        items: (r.value.OperationEvents ?? []).map((e) => ({
          stackId: e.StackId,
          operationId: e.OperationId,
          operationType: e.OperationType,
          clientRequestToken: e.ClientRequestToken,
          time: e.StartTime ?? e.Timestamp,
        })),
        next: r.value.NextToken,
      };
    },

    async describeStackEvents(name, token) {
      const r = await client.call(
        "DescribeStackEvents",
        { StackName: stack(name), NextToken: checkToken(token, 1024) },
        struct({
          StackEvents: opt(
            list(
              struct({
                StackId: opt(str({ pattern: STACK_ID })),
                ClientRequestToken: opt(str({ pattern: CLIENT_TOKEN })),
                LogicalResourceId: opt(str({ maxLength: 256 })),
                ResourceType: opt(str({ maxLength: 256 })),
                ResourceStatus: opt(str({ maxLength: 64 })),
                Timestamp: opt(time()),
                ResourceStatusReason: opt(str({ maxLength: 4096 })),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
        { xmlLimits: STACK_LIMITS, maxResponseBytes: 8 * 1024 * 1024 },
      );
      return {
        items: (r.value.StackEvents ?? []).map((e) => ({
          ...(e.StackId === null ? {} : { stackId: e.StackId }),
          clientRequestToken: e.ClientRequestToken ?? null,
          logicalResourceId: e.LogicalResourceId ?? null,
          ...(e.ResourceType === null ? {} : { resourceType: e.ResourceType }),
          resourceStatus: e.ResourceStatus ?? null,
          ...(e.Timestamp === null ? {} : { timestamp: e.Timestamp }),
          resourceStatusReason: e.ResourceStatusReason ?? null,
        })),
        next: r.value.NextToken,
      };
    },

    async executeChangeSet(arn, token, exactStackId) {
      await client.call(
        "ExecuteChangeSet",
        {
          ChangeSetName: changeSetArn(arn),
          ClientRequestToken: clientToken(token),
          ...(exactStackId === undefined ? {} : { StackName: checkPattern(exactStackId, STACK_ID, "stack id") }),
        },
        struct({}),
      );
    },

    async deleteChangeSet(changeSet, stackId) {
      await client.call(
        "DeleteChangeSet",
        {
          ChangeSetName:
            stackId === undefined ? changeSetArn(changeSet) : checkPattern(changeSet, CHANGE_SET_NAME, "change set"),
          StackName: stackId === undefined ? undefined : checkPattern(stackId, STACK_ID, "stack id"),
        },
        struct({}),
      );
    },

    async continueUpdateRollback(name, token, roleArn) {
      await client.call(
        "ContinueUpdateRollback",
        {
          StackName:
            roleArn === undefined
              ? checkPattern(name, WARDEN_STACK, "wardensec stack")
              : checkPattern(name, STACK_ID, "stack ID"),
          ClientRequestToken: clientToken(token),
          RoleARN: roleArn,
        },
        struct({}),
      );
    },

    async getStackPolicy(name) {
      const r = await client.call(
        "GetStackPolicy",
        { StackName: checkPattern(name, WARDEN_STACK, "wardensec stack") },
        struct({ StackPolicyBody: opt(str({ maxLength: 16_384 })) }),
      );
      return r.value.StackPolicyBody ?? null;
    },

    async setPermissiveStackPolicy(name) {
      await client.call(
        "SetStackPolicy",
        {
          StackName: checkPattern(name, WARDEN_STACK, "wardensec stack"),
          StackPolicyBody: PERMISSIVE_STACK_POLICY,
        },
        struct({}),
      );
    },

    async describeStackSet(name) {
      const r = await client.call(
        "DescribeStackSet",
        { StackSetName: checkPattern(name, STACK_SET_REF, "StackSet name or ID") },
        struct({
          StackSet: req(
            struct({
              StackSetId: req(str({ pattern: STACK_SET_REF })),
              StackSetARN: req(str({ maxLength: 256 })),
              StackSetName: req(str({ pattern: STACK_SET_NAME })),
              Status: req(str({ pattern: STATUS })),
              TemplateBody: req(str({ maxLength: 1_000_000 })),
              AdministrationRoleARN: req(str({ maxLength: 2048 })),
              ExecutionRoleName: req(str({ maxLength: 64 })),
              PermissionModel: req(str({ maxLength: 16 })),
              Parameters: opt(
                list(struct({ ParameterKey: req(str({ pattern: PARAM_KEY })), ParameterValue: opt(Text) }), {
                  maxItems: 200,
                }),
              ),
              Tags: opt(
                list(struct({ Key: req(str({ maxLength: 128 })), Value: req(str({ maxLength: 256 })) }), {
                  maxItems: 50,
                }),
              ),
            }),
          ),
        }),
        { xmlLimits: TEMPLATE_LIMITS, maxResponseBytes: TEMPLATE_BYTES },
      );
      const row = r.value.StackSet;
      return {
        id: row.StackSetId,
        arn: row.StackSetARN,
        name: row.StackSetName,
        status: row.Status,
        template: row.TemplateBody,
        administrationRole: row.AdministrationRoleARN,
        executionRole: row.ExecutionRoleName,
        permissionModel: row.PermissionModel,
        parameters: (row.Parameters ?? []).map(({ ParameterKey: key, ParameterValue: value }) => ({ key, value })),
        tags: (row.Tags ?? []).map(({ Key: key, Value: value }) => ({ key, value })),
      };
    },

    async listStackInstances(name, token) {
      const r = await client.call(
        "ListStackInstances",
        { StackSetName: checkPattern(name, STACK_SET_NAME, "StackSet name"), NextToken: checkToken(token, 1024) },
        struct({
          Summaries: opt(
            list(
              struct({
                Account: req(str({ pattern: ACCOUNT_ID })),
                Region: req(str({ pattern: REGION_NAME })),
                Status: opt(str({ pattern: STATUS })),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
      );
      return {
        items: (r.value.Summaries ?? []).map((x) => ({
          account: x.Account,
          region: x.Region,
          status: x.Status ?? null,
        })),
        next: r.value.NextToken,
      };
    },

    async describeStackInstance(name, account, region) {
      const r = await client.call(
        "DescribeStackInstance",
        {
          StackSetName: checkPattern(name, STACK_SET_REF, "StackSet name or ID"),
          StackInstanceAccount: checkPattern(account, ACCOUNT_ID, "account id"),
          StackInstanceRegion: checkPattern(region, REGION_NAME, "region"),
        },
        struct({
          StackInstance: req(
            struct({
              Account: req(str({ pattern: ACCOUNT_ID })),
              Region: req(str({ pattern: REGION_NAME })),
              Status: opt(str({ pattern: STATUS })),
              ParameterOverrides: opt(
                list(struct({ ParameterKey: req(str({ pattern: PARAM_KEY })), ParameterValue: opt(Text) }), {
                  maxItems: 200,
                }),
              ),
            }),
          ),
        }),
      );
      const x = r.value.StackInstance;
      if (x.Account !== account || x.Region !== region)
        throw malformedAnswer("cloudformation", "DescribeStackInstance", r);
      return {
        overrides: Object.fromEntries(
          (x.ParameterOverrides ?? []).map((o) => [o.ParameterKey, o.ParameterValue ?? ""]),
        ),
        status: x.Status ?? null,
      };
    },

    async updateStackInstances(i) {
      const accounts = i.accounts.map((a) => checkPattern(a, ACCOUNT_ID, "account id"));
      const regions = i.regions.map((x) => checkPattern(x, REGION_NAME, "region"));
      if (accounts.length === 0 || accounts.length > 100 || regions.length === 0 || regions.length > 50)
        throw new ProtocolInputError("too few or too many accounts or regions");
      if (i.overrides.length === 0 || i.overrides.length > 60) throw new ProtocolInputError("no parameter to override");
      for (const o of i.overrides) {
        checkPattern(o.key, PARAM_KEY, "parameter key");
        if ((o.value?.length ?? 0) > 4096) throw new ProtocolInputError("a parameter value is too long");
      }
      const r = await client.call(
        "UpdateStackInstances",
        {
          StackSetName: checkPattern(i.stackSet, STACK_SET_REF, "StackSet name or ID"),
          Accounts: accounts,
          Regions: regions,
          ParameterOverrides: i.overrides.map((o) => ({
            ParameterKey: o.key,
            ...(o.value === undefined ? { UsePreviousValue: true } : { ParameterValue: o.value }),
          })),
          OperationId: checkPattern(i.operationId, OPERATION_ID, "operation id"),
        },
        struct({ OperationId: req(str({ pattern: OPERATION_ID })) }),
      );
      return { operationId: r.value.OperationId };
    },

    async listStackSetOperationResults(name, operationId, token) {
      const r = await client.call(
        "ListStackSetOperationResults",
        {
          StackSetName: checkPattern(name, STACK_SET_REF, "StackSet name or ID"),
          OperationId: checkPattern(operationId, OPERATION_ID, "operation id"),
          NextToken: checkToken(token, 1024),
        },
        struct({
          Summaries: opt(
            list(
              struct({
                Account: req(str({ pattern: ACCOUNT_ID })),
                Region: req(str({ pattern: REGION_NAME })),
                Status: req(str({ pattern: STATUS })),
              }),
              { maxItems: 100 },
            ),
          ),
          NextToken: opt(str({ maxLength: 1024 })),
        }),
      );
      return {
        items: (r.value.Summaries ?? []).map((row) => ({
          account: row.Account,
          region: row.Region,
          status: row.Status,
        })),
        next: r.value.NextToken,
      };
    },

    async describeStackSetOperation(name, operationId) {
      const r = await client.call(
        "DescribeStackSetOperation",
        {
          StackSetName: checkPattern(name, STACK_SET_REF, "StackSet name or ID"),
          OperationId: checkPattern(operationId, OPERATION_ID, "operation id"),
        },
        struct({
          StackSetOperation: req(
            struct({
              Status: req(str({ pattern: STATUS })),
              OperationId: opt(str({ pattern: OPERATION_ID })),
              StackSetId: opt(str({ pattern: STACK_SET_REF })),
            }),
          ),
        }),
      );
      const operation = r.value.StackSetOperation;
      return { status: operation.Status, operationId: operation.OperationId, stackSetId: operation.StackSetId };
    },
  };
}

/** What a stack's resource listing says of one logical resource. */
export type StackResourceRead =
  | { readonly stack: "absent" }
  | { readonly stack: "present"; readonly resource: StackResourceSummary | null };

const RESOURCE_PAGES = { maxPages: 10, maxItems: 1000 } as const;

/**
 * One logical resource of a stack named in full, from ListStackResources: `absent` when no such stack exists (a
 * ValidationError), `resource: null` when the stack lists no resource of that logical id.
 */
export async function readStackResource(
  client: Pick<CloudFormationClient, "listStackResources">,
  stack: string,
  logicalId: string,
): Promise<StackResourceRead> {
  let all: StackResourceSummary[];
  try {
    all = await collectPages((t) => client.listStackResources(stack, t), RESOURCE_PAGES);
  } catch (e) {
    if (e instanceof AwsError && e.code === "ValidationError") return { stack: "absent" };
    throw e;
  }
  return { stack: "present", resource: all.find((r) => r.logicalResourceId === logicalId) ?? null };
}
