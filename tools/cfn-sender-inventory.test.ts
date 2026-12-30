import { readdirSync, readFileSync } from "node:fs";
import { relative, resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";
import { CFN_RECONCILIATION, CFN_SEND_WRAPPERS } from "../src/install/cfn-reconciliation-table.js";
import { inspectSenderTypes, type SenderDiagnostic, senderProgram } from "./cloudformation-sender-types.js";
import { awsliteTable } from "./handler-actions.js";

const CLIENT = "src/awslite/svc/cloudformation.ts";
const readOperation = /^(?:Describe|Get|List)[A-Z]/;
const sourceFile = (file: string) =>
  ts.createSourceFile(file, readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);

function productionSources(): string[] {
  return readdirSync("src", { recursive: true, encoding: "utf8" })
    .filter((p) => p.endsWith(".ts") && !p.endsWith(".test.ts") && !p.split("/").includes("__fixtures__"))
    .map((p) => resolve("src", p));
}

function owningFunction(node: ts.Node): ts.Node | undefined {
  for (let current = node.parent; current !== undefined; current = current.parent) {
    if (ts.isFunctionLike(current)) return current;
  }
  return undefined;
}

function operationOwner(node: ts.Node): string {
  for (let owner = node.parent; owner; owner = owner.parent) {
    if ((ts.isFunctionDeclaration(owner) || ts.isMethodDeclaration(owner)) && owner.name) return owner.name.getText();
    if (ts.isVariableDeclaration(owner) && ts.isIdentifier(owner.name)) return owner.name.text;
  }
  return "<module>";
}

// The source-qualified site keys keep repeated calls in a single function visible to the inventory.
const routedSites = [
  "src/applier/handler.ts:redeliver UpdateStackInstances",
  "src/setup/bootstrap/deployment.ts:createChangeSet CreateChangeSet",
  "src/setup/network/administrator.ts:createAdministratorNetwork CreateStack",
  "src/setup/bootstrap/index.ts:make via submitProposal CreateChangeSet",
  "src/setup/bootstrap/index.ts:submit via submitProposal CreateChangeSet",
  "src/setup/bootstrap/index.ts:created via submitProposal CreateChangeSet",
  "src/setup/bootstrap/index.ts:submitProposal via submitBootstrapChange CreateChangeSet",
  "src/setup/bootstrap/index.ts:submit via submitBootstrapChange CreateChangeSet",
  "src/applier/handler.ts:execution ExecuteChangeSet",
  "src/applier/handler.ts:updateStackInstances UpdateStackInstances",
  "src/applier/vacant-proposal.ts:result CreateChangeSet",
  "src/setup/bootstrap/deployment.ts:deleteRecordedProposal DeleteChangeSet",
  "src/setup/bootstrap/deployment.ts:enableTerminationProtection SetStackPolicy",
  "src/setup/bootstrap/deployment.ts:enableTerminationProtection UpdateTerminationProtection",
  "src/setup/bootstrap/deployment.ts:held via resendSavedProposal CreateChangeSet",
  "src/setup/bootstrap/deployment.ts:made CreateChangeSet",
  "src/setup/bootstrap/deployment.ts:recover via resendSavedProposal CreateChangeSet",
  "src/setup/bootstrap/deployment.ts:retryInitialChangeSet CreateChangeSet",
  "src/setup/bootstrap/index.ts:continued ContinueUpdateRollback",
  "src/setup/bootstrap/index.ts:ran DeleteStack",
  "src/setup/execute.ts:startExecute ExecuteChangeSet",
  "src/setup/doors.ts:created CreateChangeSet",
  "src/setup/doors.ts:deleteChangeSet DeleteChangeSet",
  "src/setup/doors.ts:enableTerminationProtection UpdateTerminationProtection",
  "src/setup/doors.ts:executeChangeSet ExecuteChangeSet",
  "src/setup/edge-door.ts:drop DeleteChangeSet",
  "src/setup/edge-door.ts:executeEdgeUpdate ExecuteChangeSet",
  "src/setup/edge-door.ts:result CreateChangeSet",
  "src/setup/org/admin-door.ts:adminDoor ExecuteChangeSet",
  "src/setup/org/admin-door.ts:drop DeleteChangeSet",
  "src/setup/org/admin-door.ts:out CreateChangeSet",
  "src/setup/a06c.ts:discard DeleteChangeSet",
  "src/setup/a06c.ts:made CreateChangeSet",
  "src/setup/a06c.ts:made CreateChangeSet",
  "src/setup/a06c.ts:operated ExecuteChangeSet",
  "src/setup/a06c.ts:operated ExecuteChangeSet",
  "src/setup/bootstrap/deployment.ts:executeChangeSet ExecuteChangeSet",
  "src/setup/bootstrap/door.ts:create CreateChangeSet",
  "src/setup/bootstrap/door.ts:deleteCollided DeleteChangeSet",
  "src/setup/execute.ts:created CreateChangeSet",
  "src/setup/execute-recovery.ts:dropPreparedChangeSet DeleteChangeSet",
  "src/setup/bootstrap/index.ts:clearReceiptedChangeSet via deleteReceiptedChangeSet DeleteChangeSet",
  "src/setup/bootstrap/serial-base-update-evidence.ts:readSerialBaseUpdateResult via deleteReceiptedChangeSet DeleteChangeSet",
  "src/setup/bootstrap/index.ts:submit CreateChangeSet",
  "src/setup/bootstrap/index.ts:make CreateChangeSet",
  "src/setup/bootstrap/index.ts:created CreateChangeSet",
  "src/setup/bootstrap/base-update.ts:made CreateChangeSet",
  "src/setup/bootstrap/base-update.ts:runBaseUpdate ExecuteChangeSet",
  "src/setup/bootstrap/index.ts:deleteOwnShell DeleteStack",
  "src/setup/bootstrap/index.ts:execute ExecuteChangeSet",
  "src/setup/bootstrap/index.ts:executeUpdate ExecuteChangeSet",
  "src/setup/bootstrap/index.ts:installApplier ExecuteChangeSet",
  "src/applier/cfn-writer.ts:deleteChangeSet DeleteChangeSet",
  "src/applier/cfn-writer.ts:result CreateChangeSet",
  "src/applier/stack.ts:cfn ContinueUpdateRollback",
  "src/applier/stack.ts:cfn DeleteChangeSet",
  "src/applier/stack.ts:createChangeSet CreateChangeSet",
  "src/gate/apply/cfn-plan.ts:discardChangeSet DeleteChangeSet",
  "src/gate/apply/cfn-plan.ts:planStack CreateChangeSet",
  "src/gate/apply/cfn-plan.ts:recoverRollback ContinueUpdateRollback",
  "src/setup/bootstrap/gate-code.ts:execute ExecuteChangeSet",
  "src/setup/bootstrap/gate-code.ts:made CreateChangeSet",
  "src/applier/handler.ts:execute SetStackPolicy",
  "src/applier/continue-rollback.ts:execution ContinueUpdateRollback",
  "src/applier/member.ts:result UpdateStackInstances",
  "src/applier/handler.ts:started via applyMemberInstances UpdateStackInstances",
];

const excludedSites = [
  [
    "src/gate/apply/apply.ts:applyRecovery via deleteStack DeleteStack",
    "R1A",
    "The recovery branch has no bound production failed-CREATE sender.",
  ],
  [
    "src/install/uninstall-ports.ts:out via deleteStack DeleteStack",
    "R1B",
    "The uninstall protocol owns exact stack removal.",
  ],
  [
    "src/install/uninstall-ports.ts:run via deleteStack DeleteStack",
    "R1B",
    "The uninstall protocol owns exact stack removal.",
  ],
  [
    "src/install/uninstall-ports.ts:run via deleteStack DeleteStack",
    "R1B",
    "The uninstall protocol owns exact stack removal.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:removeStack via deleteStack DeleteStack",
    "R1B",
    "The removal protocol owns exact stack deletion.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:removeStack via deleteStack DeleteStack",
    "R1B",
    "The removal protocol owns exact stack deletion.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:removeStack via deleteStack DeleteStack",
    "R1B",
    "The removal protocol owns exact stack deletion.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:removeStack via deleteStack DeleteStack",
    "R1B",
    "The removal protocol owns exact stack deletion.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:removeStack via deleteStack DeleteStack",
    "R1B",
    "The removal protocol owns exact stack deletion.",
  ],

  [
    "launcher/enroll-member-defend.sh:deploy Deploy",
    "Member enrollment",
    "The standalone account administrator provisions the member fence.",
  ],
  ["src/gate/retire/wiring.ts:delete DeleteStack", "R1B", "The verified retirement controller owns the deletion."],
  ["src/proof/drill/run.ts:launch DeleteStack", "Proof drill", "The operator owns the refused proof fixture."],
  [
    "src/proof/drill/cleanup.ts:cleanup DeleteStack",
    "Proof drill",
    "The drill checks its exact test resources before deleting.",
  ],
  ["launcher/enroll-member-defend.sh:delete-stack DeleteStack", "R1B", "The standalone member tool owns the deletion."],
  [
    "launcher/enroll-member-defend.sh:operation CreateStackInstances",
    "Member enrollment",
    "The standalone member tool owns the operation.",
  ],
  ["src/gate/recover/aws.ts:deleteStack DeleteStack", "R1A", "The failed-create deleter has no production caller."],
  [
    "src/gate/retire/aws.ts:deleteStack DeleteStack",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/gate/retire/aws.ts:r UpdateTerminationProtection",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/install/uninstall-ports.ts:remove DeleteStack",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/install/uninstall-ports.ts:remove UpdateTerminationProtection",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/proof/drill/aws.ts:deleteChangeSet DeleteChangeSet",
    "Proof drill",
    "The operator starts this independent drill outside the customer install and upgrade paths.",
  ],
  [
    "src/proof/drill/aws.ts:deleteStack DeleteStack",
    "Proof drill",
    "The operator starts this independent drill outside the customer install and upgrade paths.",
  ],
  [
    "src/proof/drill/aws.ts:executeChangeSet ExecuteChangeSet",
    "Proof drill",
    "The operator starts this independent drill outside the customer install and upgrade paths.",
  ],
  [
    "src/proof/drill/aws.ts:r CreateChangeSet",
    "Proof drill",
    "The operator starts this independent drill outside the customer install and upgrade paths.",
  ],
  [
    "src/proof/drill/run.ts:cs CreateChangeSet",
    "Proof drill",
    "The operator starts this independent drill outside the customer install and upgrade paths.",
  ],
  [
    "src/proof/drill/run.ts:launch DeleteChangeSet",
    "Proof drill",
    "The operator starts this independent drill outside the customer install and upgrade paths.",
  ],
  [
    "src/proof/drill/run.ts:launch ExecuteChangeSet",
    "Proof drill",
    "The operator starts this independent drill outside the customer install and upgrade paths.",
  ],
  [
    "src/setup/network/administrator.ts:removeAdministratorNetwork DeleteStack",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/setup/uninstall/edge-load-balancer.ts:discard DeleteChangeSet",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:start DeleteChangeSet",
    "R1B",
    "Removal verifies the exact empty review shell and its proposals before deleting them.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:start DeleteStack",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/setup/uninstall/remove-stack.ts:start UpdateTerminationProtection",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/setup/uninstall/retire-release-store.ts:made CreateChangeSet",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
  [
    "src/setup/uninstall/retire-release-store.ts:ran ExecuteChangeSet",
    "R1B",
    "Retirement or removal uses its own approval and continuation protocol.",
  ],
] as const;

// Each call to a CloudFormation adapter below is a separately approved call site.
const wrapperActions = new Map<string, string>(Object.entries(CFN_SEND_WRAPPERS));

// Existing typed port constructors, capabilities restricted to their reviewed consumer, and deliberate wiring
// states. These may return a client or an object containing it. They do not exempt calls on that client.
const registeredScopes: Readonly<Record<string, readonly string[]>> = {
  "src/applier/handler.ts": ["cfnIn"],
  "src/checks/aws.ts": ["awsReads"],
  "src/applier/cfn-writer.ts": ["applierStackPort"],
  "src/console/routes/footprint.ts": ["hubParameterReader"],
  "src/gate/apply/cfn-port.ts": ["cfnReads"],
  "src/gate/cloudformation-read-only.ts": ["readOnlyCloudFormation"],
  "src/gate/head-wiring.ts": [
    "adoptDeps",
    "bootstrapDeps",
    "cfnAt",
    "cfnIn",
    "cfnOfArn",
    "cfnOfStack",
    "deps",
    "estateReads",
    "planDeps",
  ],
  "src/gate/recover/aws.ts": ["recoverCfn"],
  "src/gate/retire/wiring.ts": ["bindStacks", "cfnIn", "rawWindow"],
  "src/gate/stack-outputs.ts": ["outputStackClient"],
  "src/gate/window-close-authority.ts": ["lambdaCloseWindow"], // verified base stack reader and fenced cleanup handle
  "src/install/aws-writer-freeze.ts": ["freezeAwsWriters"],
  "src/install/aws.ts": ["inRegion", "memoizedAws"],
  "src/install/checks/types.ts": ["readOnlyAws"],
  "src/install/deploy-window-caller.ts": ["callerWindowPort"],
  "src/install/removal-evidence.ts": ["removalCaller"],
  "src/install/tag-states.ts": ["readerOf"],
  "src/install/uninstall-ports.ts": ["uninstallPortsOf"],
  "src/install/window-journal-caller.ts": ["s3CasStore", "readSerialWindowEstate"], // exact original admission and role reads
  "src/launch/handler.ts": ["createHandler", "runtimeDeps"],
  "src/proof/drill/aws.ts": ["awsRunPorts"],
  "src/run/footprint-step.ts": ["footprintSources"],
  "src/run/lane-checks.ts": ["awsliteRecon"],
  "src/run/s3-path-check.ts": ["cfn", "liveS3PathClients"],
  "src/setup/a02.ts": ["bootstrapPortOf", "out"],
  "src/setup/a11.ts": ["chartReleaseBefore"],
  "src/setup/account-regions.ts": ["enabledRegionsReader"],
  "src/setup/address.ts": ["addressReader", "contextOf"],
  "src/setup/aws.ts": ["setupAws"],
  "src/setup/bootstrap/deployment.ts": ["approvedBootstrapReads", "bootstrapStackOps", "resendSavedProposal"],
  "src/setup/bootstrap/serial-window.ts": ["setupHistoryReader"], // Read-only DescribeStackEvents for retained markers.
  "src/setup/bootstrap/door.ts": ["bootstrapAws"],
  "src/setup/bootstrap/index.ts": ["proposalRecovery"],
  "src/setup/dispatch.ts": [
    "a06cReady",
    "addressScope",
    "bellReady",
    "closeReady",
    "confirmEarlyRegionalPager",
    "controllersOf",
    "doorExecDeps",
    "ecsA03Walk",
    "goPlanOf",
    "ground",
    "initialGateDeployment",
    "installationReads",
    "moveCommand",
    "preflightScreenOf",
    "prepared",
    "proof",
    "rowsRelease",
    "savedAdministratorNetwork",
    "setupAlertInput",
    "setupDispatchSteps",
    "source",
  ],
  "src/setup/doors.ts": ["administratorDoorOf", "doorStackOps"],
  "src/setup/edge-door.ts": ["edgeDoorAws"],
  "src/setup/embers/door.ts": ["embersAws"],
  "src/setup/execute.ts": ["scoped"],
  "src/setup/gate-receipts.ts": ["gateReceiptVerifier"],
  "src/setup/install-id.ts": ["carrierReader"],
  "src/setup/main.ts": ["code"],
  "src/setup/network/administrator.ts": ["eksNetworkAdministrator"],
  "src/setup/org/door.ts": ["orgAws", "orgReadAws"],
  "src/setup/release-code.ts": ["releaseCodePort"],
  "src/setup/rows.ts": ["build", "rows", "setupRowRunner"],
  "src/setup/frozen-cluster.ts": ["frozenClusterCheck"], // the stopped uninstall's cluster check, which makes no CloudFormation call
  "src/setup/uninstall-entry.ts": ["adminIn", "base", "regionalAws", "stoppedDepsOf", "survivorReader"],
  "src/setup/uninstall/front-door.ts": ["frontDoorRemovalOf"], // the verified base generation selects the approved administrator window
  "src/setup/uninstall/organization-guards.ts": ["organizationGuards"], // Organizations policy reads and the approved detach only
  "src/setup/uninstall/serial-removal.ts": ["serialAdminRemovalWindow", "serialStoppedWindow"], // stationary scope for the verified removal session
  "src/setup/uninstall/window-freeze.ts": ["serialFoundationRemoval"], // exact frozen-version and final bucket drain callbacks
  "src/setup/uninstall-gate.ts": ["assume", "uninstallGate", "uninstallSession"],
  "src/setup/uninstall/leftovers.ts": ["stoppedStorageReads"],
  "src/setup/uninstall/remove-stack.ts": ["callerFor"],
  "src/setup/uninstall/retire-release-store.ts": ["retiringPreview"],
  "src/setup/uninstall/stopped.ts": ["caller"],
  "src/install/aws-call.ts": ["runtimeAwsCaller"],
  "src/install/handler.ts": ["productionDeps"],
  "src/proof/reach-sim.ts": ["readOnlySimulator"],
  "src/proof/simulate-aws.ts": ["iamSimulator"],
  "src/run/lifecycle.ts": ["deployedStageSeams"],
  "src/selfcheck/defend-reads.ts": ["simulateOnly"],
  "src/setup/a17-walk.ts": ["setupA17Reads"],
  "src/setup/defend.ts": ["setupConfirmPort"],
  "src/setup/ecs-readiness.ts": ["ecsReadiness"],
  "src/setup/pairing-aws.ts": ["setupPairingMailbox"],
  "src/setup/resolve.ts": ["ebsDefaultKeyReader"],
  "src/setup/s3-path.ts": ["instanceTagsReader", "wardenGroupsReader"],
  "src/setup/walk-proof.ts": ["approvedStackReads"],
  "src/setup/preflight.ts": ["observeSourceReads"],
  "src/awslite/svc/cloudformation.ts": ["cloudFormationClient"],
  "src/setup/uninstall/read-report.ts": ["reportReads"],
};

// The checker reaches ordinary functions itself. These remaining edges are the existing scoped port callbacks,
// read-only transformations and exact client caches whose bodies the checker cannot follow at this call.
const registeredHandoffs: Readonly<Record<string, readonly string[]>> = {
  "src/setup/dispatch.ts": [
    "goPlanOf:g.observeReadOnly",
    "installationReads:g.observeReadOnly",
    "reads:g.observeCaller",
  ],
  "src/applier/continue-rollback.ts": ["continueFailedRollback:execution.execute"],
  "src/applier/handler.ts": ["execute:execution.execute", "writeStack:write"],
  "src/console/authority/member-deployment.ts": ["read:cfn.describeStackInstance.bind"],
  "src/gate/head-wiring.ts": ["cfnIn:regional.set"],
  "src/install/handler.ts": ["productionDeps:callers.set"],
  "src/gate/stack-observation.ts": ["status:deps.statusOf"],
  "src/gate/window-close-authority.ts": [
    "changeSet:describeChangeSet.call", // read-only change-set lookup on the gate's own client
    "events:describeStackEvents.call", // read-only event pages on the gate's own client
  ],
  "src/install/uninstall-ports.ts": ["p:invokeRetire(step).then"],
  "src/launch/address.ts": ["chosen:zonesFor", "servingZone:zonesFor"],
  "src/setup/bootstrap/door.ts": [
    "bootstrapAws:collisionDelete.set",
    "bootstrapAws:proposalReaders.set",
    "deleteReceiptedChangeSet:collisionDelete.get",
    "reads:proposalReaders.get",
  ],
  "src/setup/bootstrap/index.ts": [
    "withEksFailureEvidence:operation",
    "attempt:freshRoleAdmission.run", // reviewed create proposal under the exact fresh admission fence
    "bootstrapStack:freshRoleAdmission.run", // acknowledged proposal execute under the same signed fence
  ],
  "src/setup/uninstall-entry.ts": ["ports:Promise.resolve", "regionalAdmins:Map", "regionalAws:regionalAdmins.set"],
};

// These internal aggregates cross a reviewed port boundary. Register the aggregate only, so this does not
// exempt calls, arbitrary exports, or other objects obtained from the port.
const registeredObjects: Readonly<Record<string, readonly string[]>> = {
  "src/console/authority/member-deployment.ts": ["read"], // exact member readback
  "src/gate/head-wiring.ts": ["defendReads"], // Defend estate reads
  "src/gate/retire/wiring.ts": ["read"], // regional reader selected by the scoped retirement port
  "src/install/handler.ts": ["ctx"], // checklist and estate reads
  "src/install/uninstall-ports.ts": ["readers"], // removal tag readback
  "src/install/window-journal-caller.ts": ["readSerialWindowEstate"], // only the versioned journal and physical-role reader
  "src/launch/handler.ts": ["ctx"], // launch checks
  "src/setup/bootstrap/base-update.ts": ["gateDeps"], // administrator gate preview and apply
  "src/setup/bootstrap/gate-code.ts": ["store"], // verified release reads
  "src/setup/bootstrap/release-proof.ts": ["writer"], // administrator release artifact custody
  "src/setup/dispatch.ts": ["ecs", "port", "reads", "uninstall"], // A02, approved walk and removal ports
  "src/setup/execute.ts": ["regional"], // scoped execution and recovery
  "src/setup/footprint.ts": ["readers"], // footprint tag readback
  "src/setup/signing-evidence.ts": ["writer"], // signing artifact custody
  "src/setup/uninstall-entry.ts": ["args"], // expired signed storage removal
  "src/setup/uninstall/edge-load-balancer.ts": ["session"], // removal update window
  "src/setup/uninstall/remove-stack.ts": ["retainCertificate"], // exact retained certificate check
  "src/setup/uninstall/stopped.ts": ["retainedInput"], // retained removal records
};

// Only these existing forwarding boundaries may pass an action parameter to an AWS caller.
const registeredRelays: Readonly<Record<string, readonly string[]>> = {
  "src/setup/preflight.ts": ["call"],
  "src/install/aws-call.ts": ["page"],
  "src/install/aws.ts": ["call", "inRegion"],
  "src/install/removal-evidence.ts": ["call"],
  "src/setup/org/door.ts": ["call"],
};

const mutationActions = new Set(
  Object.entries(CFN_RECONCILIATION).map(([name, row]) => ("action" in row ? row.action : name)),
);
const cfSdk = "@aws-sdk/client-cloudformation";

function inspectSenderSyntax(
  source: ts.SourceFile,
  operations: ReadonlySet<string>,
  add: (operation: string, node: ts.Node, wrapper?: string) => void,
) {
  const constants = new Map<string, Set<string>>();
  const declare = (node: ts.Node) => {
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer &&
      ts.isStringLiteralLike(node.initializer)
    ) {
      const value = constants.get(node.name.text) ?? new Set<string>();
      value.add(node.initializer.text);
      constants.set(node.name.text, value);
    }
    node.forEachChild(declare);
  };
  declare(source);
  const literal = (node: ts.Node | undefined): readonly string[] =>
    node && ts.isStringLiteralLike(node)
      ? [node.text]
      : node && ts.isIdentifier(node)
        ? [...(constants.get(node.text) ?? [])]
        : [];
  const reject = (node: ts.Node) => {
    const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
    throw new Error(`Unresolved CloudFormation sender at ${source.fileName}:${line + 1}`);
  };
  const visit = (node: ts.Node) => {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && literal(node.moduleSpecifier).includes(cfSdk))
      reject(node);
    if (
      ts.isNewExpression(node) &&
      /(?:CloudFormationClient|(?:ChangeSet|Stack|StackInstances)Command)$/.test(node.expression.getText(source))
    )
      reject(node);
    if (
      (ts.isImportSpecifier(node) || ts.isExportSpecifier(node)) &&
      node.propertyName &&
      (["CloudFormationClient", "cloudFormationClient"].includes(node.propertyName.text) ||
        wrapperActions.has(node.propertyName.text))
    )
      reject(node);
    if (ts.isCallExpression(node)) {
      const callee = node.expression;
      const [service, action] = node.arguments;
      if (
        (callee.kind === ts.SyntaxKind.ImportKeyword || (ts.isIdentifier(callee) && callee.text === "require")) &&
        literal(service).includes(cfSdk)
      )
        reject(node);
      if (action && literal(service).includes("cloudformation")) {
        const direct = ts.isPropertyAccessExpression(callee) && callee.name.text === "call";
        if (!direct && literal(action).some((word) => operations.has(word))) reject(node);
      }
      if (ts.isIdentifier(callee)) {
        const operation = wrapperActions.get(callee.text);
        if (operation) add(operation, node, callee.text);
      } else if (ts.isPropertyAccessExpression(callee) && callee.name.text === "deleteStack") {
        add("DeleteStack", node);
      }
      // SDK command values passed across any wrapper boundary must still be traceable to a registered sender.
      if (node.arguments.some((arg) => literal(arg).includes(cfSdk))) reject(node);
    }
    node.forEachChild(visit);
  };
  visit(source);
}

// Every fixture imports the client, so its parsed files are read once and shared by the fixture programs.
let clientProgram: ts.Program | undefined;
function fixtureProgram(file: string, text: string): ts.Program {
  clientProgram ??= senderProgram([CLIENT]);
  return senderProgram([file], new Map([[file, text]]), clientProgram);
}

function rejectProbe(name: string, body: string, lexical = false, line?: number) {
  const file = `tools/review-${name}.ts`;
  const text = [
    'import * as cloud from "../src/awslite/svc/cloudformation.js";',
    "declare const options: Parameters<typeof cloud.cloudFormationClient>[0];",
    "declare const action: keyof cloud.CloudFormationClient;",
    "declare function unregistered(value: unknown): void;",
    body,
  ].join("\n");
  const run = () => {
    if (lexical)
      inspectSenderSyntax(
        ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true),
        mutationActions,
        () => undefined,
      );
    const program = fixtureProgram(file, text);
    const diagnostics = inspectSenderTypes(program, [file], { mutationActions, clientMethods: new Map() });
    if (diagnostics.length)
      throw new Error(diagnostics.map(({ file, line, reason }) => `${file}:${line}: ${reason}`).join("\n"));
  };
  expect(run).toThrow(new RegExp(`review-${name}\\.ts:${line ?? "\\d+"}(?::|\\b)`));
}

it.each([
  [
    "direct-sdk",
    'import { CloudFormationClient, DeleteChangeSetCommand } from "@aws-sdk/client-cloudformation"; new CloudFormationClient({}).send(new DeleteChangeSetCommand({}));',
  ],
  [
    "generic-wrapper",
    'function relay(s, a) { return aws.call(s, a, {}); } relay("cloudformation", "DeleteChangeSet");',
  ],
  [
    "renamed-re-export",
    'export { DeleteChangeSetCommand as Drop } from "@aws-sdk/client-cloudformation"; import { Drop as Remove } from "./barrel.js"; cfn.send(new Remove({}));',
  ],
  [
    "dynamic-sdk",
    'const sdk = await import("@aws-sdk/client-cloudformation"); cfn.send(new sdk.DeleteChangeSetCommand({}));',
  ],
] as const)("rejects an unresolved CloudFormation sender through %s", (name, text) => {
  rejectProbe(name, text, true);
});

it.each([
  [
    "inferred-method-receiver",
    "const factory = { client: cloud.cloudFormationClient }; factory.client(options)[action]();",
  ],
  ["namespace-factory-transfer", "unregistered(cloud.cloudFormationClient(options));"],
  ["destructured-receiver", "const { client } = { client: cloud.cloudFormationClient(options) }; client[action]();"],
  ["async-return", "export async function escape() { return cloud.cloudFormationClient(options); }"],
  ["async-arrow-return", "export const escape = async () => cloud.cloudFormationClient(options);"],
  ["erased-receiver", 'declare const erased: any; erased.call("cloudformation", "DeleteChangeSet", {});'],
  ["stored-client", "declare const box: { value: unknown }; box.value = cloud.cloudFormationClient(options);"],
  [
    "captured-client",
    "const cfn = cloud.cloudFormationClient(options); export function escape() { return () => cfn.describeStacks(null, null); }",
  ],
  [
    "named-captured-client",
    "const cfn = cloud.cloudFormationClient(options); export function escape() { function later() { return cfn.describeStacks(null, null); } return later; }",
  ],
] as const)("fails closed on a typed source fixture %s", { timeout: 300_000 }, (name, body) => {
  rejectProbe(name, body);
});

it.each([
  ["exported-object", "export const holder = { client: cloud.cloudFormationClient(options) };"],
  [
    "returned-object",
    "const holder = { client: cloud.cloudFormationClient(options) };\nexport function escape() { return holder; }",
  ],
  ["spread-object", "const holder = { client: cloud.cloudFormationClient(options) };\nconst copy = { ...holder };"],
] as const)("identifies the first untracked object transfer in %s by file and line", (name, body) => {
  rejectProbe(name, body, false, 5);
});

it("resolves constant computed methods and follows a typed client to an analysed function", () => {
  const file = "tools/review-resolved-const.ts";
  const text = [
    'import * as cloud from "../src/awslite/svc/cloudformation.js";',
    "declare const options: Parameters<typeof cloud.cloudFormationClient>[0];",
    'const method = "deleteChangeSet";',
    "const factory = { client: cloud.cloudFormationClient };",
    'function checked(client: cloud.CloudFormationClient) { return client.describeStacks("wardensec-base", null); }',
    "checked(factory.client(options));",
    'factory.client(options)[method]("arn");',
  ].join("\n");
  const program = fixtureProgram(file, text);
  const senders: string[] = [];
  const unresolved = inspectSenderTypes(
    program,
    [file],
    {
      mutationActions,
      clientMethods: awsliteTable([sourceFile(CLIENT)], () => "cloudformation").table,
    },
    (operation) => {
      if (!readOperation.test(operation)) senders.push(operation);
    },
  );
  expect(unresolved).toEqual([]);
  expect(senders).toEqual(["DeleteChangeSet"]);
});

it("holds the production CloudFormation sender inventory to the reconciliation table", { timeout: 300_000 }, () => {
  const typedActions = awsliteTable([sourceFile(CLIENT)], () => "cloudformation").table;
  const sent = new Set<string>();
  const sites: string[] = [];
  const occurrences = new Set<string>();
  const found: {
    site: string;
    at: string;
    nodeKey: string;
    reconciled: boolean;
  }[] = [];
  const add = (operation: string, node: ts.Node, wrapper?: string) => {
    if (readOperation.test(operation)) return;
    const nodeKey = `${node.getSourceFile().fileName}:${node.getStart()}:${operation}:${wrapper ?? ""}`;
    if (occurrences.has(nodeKey)) return;
    occurrences.add(nodeKey);
    sent.add(operation);
    const delegate = wrapper ? ` via ${wrapper}` : "";
    const file = relative(process.cwd(), node.getSourceFile().fileName);
    const site = `${file}:${operationOwner(node)}${delegate} ${operation}`;
    sites.push(site);
    const line = node.getSourceFile().getLineAndCharacterOfPosition(node.getStart()).line + 1;
    // Compute routing reconciliation before releasing this chunk's Program so no AST or symbol graph is retained.
    found.push({
      site,
      at: `${file}:${line}`,
      nodeKey,
      reconciled: wrapper !== undefined || isRoutedCallReconciled(node),
    });
  };
  const paths = productionSources();
  const syntaxActions = new Set(
    Object.entries(CFN_RECONCILIATION).flatMap(([name, row]) => [
      name,
      "action" in row ? row.action : name,
      name[0]?.toLowerCase() + name.slice(1),
    ]),
  );
  // Walk the real program in bounded chunks so one TypeChecker does not accumulate every source file in heap.
  // Each chunk's program covers all production paths as analysed targets, over the source files the first one parsed.
  const chunkSize = 550;
  const unresolved: SenderDiagnostic[] = [];
  let previous: ts.Program | undefined;
  for (let start = 0; start < paths.length; start += chunkSize) {
    const chunk = paths.slice(start, start + chunkSize);
    const program: ts.Program = senderProgram(paths, undefined, previous);
    previous = program;
    for (const file of chunk) {
      if (file === resolve(CLIENT)) continue;
      const source = program.getSourceFile(file);
      if (!source) throw new Error(`Missing CloudFormation inventory source ${file}`);
      inspectSenderSyntax(source, syntaxActions, add);
      const rawClients = new Map<ts.Node | undefined, Set<string>>();
      const calls: ts.CallExpression[] = [];
      const visit = (node: ts.Node): void => {
        if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
          if (/^queryClient\([\s\S]*clientOptions\(\s*"cloudformation"/.test(node.initializer.getText(source))) {
            const owner = owningFunction(node);
            const names = rawClients.get(owner) ?? new Set<string>();
            names.add(node.name.text);
            rawClients.set(owner, names);
          }
        }
        if (ts.isCallExpression(node)) calls.push(node);
        if (ts.isPropertyAccessExpression(node)) {
          const actions = typedActions.get(`CloudFormationClient.${node.name.text}`);
          for (const action of actions ?? []) add(action.slice("cloudformation:".length), node);
        }
        ts.forEachChild(node, visit);
      };
      visit(source);
      for (const call of calls) {
        const callee = call.expression;
        if (!ts.isPropertyAccessExpression(callee) || callee.name.text !== "call") continue;
        const [first, second] = call.arguments;
        const service = first && ts.isStringLiteral(first) ? first.text : undefined;
        let operation: ts.Expression | undefined;
        if (service === "cloudformation") operation = second;
        if (ts.isIdentifier(callee.expression)) {
          const name = callee.expression.text;
          for (let owner = owningFunction(call); owner !== undefined; owner = owningFunction(owner)) {
            if (rawClients.get(owner)?.has(name)) {
              operation = first;
              break;
            }
          }
        }
        if (
          operation === undefined &&
          ts.isCallExpression(callee.expression) &&
          /^queryClient\([\s\S]*clientOptions\(\s*"cloudformation"/.test(callee.expression.getText(source))
        ) {
          if (!first) throw new Error(`Unread CloudFormation action in ${file}`);
          operation = first;
        }
        if (operation) {
          if (!ts.isStringLiteral(operation)) throw new Error(`Unread CloudFormation action in ${file}`);
          add(operation.text, call);
        }
      }
    }
    // Walk the real program as well as the literal SDK and shell net. Merge equivalent source occurrences.
    unresolved.push(
      ...inspectSenderTypes(
        program,
        paths,
        {
          mutationActions,
          clientMethods: typedActions,
          wrappers: registeredScopes,
          objects: registeredObjects,
          handoffs: registeredHandoffs,
          relays: registeredRelays,
          inspectPaths: chunk,
        },
        add,
      ),
    );
  }
  expect(unresolved.map(({ file, line, reason }) => `${file}:${line}: ${reason}`)).toEqual([]);

  const launcher = "launcher/enroll-member-defend.sh";
  const shell = readFileSync(launcher, "utf8");
  for (const line of shell.split("\n")) {
    if (line.trimStart().startsWith("#")) continue;
    const command = /(?:hub|member) cloudformation (\S+)/.exec(line)?.[1];
    if (!command || command === "wait" || /^(?:describe|get|list)-/.test(command)) continue;
    if (command === "delete-stack") sites.push(`${launcher}:delete-stack DeleteStack`);
    else if (command === "deploy") sites.push(`${launcher}:deploy Deploy`);
    else if (
      command === '"$operation"' &&
      JSON.stringify([...shell.matchAll(/^\s*operation=(\S+)\s*$/gm)].map((match) => match[1])) ===
        JSON.stringify(["create-stack-instances"])
    ) {
      sites.push(`${launcher}:operation CreateStackInstances`);
    } else throw new Error(`Unresolved CloudFormation operation ${command} in ${launcher}`);
  }

  const listed = new Set(
    Object.entries(CFN_RECONCILIATION).flatMap(([name, row]) =>
      row.sender === "production" ? ["action" in row ? row.action : name] : [],
    ),
  );
  expect([...sent].sort()).toEqual([...listed].sort());
  // Every sender is routed through the reconciliation contract or excluded with its owner and reason:
  // an unlisted sender fails here naming its file and line, a listed sender missing from the tree is stale,
  // and no site key may be both routed and excluded.
  const excludedNames = new Set<string>(excludedSites.map(([site]) => site));
  expect(routedSites.filter((site) => excludedNames.has(site))).toEqual([]);
  const accounted = [...routedSites, ...excludedSites.map(([site]) => site)];
  const remaining = [...accounted];
  const unlisted: string[] = [];
  for (const { site, at } of found) {
    const atIndex = remaining.indexOf(site);
    if (atIndex === -1) unlisted.push(`${at} ${site}`);
    else remaining.splice(atIndex, 1);
  }
  for (const site of sites) {
    if (found.some((f) => f.site === site)) continue;
    const atIndex = remaining.indexOf(site);
    if (atIndex === -1) unlisted.push(site);
    else remaining.splice(atIndex, 1);
  }
  expect(unlisted).toEqual([]);
  expect(remaining).toEqual([]);
  // Every routed call node sits inside a reconciliation wrapper (direct AST ancestor or approved adapter)
  // or an enclosing function that invokes a readback primitive via an actual CallExpression (never comments
  // or loose text); inOperationWindow requires a statically known retain-until-settled cleanup mode.
  const unrouted = found
    .filter(({ site }) => (routedSites as readonly string[]).includes(site))
    .filter(({ reconciled }) => !reconciled)
    .map(({ site, at, nodeKey }) => `${at} ${site} (${nodeKey})`);
  expect(unrouted).toEqual([]);
  // Every routed file has a forced-lost-reply test: a test that references its module and holds a lost reply.
  const lostReply = /CFN_OUTCOME_UNKNOWN|reply was lost|lost reply|reply lost/;
  const lostReplyTests: { test: string; text: string }[] = [];
  for (const name of readdirSync("src", { recursive: true, encoding: "utf8" })) {
    if (!name.endsWith(".test.ts")) continue;
    const text = readFileSync(`src/${name}`, "utf8");
    if (lostReply.test(text)) lostReplyTests.push({ test: `src/${name}`, text });
  }
  const untested = [...new Set(routedSites.map((site) => site.split(":")[0] as string))].filter((file) => {
    const base = (file.split("/").at(-1) as string).replace(/\.ts$/, "");
    const dir = file.split("/").slice(0, -1).join("/");
    return !lostReplyTests.some(({ test, text }) => {
      const sibling =
        test.split("/").slice(0, -1).join("/") === dir &&
        test
          .split("/")
          .at(-1)
          ?.replace(/\.test\.ts$/, "")
          .split("-")[0] === base.split("-")[0];
      return text.includes(`${base}.js`) || sibling;
    });
  });
  expect(untested).toEqual([]);
  // No routed sender ends unknown for want of a reader: the unread outcome exists only as its definition.
  const unread = productionSources().filter(
    (file) =>
      !file.endsWith("src/install/cfn-guarded-send.ts") &&
      readFileSync(file, "utf8").includes("unreadCloudFormationOutcome"),
  );
  expect(unread.map((file) => relative(process.cwd(), file))).toEqual([]);
  for (const [, owner, reason] of excludedSites) {
    expect(owner).not.toBe("");
    expect(reason).not.toBe("");
  }
});

const DIRECT_RECONCILIATION_WRAPPERS = new Set([
  "guardedCloudFormationSend",
  "guardedBootstrapExecute",
  "startObservedStackOperation",
  "recordedBootstrapProposal",
  "createPreparedChangeSet",
  "executeApprovedChangeSet",
  "configurationWrite",
  "reconcileVacantChangeSet",
  "vacantChangeSetWriter",
  "operate",
]);

const READBACK_PRIMITIVE_CALLEES = new Set([
  "reconcileRecordedCloudFormationRequest",
  "readCloudFormationOutcome",
  "bootstrapRecoveryAlreadySent",
  "executeRecordedRollback",
  "reconcileVacantChangeSet",
  "vacantChangeSetWriter",
  "claimMutation",
  "claimProposal",
]);

function calleeName(call: ts.CallExpression): string {
  if (ts.isIdentifier(call.expression)) return call.expression.text;
  if (ts.isPropertyAccessExpression(call.expression)) return call.expression.name.text;
  return "";
}

function functionBodyOf(node: ts.Node): ts.ConciseBody | undefined {
  if (
    ts.isFunctionDeclaration(node) ||
    ts.isFunctionExpression(node) ||
    ts.isArrowFunction(node) ||
    ts.isMethodDeclaration(node)
  ) {
    return node.body;
  }
  return undefined;
}

function collectLocalCallables(scope: ts.Node): Map<string, ts.Node> {
  const map = new Map<string, ts.Node>();
  const add = (container: ts.Node) => {
    const body = functionBodyOf(container);
    const statements =
      ts.isBlock(container) || ts.isSourceFile(container)
        ? container.statements
        : body !== undefined && ts.isBlock(body)
          ? body.statements
          : undefined;
    if (!statements) return;
    for (const stmt of statements) {
      if (ts.isFunctionDeclaration(stmt) && stmt.name !== undefined && stmt.body !== undefined) {
        if (!map.has(stmt.name.text)) map.set(stmt.name.text, stmt.body);
      } else if (ts.isVariableStatement(stmt)) {
        for (const decl of stmt.declarationList.declarations) {
          const initBody = decl.initializer !== undefined ? functionBodyOf(decl.initializer) : undefined;
          if (ts.isIdentifier(decl.name) && initBody !== undefined) {
            if (!map.has(decl.name.text)) map.set(decl.name.text, initBody);
          }
        }
      }
    }
  };
  for (let cur: ts.Node | undefined = scope; cur !== undefined; cur = cur.parent) {
    add(cur);
  }
  return map;
}

function directCallees(root: ts.Node): Set<string> {
  const names = new Set<string>();
  const walk = (n: ts.Node): void => {
    if (n !== root && ts.isFunctionLike(n)) return;
    if (ts.isCallExpression(n)) {
      const name = calleeName(n);
      if (name !== "") names.add(name);
    }
    ts.forEachChild(n, walk);
  };
  walk(root);
  return names;
}

function reachesReadbackFromNode(root: ts.Node): boolean {
  const seen = new Set<ts.Node>();
  const queue: { readonly node: ts.Node; readonly scope: ts.Node }[] = [{ node: root, scope: root }];
  while (queue.length > 0) {
    const item = queue.shift() as { readonly node: ts.Node; readonly scope: ts.Node };
    const locals = collectLocalCallables(item.scope);
    for (const name of directCallees(item.node)) {
      if (READBACK_PRIMITIVE_CALLEES.has(name)) return true;
      const body = locals.get(name);
      if (body === undefined || seen.has(body)) continue;
      seen.add(body);
      queue.push({ node: body, scope: body });
    }
  }
  return false;
}

function isUnconditionalRecoveryCall(expr: ts.Expression): boolean {
  const unwrapped = ts.isParenthesizedExpression(expr)
    ? expr.expression
    : ts.isAwaitExpression(expr)
      ? expr.expression
      : expr;
  if (ts.isParenthesizedExpression(unwrapped) || ts.isAwaitExpression(unwrapped)) {
    return isUnconditionalRecoveryCall(unwrapped);
  }
  return ts.isCallExpression(unwrapped) && calleeName(unwrapped) === "bootstrapRecoveryAlreadySent";
}

function alwaysExits(stmt: ts.Statement): boolean {
  if (ts.isReturnStatement(stmt) || ts.isThrowStatement(stmt)) return true;
  if (ts.isBlock(stmt) && stmt.statements.length > 0) {
    const last = stmt.statements.at(-1);
    return last !== undefined && alwaysExits(last);
  }
  return false;
}

function isVerifyCleanupRecoveryCallback(callbackNode: ts.Node, sendNode: ts.Node): boolean {
  const body = functionBodyOf(callbackNode);
  if (body === undefined || !ts.isBlock(body)) return false;
  // Walk strictly along enclosing blocks from sendNode up to callbackNode.body and require an
  // unconditional `if (await bootstrapRecoveryAlreadySent(...)) return|throw` preceding sibling statement.
  let child: ts.Node = sendNode;
  for (let cur: ts.Node | undefined = sendNode.parent; cur !== undefined; cur = cur.parent) {
    if (ts.isBlock(cur)) {
      for (const stmt of cur.statements) {
        if (stmt === child) break;
        if (ts.isIfStatement(stmt) && isUnconditionalRecoveryCall(stmt.expression) && alwaysExits(stmt.thenStatement)) {
          return true;
        }
      }
    }
    if (cur === body) break;
    child = cur;
  }
  return false;
}

function isReconcilingWrapperCall(call: ts.CallExpression, sendNode: ts.Node, callbackNode?: ts.Node): boolean {
  const callee = calleeName(call);
  if (DIRECT_RECONCILIATION_WRAPPERS.has(callee)) return true;
  if (callee !== "inOperationWindow") return false;
  const cleanup = call.arguments[5];
  const isVerifyCleanup = cleanup !== undefined && ts.isStringLiteralLike(cleanup) && cleanup.text === "verify-cleanup";
  const cleanupSafe =
    cleanup === undefined ||
    (ts.isIdentifier(cleanup) && cleanup.text === "undefined") ||
    (ts.isStringLiteralLike(cleanup) && cleanup.text === "retain-until-settled");
  if (isVerifyCleanup) {
    const cb = callbackNode ?? call.arguments[2];
    return cb !== undefined && isVerifyCleanupRecoveryCallback(cb, sendNode);
  }
  if (!cleanupSafe) return false;
  const recovery = call.arguments[6];
  if (recovery === undefined || (ts.isIdentifier(recovery) && recovery.text === "undefined")) return true;
  if (!ts.isObjectLiteralExpression(recovery)) return false;
  for (const prop of recovery.properties) {
    if (!ts.isPropertyAssignment(prop)) return false;
    const key = ts.isIdentifier(prop.name)
      ? prop.name.text
      : ts.isStringLiteralLike(prop.name)
        ? prop.name.text
        : undefined;
    if (key === undefined) return false;
    if (key === "reconcile" && prop.initializer.kind !== ts.SyntaxKind.TrueKeyword) return false;
  }
  return true;
}

function hasCallTo(root: ts.Node, targets: ReadonlySet<string>, skipUnrelatedDecls?: ReadonlySet<ts.Node>): boolean {
  let found = false;
  const walk = (n: ts.Node): void => {
    if (found) return;
    if (n !== root && ts.isFunctionDeclaration(n) && !skipUnrelatedDecls?.has(n)) return;
    if (ts.isCallExpression(n) && targets.has(calleeName(n))) {
      found = true;
      return;
    }
    ts.forEachChild(n, walk);
  };
  walk(root);
  return found;
}

function isRoutedCallReconciled(node: ts.Node): boolean {
  const ancestors = new Set<ts.Node>();
  let localCallbackName: string | undefined;
  let localCallbackFn: ts.Node | undefined;
  let callbackScope: ts.Node | undefined;
  let localFactoryName: string | undefined;
  let factoryScope: ts.Node | undefined;
  for (let current: ts.Node | undefined = node.parent; current !== undefined; current = current.parent) {
    ancestors.add(current);
    if (ts.isCallExpression(current) && isReconcilingWrapperCall(current, node)) return true;
    // The vacant-proposal reconciliation writer itself records before send and delegates replay to its reconcile hook.
    if (ts.isFunctionDeclaration(current) && current.name?.text === "vacantChangeSetWriter") return true;
    // A send inside try { ... } catch { ... } is reconciled only if its own catch clause invokes a readback
    // primitive directly or via a local recovery helper resolved in the catch clause's own lexical scope.
    if (
      ts.isTryStatement(current) &&
      current.catchClause !== undefined &&
      ancestors.has(current.tryBlock) &&
      reachesReadbackFromNode(current.catchClause)
    ) {
      return true;
    }
    if (
      localCallbackName === undefined &&
      ts.isVariableDeclaration(current) &&
      ts.isIdentifier(current.name) &&
      current.initializer !== undefined &&
      ts.isFunctionLike(current.initializer)
    ) {
      localCallbackName = current.name.text;
      localCallbackFn = current.initializer;
      callbackScope = owningFunction(current);
    }
    if (
      localFactoryName === undefined &&
      ts.isFunctionDeclaration(current) &&
      current.name !== undefined &&
      owningFunction(current) !== undefined
    ) {
      localFactoryName = current.name.text;
      factoryScope = owningFunction(current);
    }
  }
  if (localCallbackName !== undefined && callbackScope !== undefined) {
    let handedToWrapper = false;
    const walkCallback = (n: ts.Node): void => {
      if (handedToWrapper) return;
      if (
        ts.isCallExpression(n) &&
        isReconcilingWrapperCall(n, node, localCallbackFn) &&
        n.arguments.some((arg) => ts.isIdentifier(arg) && arg.text === localCallbackName)
      ) {
        handedToWrapper = true;
        return;
      }
      ts.forEachChild(n, walkCallback);
    };
    walkCallback(callbackScope);
    if (handedToWrapper) return true;
  }
  if (localFactoryName !== undefined && factoryScope !== undefined) {
    // A local factory (such as resendSavedProposal) is reconciled only if every call to it in the enclosing scope
    // is passed as an argument to a local helper that invokes a readback primitive via CallExpression.
    const localHelpers = new Map<string, ts.FunctionDeclaration>();
    const factoryCalls: ts.CallExpression[] = [];
    const scan = (n: ts.Node): void => {
      if (ts.isFunctionDeclaration(n) && n.name !== undefined) localHelpers.set(n.name.text, n);
      if (ts.isCallExpression(n) && calleeName(n) === localFactoryName) factoryCalls.push(n);
      ts.forEachChild(n, scan);
    };
    scan(factoryScope);
    if (
      factoryCalls.length > 0 &&
      factoryCalls.every((call) => {
        const outer = call.parent;
        if (!ts.isCallExpression(outer)) return false;
        const helper = localHelpers.get(calleeName(outer));
        return helper !== undefined && hasCallTo(helper, READBACK_PRIMITIVE_CALLEES);
      })
    ) {
      return true;
    }
  }
  return false;
}

it("rejects comment-only readback text and unresolved inOperationWindow cleanup modes in AST routing checks", () => {
  const findExecute = (code: string): ts.Node => {
    const sf = ts.createSourceFile("fixture.ts", code, ts.ScriptTarget.Latest, true);
    let target: ts.Node | undefined;
    const visit = (n: ts.Node) => {
      if (ts.isCallExpression(n) && calleeName(n) === "executeChangeSet") target = n;
      ts.forEachChild(n, visit);
    };
    visit(sf);
    if (target === undefined) throw new Error("missing executeChangeSet");
    return target;
  };
  expect(
    isRoutedCallReconciled(
      findExecute(`function f() { /* readCloudFormationOutcome */ cfn.executeChangeSet("a", "b"); }`),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f() { function unrelated() { readCloudFormationOutcome(); } cfn.executeChangeSet("a", "b"); }`,
      ),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f(mode: string) { inOperationWindow(w, r, () => cfn.executeChangeSet("a", "b"), wait, sleep, mode); }`,
      ),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f() { inOperationWindow(w, r, () => cfn.executeChangeSet("a", "b"), wait, sleep, "close-on-exit"); }`,
      ),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(`function f() { readCloudFormationOutcome(); cfn.executeChangeSet("a", "b"); }`),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(`function f() { const unused = () => readCloudFormationOutcome(); cfn.executeChangeSet("a", "b"); }`),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f(key: string) { inOperationWindow(w, r, () => cfn.executeChangeSet("a", "b"), wait, sleep, "retain-until-settled", { [key]: false }); }`,
      ),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f() { inOperationWindow(w, r, () => cfn.executeChangeSet("a", "b"), wait, sleep, "verify-cleanup"); }`,
      ),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f(cond: boolean) { inOperationWindow(w, r, async () => { if (cond) { await bootstrapRecoveryAlreadySent(); } else { cfn.executeChangeSet("a", "b"); } }, wait, sleep, "verify-cleanup"); }`,
      ),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f() { const helper = () => {}; try { const helper = () => readCloudFormationOutcome(); cfn.executeChangeSet("a", "b"); } catch { helper(); } }`,
      ),
    ),
  ).toBe(false);
  expect(
    isRoutedCallReconciled(
      findExecute(
        `function f() { inOperationWindow(w, r, () => cfn.executeChangeSet("a", "b"), wait, sleep, "retain-until-settled"); }`,
      ),
    ),
  ).toBe(true);
  expect(
    isRoutedCallReconciled(
      findExecute(`function f() { guardedCloudFormationSend({ send: () => cfn.executeChangeSet("a", "b") }); }`),
    ),
  ).toBe(true);
});

const dormantGateModule = resolve("src/gate/recover/aws.ts");

function importsDormantGateModule(path: string, text: string): boolean {
  // An escape or a line continuation can spell the module name without its plain text, so a backslash needs the parser.
  if (!text.includes("\\") && !/aws\.[jt]s/.test(text)) return false;
  const source = ts.createSourceFile(path, text, ts.ScriptTarget.Latest, true);
  return source.statements.some((statement) => {
    if (!ts.isImportDeclaration(statement) && !ts.isExportDeclaration(statement)) return false;
    const specifier = statement.moduleSpecifier;
    if (!specifier || !ts.isStringLiteral(specifier) || !specifier.text.startsWith(".")) return false;
    return resolve(path, "..", specifier.text.replace(/\.js$/, ".ts")) === dormantGateModule;
  });
}

it("holds the absence of a production gate caller for failed-create deletion", () => {
  const callers = productionSources().filter((path) => importsDormantGateModule(path, readFileSync(path, "utf8")));
  expect(callers).toEqual([]);
});

it.each([
  ["a plain import", 'import "./recover/aws.js";', true],
  ["a source extension", 'import "./recover/aws.ts";', true],
  ["a unicode escape", String.raw`import "./recover/\u0061ws.js";`, true],
  ["a code point escape", String.raw`import "./recover/\u{61}ws.js";`, true],
  ["a hex escape in a re-export", String.raw`export { recoverCfn } from "./recover/aw\x73.js";`, true],
  ["an escaped type import", String.raw`import type { Recovery } from "./recover/\u0061ws.js";`, true],
  ["an escaped dot", String.raw`import "./recover/aws\x2ejs";`, true],
  ["a line continuation", 'import "./recover/aw\\\ns.js";', true],
  ["an escaped import of another module", String.raw`import "./recover/\u0061wt.js";`, false],
  ["another module of the same name", 'import "./other/aws.js";', false],
])("reads %s as the dormant gate module only when it names it", (_, text, expected) => {
  expect(importsDormantGateModule(resolve("src/gate/caller.ts"), text)).toBe(expected);
});
