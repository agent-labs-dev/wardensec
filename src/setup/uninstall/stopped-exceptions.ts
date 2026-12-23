import { AwsCallError, type AwsCaller, isThrottleCode } from "../../install/aws-call.js";
import { APPLIER_STACK } from "../../install/contract.js";
import { FENCE_POLICY_KIND } from "../../install/fence-policy.js";
import { deployRoleArn } from "../../install/removal-evidence.js";
import type { RemovalScope, RemovalTargets } from "../../install/removal-target.js";
import { removalArn, removalOwned, removalRegion } from "../../install/removal-target.js";
import { codeOf } from "../../install/retained.js";
import { removalResources } from "../../install/stack-removal.js";
import { sha256Hex } from "../../model/primitives.js";
import type { Described } from "../a02.js";
import { RUNTIME_SOURCE_RECEIPT } from "../gate-receipts.js";
import type { verifyJournal } from "../journal.js";
import type { JournalParameter } from "../plan.js";
import { type Kept, namesOf, type Read, type Removable, type StoppedDeps } from "./kept.js";
import { type LeftInPlace, nameProof, stoppedApproval } from "./local-approval.js";
import { type NameRow, nameAccepted, nameIdentity, retryRemovalIo } from "./names.js";
import { removalApplierProposals } from "./remove-stack.js";
import { targetsJournal } from "./targets.js";

export function transientReviewRead(error: unknown): boolean {
  return (
    error instanceof AwsCallError &&
    (isThrottleCode(error.code) ||
      error.httpStatus === 429 ||
      (error.httpStatus !== null && error.httpStatus >= 500) ||
      /timeout|timedout|connectionreset/i.test(error.code))
  );
}

export async function emptyReview(
  sleep: StoppedDeps["sleep"],
  caller: AwsCaller | null,
  id: string,
  scope: RemovalScope,
  label: string,
): Promise<string | null> {
  if (!caller) return `${label}: its Regional caller is unavailable`;
  try {
    const members = await retryRemovalIo(
      sleep,
      () => removalResources(caller, scope, id, { singleAttempt: true }),
      transientReviewRead,
    );
    return members.StackResourceSummaries?.length === 0 ? null : `${label}: the review record contains resources`;
  } catch (error) {
    const reason = error instanceof AwsCallError ? codeOf(error) : "incomplete listing";
    const attempts = transientReviewRead(error) ? " after five attempts" : "";
    return `${label}: its resource list could not be read${attempts} (cloudformation:ListStackResources answered ${reason})`;
  }
}

function leftResource(
  resource: { readonly stack: string; readonly kind: string; readonly name: string },
  logical: string,
  stackId: string | undefined,
  scope: RemovalScope,
): Extract<LeftInPlace, { category: "resource" }> {
  return {
    category: "resource",
    stack: resource.stack,
    stackId: removalArn(stackId, resource.stack, scope) ? stackId : undefined,
    logical: /^[A-Za-z][A-Za-z0-9]{0,254}$/.test(logical) ? logical : "(logical ID withheld)",
    kind: /^(?:[A-Za-z0-9]{1,80}::){2}[A-Za-z0-9]{1,80}$/.test(resource.kind) ? resource.kind : "type withheld",
    id: /^[A-Za-z0-9/][A-Za-z0-9._:/@+=|_-]{0,252}$/.test(resource.name) ? resource.name : "(physical ID withheld)",
  };
}

export function journalRows(
  read: Read,
  scope: RemovalScope,
  approvedNames: readonly string[] | undefined,
  stackId: (name: string) => string | undefined,
) {
  const unrecordable = new Set<string>();
  const legacyUnrecordable = new Set<string>();
  const blocked = new Set<string>();
  const left: LeftInPlace[] = [];
  const rows: NameRow[] = [];
  const kept: Kept[] = [];
  const removable: Removable[] = [];
  for (const { row, resource } of namesOf(read)) {
    const logical =
      resource.logical ?? ("reason" in resource && resource.reason === "access_logs" ? "EdgeLogBucket" : "");
    const id = stackId(resource.stack);
    const sourced = id && logical ? { ...row, source: { stackId: id, logical } } : row;
    const candidate =
      approvedNames?.includes(nameProof(row)) && !approvedNames.includes(nameProof(sourced)) ? row : sourced;
    if (nameAccepted(candidate, { ...scope, stopped: true })) {
      if (approvedNames && !approvedNames.includes(nameProof(candidate)) && row.kind === FENCE_POLICY_KIND) continue;
      if (approvedNames && !approvedNames.includes(nameProof(candidate)))
        left.push({ ...leftResource(resource, logical, id, scope), reason: "not-listed" });
      rows.push(candidate);
      if ("reason" in resource) kept.push({ ...resource, source: candidate.source });
      else removable.push({ ...resource, source: candidate.source });
      continue;
    }
    left.push(leftResource(resource, logical, id, scope));
    blocked.add(JSON.stringify([resource.stack, logical]));
    unrecordable.add(nameIdentity(sourced));
    legacyUnrecordable.add(nameIdentity(row));
  }
  return { rows, blocked, unrecordable, legacyUnrecordable, kept, removable, left };
}

export function leftInPlaceReport(names: StoppedDeps["names"]) {
  const entries = new Map<string, LeftInPlace>();
  const late = new Set<string>();
  const key = (row: LeftInPlace) =>
    JSON.stringify([
      row.category,
      row.stack,
      row.id,
      "stackId" in row ? row.stackId : undefined,
      "logical" in row ? row.logical : "",
      "kind" in row ? row.kind : "",
    ]);
  const remember = (row: LeftInPlace) => entries.set(key(row), row);
  return {
    entries,
    remember,
    restore(first: readonly LeftInPlace[], later: readonly LeftInPlace[]) {
      for (const row of first) remember(row);
      for (const row of later) {
        remember(row);
        late.add(key(row));
      }
    },
    lines(scope: RemovalScope, rows = [...entries.values()]) {
      return rows.map(
        (row) =>
          `  ${leftInPlaceLine(row, scope)}${late.has(key(row)) ? " (found after approval, left in place)" : ""}`,
      );
    },
    recordLate(
      scope: RemovalScope,
      targets: RemovalTargets,
      known: readonly LeftInPlace[],
      rows = [...entries.values()],
    ) {
      const recorded = new Set(known.map(key));
      const fresh = rows.filter((row) => !recorded.has(key(row)) && !late.has(key(row)));
      if (!names || fresh.length === 0) return;
      stoppedApproval(names.files, names.dir, scope, targets).appendLeft(fresh);
      for (const row of fresh) late.add(key(row));
    },
  };
}

export function leftInPlaceLine(row: LeftInPlace, scope: RemovalScope): string {
  const region = removalRegion(row.stack, scope.region);
  const stack = region === scope.region ? row.stack : `${row.stack} (in ${region})`;
  if (row.category === "stack") {
    const command =
      !row.reason && removalArn(row.id, row.stack, scope)
        ? ` After verifying ownership, run \`aws cloudformation delete-stack --stack-name ${row.id} --region ${region}\`.`
        : "";
    return `${stack} (AWS::CloudFormation::Stack) ${row.id} - ${row.reason ?? "not proven to be this install's"}.${command}`;
  }
  const query = `accountid:${scope.account} region:${region} ${row.id.startsWith("arn:") ? `id:${row.id}` : `"${row.id}"`}`;
  const inspect =
    row.id === "(physical ID withheld)"
      ? ""
      : ` Inspect it in a Resource Explorer view with \`aws resource-explorer-2 search --region ${region} --query-string '${query}'\`.`;
  return `${stack} ${row.logical} (${row.kind}) ${row.id} - ${row.reason === "not-listed" ? "this resource was absent from the original approval" : "the journal does not support this identity"}. Account ${scope.account}, Region ${region}.${inspect}`;
}

export function reviewRecords(
  d: StoppedDeps,
  scope: RemovalScope | null,
  creationJournal: ReturnType<typeof verifyJournal> | null,
) {
  let savedShells: ReadonlySet<string> = new Set();
  if (scope && d.names) {
    try {
      const savedTargets = targetsJournal(d.names.files, d.names.dir, scope, "stopped").read();
      const saved = savedTargets && stoppedApproval(d.names.files, d.names.dir, scope, savedTargets).read();
      if (saved && savedTargets) {
        savedShells = new Set(
          Object.values(savedTargets).filter(
            (id): id is string =>
              id !== null &&
              saved.identities.some(([key, value]) => key === `review-shell:${id}` && value === scope.install),
          ),
        );
      }
    } catch {
      // The later approval check reports unread local evidence before any write.
    }
  }
  return async (
    name: string,
    row: Described,
    scope: RemovalScope,
    label: string,
    aws: AwsCaller | null,
  ): Promise<{ state: "owned" | "foreign"; id: string } | { state: "skip" } | { state: "fault"; detail: string }> => {
    const id = row.StackId;
    if (id && savedShells.has(id) && ["DELETE_FAILED", "DELETE_IN_PROGRESS"].includes(row.StackStatus ?? "")) {
      return { state: "owned", id };
    }
    if (row.StackStatus !== "REVIEW_IN_PROGRESS") return { state: "skip" };
    const ownership = `${label}: its empty stack record ownership could not be verified`;
    if (!removalArn(id, name, scope)) return { state: "fault", detail: ownership };
    const tags = (row.Tags ?? []).filter(({ Key }) => Key === "wardensec:install").map(({ Value }) => Value ?? "");
    const parameters = (row.Parameters ?? [])
      .filter(({ ParameterKey }) => ParameterKey === "InstallId")
      .map(({ ParameterValue }) => ParameterValue ?? "");
    // The plan a submit names is the one approved: `planned` before go binds runtime values, or go's runtime-source
    // receipt of the bound plan, whose InstallId is journaled as its digest.
    const ownInstall = (value: JournalParameter | undefined) =>
      value === scope.install || (typeof value === "object" && value.sha256 === sha256Hex(scope.install));
    const submitted =
      creationJournal?.ok &&
      creationJournal.lines.some(
        (line, index) =>
          line.account === scope.account &&
          line.event === "submitted" &&
          line.status === "CREATE" &&
          line.stack_id === id &&
          !!line.plan_sha256 &&
          !!line.client_token &&
          line.change_set_id?.startsWith(
            `arn:${scope.partition}:cloudformation:${id.split(":")[3]}:${scope.account}:changeSet/`,
          ) &&
          creationJournal.lines
            .slice(0, index)
            .some(
              (plan) =>
                plan.account === scope.account &&
                plan.act_id === line.act_id &&
                plan.plan_sha256 === line.plan_sha256 &&
                ((plan.event === "planned" && plan.parameters?.InstallId === scope.install) ||
                  (plan.event === "approved" &&
                    plan.status === RUNTIME_SOURCE_RECEIPT &&
                    ownInstall(plan.parameters?.InstallId))),
            ),
      );
    const fault = await emptyReview(d.sleep, aws, id, scope, label);
    if (fault !== null) return { state: "fault", detail: fault };
    const bare = tags.length === 0 && parameters.length === 0;
    let owned =
      removalOwned(scope, parameters, tags, row.RoleARN) ||
      (bare && submitted && (row.RoleARN === undefined || row.RoleARN === deployRoleArn(scope)));
    // A02's stop after it made the applier's create change set leaves this record under the administrator's own
    // session, with no tag or parameter of its own and no line in the install journal: its change sets name the install.
    if (!owned && bare && name === APPLIER_STACK && row.RoleARN === undefined && aws) {
      try {
        const read = await retryRemovalIo(d.sleep, () => removalApplierProposals(aws, id), transientReviewRead);
        // Every proposal it holds names this install; or none is left, and the saved approval already proved this
        // very record (its ARN is unique) before a removal that stopped after deleting them.
        owned =
          read.state === "proved" ? read.install === scope.install : read.state === "empty" && savedShells.has(id);
      } catch (error) {
        const answered =
          error instanceof AwsCallError
            ? `cloudformation:${error.action} answered ${codeOf(error)}`
            : "incomplete listing";
        return { state: "fault", detail: `${label}: its change sets could not be read (${answered})` };
      }
    }
    return { state: owned ? "owned" : "foreign", id };
  };
}

export function recordDiscoveredResources(
  d: Pick<StoppedDeps, "print">,
  left: ReturnType<typeof leftInPlaceReport>,
  discovered: ReturnType<typeof journalRows>["left"],
  scope: RemovalScope,
  targets: RemovalTargets | null,
  previous: { leftInPlace?: readonly LeftInPlace[] } | null,
) {
  for (const row of discovered) left.remember(row);
  if (!targets || !previous || discovered.length === 0) return null;
  try {
    left.recordLate(scope, targets, previous.leftInPlace ?? [], discovered);
    d.print(["Left in place", ...left.lines(scope, discovered)]);
    return null;
  } catch {
    return "the retained-resource exceptions could not be recorded";
  }
}

export function stoppedStackLabels(region: string) {
  // Stacks outside the install's Region (the global watchers and regional audit stacks) name which Region they sit in.
  const named = (stack: string): string => {
    const where = removalRegion(stack, region);
    return where !== region ? `${stack} (in ${where})` : stack;
  };
  const stuck = (stacks: readonly string[]): string[] => {
    const cross = stacks.some((s) => removalRegion(s, region) !== region);
    return [
      `The administrator must verify the first-signature status and the stack identities before continuing. Stacks requiring review${cross ? ` (install Region ${region})` : ` in ${region}`}: ${stacks.map(named).join(", ")}. Run warden uninstall from the original approval machine after verifying them.`,
    ];
  };
  return { named, stuck };
}
