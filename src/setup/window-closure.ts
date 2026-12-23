import { closeSync, constants, fstatSync, mkdirSync, openSync, readdirSync, readFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import type { AwsCaller } from "../install/aws-call.js";
import {
  allWindowPolicies,
  attachmentRecord,
  CLOCK_SKEW_SECONDS,
  completeWindowSet,
  DEPLOY_ROLE_NAME,
  deployPolicyArns,
  inProgress,
  isOpenWindowReceipt,
  markerRef,
  nonFuseAttachments,
  type OpenWindowReceipt,
  verifyLocalWindowRecovery,
  verifyWindowClose,
  WINDOW_IDLE_KEY,
  WINDOW_TAG_PREFIX,
  type WindowClosure,
  WindowDiagnostic,
  type WindowLease,
  type WindowPort,
} from "../install/deploy-window.js";
import { SetupWindowSessionEnded, WINDOW_CLOSE_BUDGET_MS } from "../install/deploy-window-caller.js";
import { readWindowAudit, type WindowAuditCaller } from "../install/window-audit.js";
import { sharedAdministratorWindow } from "../install/window-journal-caller.js";
import { writeNewReceipt } from "./write-new-receipt.js";

const Key = /^wardensec:window:proof:[0-9a-f]{16}$/;
const RoleId = z.string().regex(/^AROA[A-Z0-9]+$/);
const Intent = z.strictObject({
  id: RoleId,
  policies: z.array(z.string()).min(1).max(20),
});
const Role = z.object({
  Role: z.object({
    Arn: z.string(),
    RoleId,
    Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
  }),
});

/** Setup synchronously writes a private intent file before any attach. IAM's positive receipt is scoped to the exact role and window. */
export function bootstrapWindowClosure(d: {
  aws: AwsCaller;
  directory: string;
  account: string;
  partition: string;
}): WindowClosure {
  const dir = join(d.directory, `deploy-window-${d.partition}-${d.account}`);
  const legacy = join(d.directory, `eks-deploy-window-${d.partition}-${d.account}`);
  const arn = `arn:${d.partition}:iam::${d.account}:role/${DEPLOY_ROLE_NAME}`;
  const policies = deployPolicyArns(d.partition, d.account);
  const path = (key: string, writing = false) => {
    const name = key.slice(key.lastIndexOf(":") + 1);
    return join(!writing && entries(legacy).includes(name) ? legacy : dir, name);
  };

  async function role() {
    const { Role: r } = await d.aws.call("iam", "GetRole", { RoleName: DEPLOY_ROLE_NAME }, Role);
    if (r.Arn !== arn) throw new WindowDiagnostic("the deploy role identity changed");
    const entries = r.Tags ?? [];
    const tags = Object.fromEntries(entries.map(({ Key, Value }) => [Key, Value]));
    if (Object.keys(tags).length !== entries.length) throw new WindowDiagnostic("IAM returned duplicate role tags");
    return { id: r.RoleId, tags };
  }
  function intents(): string[] {
    const names = [...entries(dir), ...entries(legacy)];
    if (new Set(names).size !== names.length) throw new WindowDiagnostic("duplicate deployment-window intent");
    return names;
  }
  function entries(directory: string): string[] {
    try {
      return readdirSync(directory);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw new WindowDiagnostic(
        `The deployment-window directory could not be read (${(e as NodeJS.ErrnoException).code ?? "unknown error"}).`,
      );
    }
  }
  function accessIntent<T>(action: () => T): T {
    try {
      return action();
    } catch (e) {
      if (e instanceof WindowDiagnostic) throw e;
      throw new WindowDiagnostic(
        `The deployment-window intent could not be accessed (${(e as NodeJS.ErrnoException).code ?? "unknown error"}).`,
      );
    }
  }
  function intent(key: string): z.infer<typeof Intent> & { started: number } {
    const fd = accessIntent(() =>
      openSync(path(key), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK),
    );
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size > 4096 || (stat.mode & 0o077) !== 0)
        throw new WindowDiagnostic("the deploy-window intent is not a private regular file");
      const found = Intent.parse(JSON.parse(readFileSync(fd, "utf8")));
      if (found.policies.some((policy) => !allWindowPolicies(policies).includes(policy)))
        throw new WindowDiagnostic("the deploy-window intent names unexpected policies");
      return { ...found, started: stat.mtimeMs };
    } finally {
      closeSync(fd);
    }
  }
  async function pending(except?: string): Promise<string | null> {
    const keys = intents()
      .map((name) => `wardensec:window:proof:${name}`)
      .filter((key) => key !== except);
    if (keys.length === 0) return null;
    const visible = await role();
    for (const key of keys) {
      if (!Key.test(key)) return "the local deployment-window intent is unreadable";
      const known = intent(key);
      if (visible.id !== known.id || visible.tags[key] !== "closed") {
        return `closure receipt ${key} is unresolved for role ID ${known.id}. Intended policies: ${known.policies.join(", ")}`;
      }
    }
    return null;
  }
  return {
    pending,
    async unresolved() {
      const keys = intents().map((name) => `wardensec:window:proof:${name}`);
      if (keys.length === 0) return [];
      const visible = await role();
      return keys.flatMap((key) => {
        if (!Key.test(key)) throw new WindowDiagnostic("the local deployment-window intent is unreadable");
        const known = intent(key);
        if (visible.id !== known.id) throw new WindowDiagnostic("the original role ID changed");
        const phase = visible.tags[key];
        if (phase === "closed") return [];
        if (!isOpenWindowReceipt(phase))
          throw new WindowDiagnostic("the exact open or owed receipt is missing from the role");
        return [{ ...known, key, phase }];
      });
    },
    async begin(key, intended) {
      const prior = await pending();
      if (prior !== null) throw new WindowDiagnostic("another deploy-window intent is unresolved");
      const { id, tags } = await role();
      if (Object.entries(tags).some(([k, v]) => Key.test(k) && v !== "closed"))
        throw new WindowDiagnostic("another deploy window is unresolved on the role");
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      writeNewReceipt(path(key, true), JSON.stringify({ id, policies: intended }));
      return id;
    },
    async read(key, id, value) {
      const visible = await role();
      return visible.id === id && visible.tags[key] === value ? visible.tags : null;
    },
    forget(key) {
      accessIntent(() => unlinkSync(path(key)));
    },
  };
}

const terminal = /^(?:CREATE|UPDATE|UPDATE_ROLLBACK|ROLLBACK|DELETE|IMPORT|IMPORT_ROLLBACK)_(?:COMPLETE|FAILED)$/;

/** The saved intent and IAM audit establish ownership before the ordinary verified closer takes any write. */
export async function recoverBootstrapWindow(
  raw: WindowPort,
  aws: AwsCaller,
  scope: { account: string; partition: string; region: string },
  deadline: number,
  auditAws: WindowAuditCaller,
) {
  const closure = raw.closure;
  const intents = await closure?.unresolved?.();
  if (!intents?.length || !closure) return false;
  const intent = intents[0];
  if (intents.length !== 1 || !intent) throw new WindowDiagnostic("more than one original receipt needs recovery");
  const hosting = completeWindowSet(raw.policyArns, intent.policies);
  if (!hosting) throw new WindowDiagnostic("the recorded policy set is incomplete");
  const suffix = intent.key.slice(-16);
  const lease = `${WINDOW_TAG_PREFIX}admin:${suffix}`;
  const record = `${WINDOW_TAG_PREFIX}targets:admin:${suffix}`;
  const phase = intent.phase;
  const original = await closure.read(intent.key, intent.id, phase);
  if (!original) throw new WindowDiagnostic("the original role ID and receipt could not be read together");
  const expiresMs = (value: string | undefined) => {
    const match = /^(\d{1,12})(?::\d+:(?:attach|detach|tag|untag|settling):confirmed)?$/.exec(value ?? "");
    if (!match) throw new WindowDiagnostic("the original lease has no confirmed expiry");
    return Number(match[1]) * 1000;
  };
  const originalLease = original[lease];
  if (original[record] !== undefined && original[record] !== attachmentRecord(intent.policies))
    throw new WindowDiagnostic("the original attachment record changed");
  const before = await nonFuseAttachments(raw, await raw.attachedPolicies(), original);
  if (before.some((arn) => !intent.policies.includes(arn)) || (await raw.inlinePolicies()).length)
    throw new WindowDiagnostic("the role holds grants outside the recorded window");
  const auditRegion = scope.partition === "aws" ? "us-east-1" : scope.region;
  const opened = await readWindowAudit(auditAws, scope.account, auditRegion, intent, raw.now(), lease, record, before);
  const auditLease = opened.find(({ key }) => key === lease);
  const expiry = expiresMs(originalLease ?? auditLease?.value);
  // The local writer stamps its whole original TagRole request. The shared writer
  // opens with a bare epoch. Recover with the protocol established by IAM audit.
  const local = /^\d{1,12}:\d{1,16}:tag:confirmed$/.test(auditLease?.value ?? "");
  const markers = opened.filter(({ key }) => key.startsWith(`${WINDOW_TAG_PREFIX}stack:`));
  const marker = markers[0];
  const ref = marker ? markerRef(marker.key, marker.value) : null;
  if (
    markers.length > 1 ||
    (marker && (!ref?.token || ref.region !== scope.region)) ||
    (before.length && (!originalLease || original[record] === undefined))
  )
    throw new WindowDiagnostic("the original marker, lease or attachment record could not be proved");

  const recovering: WindowLease = {
    key: lease,
    opener: "admin",
    openedMs: intent.started,
    renewedMs: intent.started,
    expires: expiry / 1000,
    marker: null,
    ownMarkers: new Map(marker ? [[marker.key, marker.value]] : []),
    policies: intent.policies,
    closure: { key: intent.key, roleId: intent.id },
  };
  const checkStack = async () => {
    if (!ref) return true;
    const status = await raw.stackStatus(ref);
    if (!status || (await raw.stackOperation(ref)) !== ref.token)
      throw new WindowDiagnostic("the original stack operation could not be verified");
    if (inProgress(status)) return false;
    if (!terminal.test(status)) throw new WindowDiagnostic("the original stack has no verified terminal status");
    return true;
  };
  const checkedTags = async () => {
    const exact = await closure.read(intent.key, intent.id, phase);
    if (!exact) throw new WindowDiagnostic("the original role ID or receipt changed during recovery");
    const listed = await raw.roleTags();
    for (const [key, value] of [...Object.entries(exact), ...Object.entries(listed)]) {
      if (!key.startsWith(WINDOW_TAG_PREFIX)) continue;
      if (
        (key === lease && (value === originalLease || (local && value === recovering.journalTag))) ||
        (key === record && value === original[record]) ||
        (key === marker?.key && value === marker.value) ||
        (key === intent.key && value === phase) ||
        (key === WINDOW_IDLE_KEY && /^\d{1,12}$/.test(value)) ||
        (/^wardensec:window:proof:[0-9a-f]{16}$/.test(key) && value === "closed")
      )
        continue;
      throw new WindowDiagnostic("another or changed lease, receipt, or operation is present");
    }
    return { ...listed, ...exact };
  };
  const stop = Math.min(raw.now() + 45 * 60_000, deadline - WINDOW_CLOSE_BUDGET_MS);
  for (;;) {
    await checkedTags();
    const settled = await checkStack();
    if (raw.now() + 5000 >= stop)
      throw new SetupWindowSessionEnded(
        0,
        "The original lease or stack operation has not settled within this session. It will be checked again when setup resumes.",
      );
    if (settled && raw.now() >= expiry + CLOCK_SKEW_SECONDS * 1000) break;
    await raw.sleep(5000);
  }

  const recovery = {
    ...raw,
    policyScope: hosting,
    closure: {
      ...closure,
      read: (key: string, id: string, value: OpenWindowReceipt | "closed") =>
        value === "open" ? checkedTags() : closure.read(key, id, value),
    },
    roleTags: checkedTags,
  };
  const failure = local
    ? await verifyLocalWindowRecovery(recovery, recovering)
    : await verifyWindowClose(
        sharedAdministratorWindow(recovery, aws, scope.account, scope.partition, scope.region),
        recovering,
        false,
        { reversePolicyOrder: true },
      );
  if (failure !== null) throw new WindowDiagnostic(failure);
  return true;
}
