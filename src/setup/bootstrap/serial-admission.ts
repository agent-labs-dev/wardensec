import { WINDOW_CLOSURE_SETTLEMENT_MS, WindowJournalHold, WindowSettling } from "../../install/deploy-window.js";
import {
  type SerialEstate,
  serialEstateDigest,
  serialRoleArn,
  serialRoleIntent,
} from "../../install/serial-window-authority.js";
import { type SerialHead, serialJournalIdle, type serialWindowJournal } from "../../install/window-journal.js";

interface ApprovedAdmission {
  readonly run: string;
  readonly owner: string;
  readonly plan: string;
  readonly bucket: string;
  readonly principal: string;
  readonly roleArn: string;
  readonly stack: string;
}

/** The signed request creates the protected store before any path can create or use the v2 role. */
export async function admitFreshSerialRole(deps: {
  readonly scope: SerialEstate;
  readonly journal: ReturnType<typeof serialWindowJournal>;
  readonly verifyApproval: () => Promise<ApprovedAdmission>;
  readonly establishStore: (approval: ApprovedAdmission) => Promise<{ bucket: string; versioned: boolean }>;
  readonly establishRole: (
    initialVersion: string,
    check: () => Promise<void>,
  ) => Promise<{
    stack: string;
    roleArn: string;
    initialVersion: string;
  }>;
  readonly readPhysicalRole: () => Promise<string>;
}): Promise<SerialHead> {
  const { scope, journal } = deps;
  const bucket = `wardensec-release-${scope.account}-${scope.install}`;
  const stack = "wardensec-base";
  const roleArn = serialRoleArn(scope.account, scope.partition);
  const approved = await deps.verifyApproval();
  if (
    approved.bucket !== bucket ||
    approved.roleArn !== roleArn ||
    approved.stack !== stack ||
    !approved.principal.startsWith(`arn:${scope.partition}:iam::${scope.account}:`)
  )
    throw new WindowJournalHold("The approved fresh deployment does not bind the release bucket and deploy role.");
  const store = await deps.establishStore(approved);
  if (store.bucket !== bucket || !store.versioned)
    throw new WindowJournalHold("The protected versioned release bucket did not read back.");
  const binding = {
    owner: approved.owner,
    run: approved.run,
    plan: approved.plan,
    scope: serialEstateDigest(scope),
    role: serialRoleIntent(scope),
  };
  const held = await journal.read();
  let reserved: SerialHead;
  let version: string;
  if (held) {
    if (
      held.state.phase !== "admitted" ||
      held.state.role !== binding.role ||
      held.state.scope !== binding.scope ||
      held.state.run !== binding.run ||
      held.state.plan !== binding.plan ||
      held.state.baseUpdate
    )
      throw new WindowJournalHold("Another approved installation holds the deploy role's admission.");
    version = held.state.initialVersion ?? held.version;
    const first = await journal.readVersion(version);
    if (
      !first ||
      first.state.previous !== null ||
      first.state.plan !== binding.plan ||
      first.state.role !== binding.role
    )
      throw new WindowJournalHold("The original deploy role admission could not be verified.");
    const time = journal.clock(await journal.current(held));
    const settles = held.modified + WINDOW_CLOSURE_SETTLEMENT_MS + 1000;
    if (time.lower < settles) throw new WindowSettling(settles);
    reserved = await journal.replace(held, { ...held.state, owner: approved.owner, initialVersion: version });
  } else {
    reserved = await journal.admit(binding);
    version = reserved.version;
  }
  const check = async () => {
    await journal.current(reserved);
    const live = await deps.verifyApproval();
    if (Object.entries(approved).some(([key, value]) => live[key as keyof ApprovedAdmission] !== value))
      throw new WindowJournalHold("The approved fresh deploy role changed before the stack operation.");
  };
  await check();
  const role = await deps.establishRole(version, check);
  if (role.stack !== stack || role.roleArn !== roleArn || role.initialVersion !== version)
    throw new WindowJournalHold("The base did not read back the exact role and initial journal version.");
  const physical = await deps.readPhysicalRole();
  const confirmed = await journal.current(reserved);
  if (!serialJournalIdle(confirmed.state) || physical === confirmed.state.role)
    throw new WindowJournalHold("The new role's physical identity did not read back.");
  await check();
  return journal.replace(confirmed, { ...confirmed.state, initialVersion: version, role: physical });
}
