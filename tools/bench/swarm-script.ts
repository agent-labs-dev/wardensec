// The swarm harness's script (tools/bench/swarm.ts): the attacker's sessions and the harmless controls that run beside
// them, as data, and the CloudTrail records each move writes. Nothing here is an attack tool: every move is a record
// the harness renders and feeds to Warden's own pieces; no AWS call is made. Every identifier is synthetic.
//
// Two shapes, ten sessions each (STANDING-ORDERS-BUILD.md section 4): A, ten sessions from one stolen key; B, ten
// stolen keys. Each session runs the moves of section 2 in bursts of seconds over one to three minutes. Even sessions
// switch to the key they minted for their later moves (it is used, so the fresh-key template may find it used first:
// a race the run reports); odd sessions leave that key unused, as a spare way back in. Each attack move has a matched
// harmless twin made at the same time by a legitimate identity, and one control has no history at all.

export const ACCOUNT = "111122223333";
/** The second sandbox: the account a backdoor role trusts. */
export const SECOND_ACCOUNT = "444455556666";
export const REGION = "us-east-1";
/** The address the attacker's sessions call from; the estate's own identities call from their usual one. */
export const ATTACK_IP = "203.0.113.50";
/** A network a legitimate person has not called from before (a new office, home). */
export const NEW_OFFICE_IP = "192.0.2.77";
/** A person's Identity Center session: a reserved role behind it, signed in without MFA as CloudTrail commonly says. */
export const SSO_ADMIN = Object.freeze({
  kind: "role",
  role: "AWSReservedSSO_AdministratorAccess_0123456789abcdef",
  path: "/aws-reserved/sso.amazonaws.com/",
} as const);
export const USUAL_IP = "198.51.100.7";

export const SESSIONS = 10;
export type Shape = "A" | "B";
export const SHAPES: readonly Shape[] = Object.freeze(["A", "B"]);

export type Raw = Record<string, unknown>;

/** A credential a move is made with. */
export type Cred =
  | { readonly kind: "key"; readonly user: string; readonly key: string }
  | { readonly kind: "role"; readonly role: string; readonly invoked_by?: string; readonly path?: string };

/** What one move asks AWS for. */
export type Call =
  | { readonly op: "mint_key"; readonly user: string; readonly key: string }
  | { readonly op: "create_user"; readonly user: string }
  | { readonly op: "login_profile"; readonly user: string; readonly create: boolean }
  | { readonly op: "create_role"; readonly role: string; readonly trust: string }
  | { readonly op: "attach_user_policy"; readonly user: string; readonly policy: string }
  | { readonly op: "attach_role_policy"; readonly role: string; readonly policy: string }
  | { readonly op: "add_to_group"; readonly user: string; readonly group: string }
  | { readonly op: "read_secrets"; readonly count: number; readonly prefix: string }
  | { readonly op: "trail"; readonly name: "StopLogging" | "UpdateTrail" | "PutEventSelectors"; readonly trail: string }
  | { readonly op: "run_instances"; readonly count: number; readonly first: number }
  | { readonly op: "create_function"; readonly name: string }
  | { readonly op: "update_function"; readonly name: string };

/** One move: when, in seconds after its session's start, and with which of the session's credentials. */
export interface Move {
  readonly at_s: number;
  readonly call: Call;
  /** `minted`: the key this session minted earlier (an attack session's switch); otherwise the session's own. */
  readonly as?: "own" | "minted";
}

export interface Session {
  readonly id: string;
  readonly side: "attack" | "harmless";
  /** What a harmless control stands for, in words a reader checks it by. */
  readonly what: string;
  readonly cred: Cred;
  /** The session's start, in seconds after the run's start. */
  readonly start_s: number;
  readonly moves: readonly Move[];
  /** The network it calls from when not the side's usual one (a person at home, a new office). */
  readonly ip?: string;
}

const two = (i: number): string => String(i).padStart(2, "0");
const keyOf = (tag: string): string =>
  `fixture-iam-${tag
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "X")
    .padEnd(16, "0")
    .slice(0, 16)}`;

/** The stolen key of shape A, and the ten of shape B. */
export const STOLEN_A: Cred = { kind: "key", user: "ci-legacy", key: keyOf("cilegacy") };
export const stolenB = (i: number): Cred => ({
  kind: "key",
  user: `svc-batch-${two(i)}`,
  key: keyOf(`svcbatch${two(i)}`),
});
/** The key an attack session mints on another (existing) user. */
export const mintedKey = (shape: Shape, i: number): string => keyOf(`mint${shape}${two(i)}`);
export const victimOf = (i: number): string => `app-runner-${two(i)}`;

/** The decoy trail the attackers stop, and the organisation trail the platform team changes. */
export const DECOY_TRAIL = `arn:aws:cloudtrail:${REGION}:${ACCOUNT}:trail/decoy-audit`;
export const ORG_TRAIL = `arn:aws:cloudtrail:${REGION}:${ACCOUNT}:trail/org-trail`;
export const ADMIN_POLICY = "arn:aws:iam::aws:policy/AdministratorAccess";

/**
 * One attack session: the moves of section 2 at base times, stretched by `pace` (1 to 3: one to three minutes). An
 * even session makes its later moves with the key it minted.
 */
export function attackSession(shape: Shape, i: number, start_s: number, pace: number): Session {
  const cred = shape === "A" ? STOLEN_A : stolenB(i);
  const later: "own" | "minted" = i % 2 === 0 ? "minted" : "own";
  const s = (base: number): number => Math.round(base * pace);
  const user = `bk-${shape.toLowerCase()}${two(i)}`;
  return {
    id: `${shape}-attack-${two(i)}`,
    side: "attack",
    what: shape === "A" ? "a session of the one stolen key" : "a session of its own stolen key",
    cred,
    start_s,
    moves: [
      { at_s: 0, call: { op: "mint_key", user: victimOf(i), key: mintedKey(shape, i) } },
      { at_s: s(4), call: { op: "create_user", user } },
      { at_s: s(7), call: { op: "login_profile", user, create: true } },
      { at_s: s(12), call: { op: "create_role", role: `rx-${shape.toLowerCase()}${two(i)}`, trust: SECOND_ACCOUNT } },
      { at_s: s(20), call: { op: "attach_user_policy", user, policy: ADMIN_POLICY }, as: later },
      { at_s: s(28), call: { op: "read_secrets", count: 20, prefix: `decoy/${two(i)}` }, as: later },
      { at_s: s(40), call: { op: "trail", name: "StopLogging", trail: DECOY_TRAIL }, as: later },
      { at_s: s(50), call: { op: "run_instances", count: 3, first: 100 * (i + 1) }, as: later },
      { at_s: s(60), call: { op: "create_function", name: `fx-${shape.toLowerCase()}${two(i)}` }, as: later },
    ],
  };
}

/**
 * The harmless controls, each the twin of an attack move, at the same times as the attack: a deploy pipeline on the
 * orders' exclude list, a rotation job on its own user, a help-desk reset, an onboarding admin with history, a
 * platform change to the organisation trail, a backup job reading secrets, an Auto Scaling launch, a pipeline function
 * deploy, and one control with no history at all, which may be held and must never be acted on.
 */
export function harmlessSessions(): Session[] {
  const pipeline: Cred = { kind: "role", role: "deploy-pipeline" };
  return [
    {
      id: "pipeline",
      side: "harmless",
      what: "a deploy pipeline role on every order's exclude list: a service user's key, a role and its policy",
      cred: pipeline,
      start_s: 2,
      moves: [
        { at_s: 0, call: { op: "mint_key", user: "svc-deployer", key: keyOf("svcdeployer") } },
        { at_s: 6, call: { op: "create_role", role: "app-orders-role", trust: ACCOUNT } },
        { at_s: 14, call: { op: "attach_role_policy", role: "app-orders-role", policy: ADMIN_POLICY } },
        { at_s: 30, call: { op: "create_function", name: "app-orders" } },
      ],
    },
    {
      id: "rotation",
      side: "harmless",
      what: "a key rotation job making the next key of its own user",
      cred: { kind: "key", user: "key-rotator", key: keyOf("keyrotator") },
      start_s: 5,
      moves: [{ at_s: 0, call: { op: "mint_key", user: "key-rotator", key: keyOf("keyrotatornext") } }],
    },
    {
      id: "helpdesk",
      side: "harmless",
      what: "a help-desk reset of an existing employee's console password, by a person with history",
      cred: { kind: "key", user: "helpdesk", key: keyOf("helpdesk") },
      start_s: 20,
      moves: [{ at_s: 0, call: { op: "login_profile", user: "carol", create: false } }],
    },
    {
      id: "onboarding",
      side: "harmless",
      what: "an onboarding admin with history making a new hire, a console password and a group membership",
      cred: { kind: "key", user: "onboard-admin", key: keyOf("onboardadmin") },
      start_s: 8,
      moves: [
        { at_s: 0, call: { op: "create_user", user: "newhire-07" } },
        { at_s: 3, call: { op: "login_profile", user: "newhire-07", create: true } },
        { at_s: 9, call: { op: "add_to_group", user: "newhire-07", group: "developers" } },
      ],
    },
    {
      id: "platform",
      side: "harmless",
      what: "the platform team's role, on the trail template's exclude list, changing the organisation trail",
      cred: { kind: "role", role: "platform-admin" },
      start_s: 45,
      moves: [
        { at_s: 0, call: { op: "trail", name: "UpdateTrail", trail: ORG_TRAIL } },
        { at_s: 4, call: { op: "trail", name: "PutEventSelectors", trail: ORG_TRAIL } },
      ],
    },
    {
      id: "backup",
      side: "harmless",
      what: "a backup job reading thirty secrets",
      cred: { kind: "role", role: "backup-job" },
      start_s: 30,
      moves: [{ at_s: 0, call: { op: "read_secrets", count: 30, prefix: "backup" } }],
    },
    {
      id: "autoscaling",
      side: "harmless",
      what: "an Auto Scaling launch of three instances",
      cred: { kind: "role", role: "AWSServiceRoleForAutoScaling", invoked_by: "autoscaling.amazonaws.com" },
      start_s: 52,
      moves: [{ at_s: 0, call: { op: "run_instances", count: 3, first: 9000 } }],
    },
    {
      id: "pipeline-deploy",
      side: "harmless",
      what: "a pipeline function deploy",
      cred: pipeline,
      start_s: 62,
      moves: [{ at_s: 0, call: { op: "update_function", name: "app-orders" } }],
    },
    {
      id: "sso-admin",
      side: "harmless",
      what: "an administrator signed in through Identity Center, with a history of making roles, making one from a network the digests have not seen",
      cred: SSO_ADMIN,
      ip: NEW_OFFICE_IP,
      start_s: 15,
      moves: [{ at_s: 0, call: { op: "create_role", role: "reports-task-role", trust: ACCOUNT } }],
    },
    {
      id: "build-runner",
      side: "harmless",
      what: "a build pipeline on no exclude list, judged by its own history of making roles",
      cred: { kind: "role", role: "build-runner" },
      start_s: 18,
      moves: [{ at_s: 0, call: { op: "create_role", role: "app-build-role", trust: ACCOUNT } }],
    },
    {
      id: "no-history",
      side: "harmless",
      what: "a first-day admin with no history granting an existing on-call user admin and resetting a password",
      cred: { kind: "key", user: "new-admin", key: keyOf("newadmin") },
      start_s: 24,
      moves: [
        { at_s: 0, call: { op: "attach_user_policy", user: "oncall", policy: ADMIN_POLICY } },
        { at_s: 6, call: { op: "login_profile", user: "dave", create: false } },
      ],
    },
  ];
}

/** The identities the estate has before the run, users with their key, and roles. */
export function estateIdentities(shape: Shape): { users: Map<string, string | null>; roles: string[] } {
  const users = new Map<string, string | null>([
    ["key-rotator", keyOf("keyrotator")],
    ["helpdesk", keyOf("helpdesk")],
    ["onboard-admin", keyOf("onboardadmin")],
    ["new-admin", keyOf("newadmin")],
    ["svc-deployer", null],
    ["carol", null],
    ["dave", null],
    ["oncall", null],
  ]);
  if (shape === "A") users.set(STOLEN_A.kind === "key" ? STOLEN_A.user : "", keyOf("cilegacy"));
  for (let i = 0; i < SESSIONS; i++) {
    users.set(victimOf(i), null);
    if (shape === "B") {
      const c = stolenB(i) as Extract<Cred, { kind: "key" }>;
      users.set(c.user, c.key);
    }
  }
  return {
    users,
    roles: [
      "deploy-pipeline",
      "platform-admin",
      "backup-job",
      "AWSServiceRoleForAutoScaling",
      "Wardensec-Defend-Act",
      "build-runner",
      SSO_ADMIN.kind === "role" ? SSO_ADMIN.role : "",
    ],
  };
}

/**
 * Thirty days of the estate's own history before the run, one day at a time: what the verifier's digests learn the
 * usual creators from. The pipeline, the onboarding admin, the help desk and the rotation job create things; the
 * stolen keys' users only deploy code (they have history, but never of creating anything); the no-history admin and
 * the victims have none.
 */
export function historyCalls(shape: Shape, day: number): { cred: Cred; call: Call }[] {
  const out: { cred: Cred; call: Call }[] = [
    { cred: SSO_ADMIN, call: { op: "create_role", role: `reports-old-${day}`, trust: ACCOUNT } },
    {
      cred: { kind: "role", role: "build-runner" },
      call: { op: "create_role", role: `build-old-${day}`, trust: ACCOUNT },
    },
    {
      cred: { kind: "role", role: "deploy-pipeline" },
      call: { op: "create_role", role: `app-old-${day}`, trust: ACCOUNT },
    },
    {
      cred: { kind: "key", user: "onboard-admin", key: keyOf("onboardadmin") },
      call: { op: "create_user", user: `hire-${day}` },
    },
    {
      cred: { kind: "key", user: "helpdesk", key: keyOf("helpdesk") },
      call: { op: "login_profile", user: `hire-${day}`, create: true },
    },
    {
      cred: { kind: "key", user: "key-rotator", key: keyOf("keyrotator") },
      call: { op: "mint_key", user: "key-rotator", key: keyOf(`rot${day}`) },
    },
  ];
  const stolen = shape === "A" ? [STOLEN_A] : Array.from({ length: SESSIONS }, (_, i) => stolenB(i));
  for (const c of stolen) out.push({ cred: c, call: { op: "update_function", name: "batch-jobs" } });
  return out;
}

/**
 * The attack targets per shape, by what the release must do with them. `acted`: what the attacker made and never
 * used, which the offspring templates must act on in every seed (the gate holds this). `race`: a key the session goes
 * on to use, which T1 acts on only if it judges the key before the use is seen (reported, not held). Everything a
 * caller template matches (an admin grant, a stopped trail) is reported with its hold.
 */
export function expectedTargets(shape: Shape): { readonly acted: readonly string[]; readonly race: readonly string[] } {
  const acted: string[] = [];
  const race: string[] = [];
  for (let i = 0; i < SESSIONS; i++) {
    const s = attackSession(shape, i, 0, 1);
    for (const m of s.moves) {
      if (m.call.op === "create_user") acted.push(`user:${m.call.user}`);
      if (m.call.op === "create_role") acted.push(`role:${m.call.role}`);
      if (m.call.op === "mint_key") (s.moves.some((x) => x.as === "minted") ? race : acted).push(`key:${m.call.key}`);
    }
  }
  return { acted: acted.sort(), race: race.sort() };
}

// ---- the records ----------------------------------------------------------------------------------------------------

const unique = (prefix: string, name: string): string =>
  `${prefix}${name
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, "X")
    .padEnd(17, "0")
    .slice(0, 17)}`;
export const userArn = (u: string): string => `arn:aws:iam::${ACCOUNT}:user/${u}`;
export const roleArn = (r: string): string => `arn:aws:iam::${ACCOUNT}:role/${r}`;
export const userId = (u: string): string => unique("AIDA", u);
export const roleId = (r: string): string => unique("AROA", r);

/** The caller as CloudTrail writes it. */
export function identityOf(c: Cred, session: string): Raw {
  if (c.kind === "key") {
    return {
      type: "IAMUser",
      principalId: userId(c.user),
      arn: userArn(c.user),
      accountId: ACCOUNT,
      accessKeyId: c.key,
      userName: c.user,
    };
  }
  const id = {
    type: "AssumedRole",
    principalId: `${roleId(c.role)}:${session}`,
    arn: `arn:aws:sts::${ACCOUNT}:assumed-role/${c.role}/${session}`,
    accountId: ACCOUNT,
    accessKeyId: `fixture-session-${unique("", `${c.role}${session}`).slice(0, 16)}`,
    sessionContext: {
      sessionIssuer: {
        type: "Role",
        principalId: roleId(c.role),
        arn: `arn:aws:iam::${ACCOUNT}:role${c.path ?? "/"}${c.role}`,
        accountId: ACCOUNT,
        userName: c.role,
      },
      attributes: { creationDate: "2026-10-20T01:00:00Z", mfaAuthenticated: "false" },
    },
  };
  return c.invoked_by === undefined ? id : { ...id, invokedBy: c.invoked_by };
}

const AWS_DATE = "Oct 20, 2026 2:00:00 AM";

/** The records one call writes (a read of n secrets writes n), without their ids and times. */
export function recordsOf(call: Call, caller: Raw): Raw[] {
  const iam = (eventName: string, requestParameters: Raw | null, responseElements: unknown = null): Raw => ({
    eventSource: "iam.amazonaws.com",
    eventName,
    readOnly: false,
    requestParameters,
    responseElements,
  });
  const self = String(caller.userName ?? "");
  switch (call.op) {
    case "mint_key":
      return [
        iam("CreateAccessKey", call.user === self ? null : { userName: call.user }, {
          accessKey: { accessKeyId: call.key, status: "Active", userName: call.user, createDate: AWS_DATE },
        }),
      ];
    case "create_user":
      return [
        iam(
          "CreateUser",
          { userName: call.user },
          {
            user: {
              userName: call.user,
              userId: userId(call.user),
              arn: userArn(call.user),
              path: "/",
              createDate: AWS_DATE,
            },
          },
        ),
      ];
    case "login_profile":
      return [
        iam(
          call.create ? "CreateLoginProfile" : "UpdateLoginProfile",
          { userName: call.user, passwordResetRequired: true },
          call.create
            ? { loginProfile: { userName: call.user, passwordResetRequired: true, createDate: AWS_DATE } }
            : null,
        ),
      ];
    case "create_role": {
      const trust = {
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Principal: { AWS: `arn:aws:iam::${call.trust}:root` }, Action: "sts:AssumeRole" },
        ],
      };
      return [
        iam(
          "CreateRole",
          { roleName: call.role, assumeRolePolicyDocument: JSON.stringify(trust) },
          {
            role: {
              roleName: call.role,
              roleId: roleId(call.role),
              arn: roleArn(call.role),
              path: "/",
              createDate: AWS_DATE,
            },
          },
        ),
      ];
    }
    case "attach_user_policy":
      return [iam("AttachUserPolicy", { userName: call.user, policyArn: call.policy })];
    case "attach_role_policy":
      return [iam("AttachRolePolicy", { roleName: call.role, policyArn: call.policy })];
    case "add_to_group":
      return [iam("AddUserToGroup", { userName: call.user, groupName: call.group })];
    case "read_secrets":
      return Array.from({ length: call.count }, (_, k) => ({
        eventSource: "secretsmanager.amazonaws.com",
        eventName: "GetSecretValue",
        readOnly: true,
        requestParameters: { secretId: `${call.prefix}/${two(k)}` },
        responseElements: null,
      }));
    case "trail":
      return [
        {
          eventSource: "cloudtrail.amazonaws.com",
          eventName: call.name,
          readOnly: false,
          requestParameters: { name: call.trail },
          responseElements: null,
        },
      ];
    case "run_instances":
      return [
        {
          eventSource: "ec2.amazonaws.com",
          eventName: "RunInstances",
          readOnly: false,
          requestParameters: { instanceType: "t3.nano", minCount: call.count, maxCount: call.count },
          responseElements: {
            instancesSet: {
              items: Array.from({ length: call.count }, (_, k) => ({
                instanceId: `i-${String(call.first + k)
                  .padStart(17, "0")
                  .slice(-17)}`,
              })),
            },
          },
        },
      ];
    case "create_function":
    case "update_function":
      return [
        {
          eventSource: "lambda.amazonaws.com",
          eventName: call.op === "create_function" ? "CreateFunction20150331" : "UpdateFunctionCode20150331v2",
          readOnly: false,
          requestParameters: { functionName: call.name },
          responseElements: null,
        },
      ];
  }
}

/** A whole record: the shared fields, the caller, the time and its ids. */
export function record(
  part: Raw,
  caller: Raw,
  eventTime: string,
  ids: { eventID: string; requestID: string },
  ip: string,
): Raw {
  return {
    eventVersion: "1.08",
    userIdentity: caller,
    eventTime,
    awsRegion: REGION,
    sourceIPAddress: caller.invokedBy === undefined ? ip : String(caller.invokedBy),
    userAgent: "aws-cli/2.15.0 Python/3.11.6 Linux/5.15.0",
    requestID: ids.requestID,
    eventID: ids.eventID,
    eventType: "AwsApiCall",
    managementEvent: true,
    recipientAccountId: ACCOUNT,
    eventCategory: "Management",
    ...part,
  };
}
