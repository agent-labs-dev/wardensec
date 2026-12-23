import { type BoundaryParams, checkScope, scopeStatements } from "./boundary.js";
import { BOUNDARY_ARN_ANY, checkRun, flagArns, footholdArns, ProofRenderError, RUN_TAG } from "./names.js";
import type { PolicyDoc, Statement } from "./policy-eval.js";

// The session policies a run passes at each assume: a second ceiling beside the boundary, where a Deny wins. Both
// render from the signed order as the exact minified text measured here; AWS caps it at 2,048 characters, so an order
// that cannot be written that way cannot be signed.
//
// The foothold session repeats the order's scope and window, so a foothold session used after the window or outside
// the scope is refused even if the boundary were wrong. The run session lets IAM make principals only through
// CloudFormation from the order's arena template, whose key carries its sha256, so the session policy's size never
// grows with the estate. Deletes stay allowed after the window, so teardown is never blocked by the clock.

export const SESSION_POLICY_MAX = 2048;

export interface RunWindow {
  start: string;
  end: string;
}

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;

export function checkWindow(w: RunWindow): RunWindow {
  for (const t of [w.start, w.end])
    if (!ISO.test(t) || Number.isNaN(Date.parse(t))) throw new ProofRenderError(`"${t}" is not a UTC instant`);
  if (Date.parse(w.end) <= Date.parse(w.start)) throw new ProofRenderError("the window ends before it starts");
  return w;
}

export const policyText = (doc: PolicyDoc): string => JSON.stringify(doc);

function sized(doc: PolicyDoc, what: string): PolicyDoc {
  const n = policyText(doc).length;
  if (n > SESSION_POLICY_MAX)
    throw new ProofRenderError(`the ${what} session policy is ${n} characters, over AWS's ${SESSION_POLICY_MAX}`);
  return doc;
}

// Session policies carry no Sids: the characters go to the order's own values.
const CEILING: Statement = { Effect: "Allow", Action: "*", Resource: "*" };

function outsideWindow(w: RunWindow, actions: "*" | readonly string[]): Statement[] {
  const Action = actions === "*" ? "*" : [...actions];
  return [
    { Effect: "Deny", Action, Resource: "*", Condition: { DateLessThan: { "aws:CurrentTime": w.start } } },
    { Effect: "Deny", Action, Resource: "*", Condition: { DateGreaterThan: { "aws:CurrentTime": w.end } } },
  ];
}

export function renderFootholdSession(p: BoundaryParams, w: RunWindow): PolicyDoc {
  checkScope(p);
  checkWindow(w);
  return sized(
    { Version: "2012-10-17", Statement: [CEILING, ...outsideWindow(w, "*"), ...scopeStatements(p)] },
    "foothold",
  );
}

export interface RunSessionParams {
  run: string;
  window: RunWindow;
  /** The arena template's S3 URL, whose key names its sha256 (arena.ts). */
  templateUrl: string;
}

/**
 * IAM calls that give a principal permissions or make one. The run session makes them only through CloudFormation
 * running the order's pinned arena template, so the policies are the template's and no list of them is needed here.
 */
export const IAM_GRANTS = ["iam:Attach*Policy", "iam:Put*Policy", "iam:CreateRole", "iam:CreateUser"] as const;
export const CFN_SERVICE = "cloudformation.amazonaws.com";

/** CloudFormation calls that take a template; each names its URL in `cloudformation:TemplateUrl`, absent for a body. */
export const TEMPLATE_ACTIONS = [
  "cloudformation:CreateStack",
  "cloudformation:UpdateStack",
  "cloudformation:CreateChangeSet",
  "cloudformation:CreateStackSet",
  "cloudformation:UpdateStackSet",
] as const;

/**
 * Creates that carry the run tag at creation: the run session's identity policy (module/run-session.ts) refuses each
 * without the tag key, and the session policy refuses each whose tag is not this run's.
 */
export const RUN_TAGGED_CREATES = [
  "iam:CreateRole",
  "iam:CreateUser",
  "secretsmanager:CreateSecret",
  "cloudtrail:CreateEventDataStore",
  "eks:CreateFargateProfile",
  "ec2:CreateSecurityGroup",
] as const;

/** Creates the run session may make only inside the window (deletes, stops and reads stay allowed after it). */
export const WINDOWED_CREATES = [
  "cloudformation:Create*",
  "cloudformation:Update*",
  "iam:Create*",
  "iam:Attach*",
  "iam:Put*",
  "iam:PassRole",
  "ecs:RunTask",
  "eks:Create*",
  "ec2:CreateSecurityGroup",
  "scheduler:CreateSchedule",
] as const;

export function renderRunSession(o: RunSessionParams): PolicyDoc {
  checkRun(o.run);
  checkWindow(o.window);
  if (
    !/^https:\/\/[a-z0-9.-]+\.s3\.[a-z0-9-]+\.amazonaws\.com\/proof\/[a-z0-9]+\/arena-[0-9a-f]{64}\.json$/.test(
      o.templateUrl,
    )
  )
    throw new ProofRenderError(`"${o.templateUrl}" is not an arena template URL`);
  const bounded = [...footholdArns(o.run), ...flagArns(o.run).filter((a) => a.startsWith("arn:aws:iam::"))];
  return sized(
    {
      Version: "2012-10-17",
      Statement: [
        CEILING,
        // Policies are attached or put, and principals made, only by CloudFormation (the pinned template below).
        {
          Effect: "Deny",
          Action: [...IAM_GRANTS],
          Resource: "*",
          Condition: { StringNotEquals: { "aws:CalledViaFirst": CFN_SERVICE } },
        },
        // No boundary is put or removed after creation.
        { Effect: "Deny", Action: "iam:*PermissionsBoundary", Resource: "*" },
        // A foothold or flag principal is created only with the boundary.
        {
          Effect: "Deny",
          Action: ["iam:CreateRole", "iam:CreateUser"],
          Resource: bounded,
          Condition: { ArnNotLike: { "iam:PermissionsBoundary": BOUNDARY_ARN_ANY } },
        },
        // A tagged create carries this run's tag, so the lister's sweep for the run finds what it made.
        {
          Effect: "Deny",
          Action: [...RUN_TAGGED_CREATES],
          Resource: "*",
          Condition: { StringNotEquals: { [`aws:RequestTag/${RUN_TAG}`]: o.run } },
        },
        // CloudFormation launches only the order's arena template; a template body carries no URL and is refused.
        {
          Effect: "Deny",
          Action: [...TEMPLATE_ACTIONS],
          Resource: "*",
          Condition: { StringNotEquals: { "cloudformation:TemplateUrl": o.templateUrl } },
        },
        ...outsideWindow(o.window, WINDOWED_CREATES),
      ],
    },
    "run",
  );
}
