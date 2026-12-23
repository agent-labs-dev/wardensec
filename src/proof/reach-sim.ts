import type { z } from "zod";
import { CHANGE_ASKS, IAM_PRINCIPAL_ARN, type SimulateAws, simulateAllowed } from "../footprint/who-can-change.js";
import {
  type Answers,
  assembleReachMap,
  type Chosen,
  COMPUTED_CLASSES,
  type FootholdClass,
  type RankedCandidate,
  type ReachInput,
  type ReachMap,
  rankFootholds,
  type SimAnswer,
} from "./reach.js";

// Proof Reach's questions to IAM's simulator, on the real source principal. SimulatePrincipalPolicy reads policies
// and evaluates them; it touches no resource and no data. The client is wrapped so that nothing else can be sent.

export class ReachRefused extends Error {
  constructor(service: string, action: string) {
    super(`Proof Reach only asks IAM's simulator; refused ${service}:${action} before it was sent`);
    this.name = "ReachRefused";
  }
}

/** The client Proof Reach uses: iam:SimulatePrincipalPolicy, and every other call refused before it is sent. */
export function readOnlySimulator(aws: SimulateAws): SimulateAws {
  return {
    call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: z.ZodType<T>) {
      if (service !== "iam" || action !== "SimulatePrincipalPolicy") {
        return Promise.reject(new ReachRefused(service, action));
      }
      return aws.call(service, action, input, output);
    },
  };
}

// What reading each kind of store means, as IAM actions, and the resources to ask them on.
const DATA_READS: Readonly<Record<string, { actions: readonly string[]; on: (arn: string) => string[] }>> = {
  s3: { actions: ["s3:GetObject"], on: (arn) => [`${arn}/*`] },
  secretsmanager: { actions: ["secretsmanager:GetSecretValue"], on: (arn) => [arn] },
  kms: { actions: ["kms:Decrypt"], on: (arn) => [arn] },
  ssm: { actions: ["ssm:GetParameter", "ssm:GetParameters"], on: (arn) => [arn] },
  dynamodb: { actions: ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan"], on: (arn) => [arn] },
  sqs: { actions: ["sqs:ReceiveMessage"], on: (arn) => [arn] },
  logs: { actions: ["logs:GetLogEvents", "logs:FilterLogEvents"], on: (arn) => [arn, `${arn}:*`] },
  ecr: { actions: ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"], on: (arn) => [arn] },
  // A database's rows: the Data API, a snapshot of it, or a new master password.
  rds: {
    actions: ["rds-data:ExecuteStatement", "rds:CreateDBSnapshot", "rds:ModifyDBInstance"],
    on: (arn) => [arn],
  },
};

const STORE_ARN = /^arn:aws[a-z-]*:([a-z0-9-]+):[a-z0-9-]*:(?:\d{12})?:[^\s]{1,1024}$/;
const ADMIN_ASK = CHANGE_ASKS.find((a) => a.kind === "administrator");
// Bounds on the questions one map asks: stores per foothold, and humans tried before the human class is left empty.
export const REACH_CAPS = { stores: 500, admin_tries: 10 } as const;

async function ask(
  aws: SimulateAws,
  arn: string,
  actions: readonly string[],
  on: readonly string[],
): Promise<SimAnswer> {
  if (!IAM_PRINCIPAL_ARN.test(arn)) return "unread";
  try {
    return await simulateAllowed(aws, arn, actions, on);
  } catch {
    return "unread";
  }
}

const isAdmin = (aws: SimulateAws, arn: string): Promise<SimAnswer> =>
  ADMIN_ASK === undefined ? Promise.resolve("unread") : ask(aws, arn, ADMIN_ASK.actions, ["*"]);

/** The reach map for one Watch run's graph: footholds chosen, every store asked, assembled. Read-only. */
export async function buildReachMap(client: SimulateAws, input: ReachInput): Promise<ReachMap> {
  const aws = readOnlySimulator(client);
  const ranked = rankFootholds(input);
  const chosen: Chosen[] = [];
  const notFound: { class: FootholdClass; why: string }[] = [];
  const adminAnswers = new Map<FootholdClass, SimAnswer>();
  for (const cls of COMPUTED_CLASSES) {
    const list = ranked.byClass[cls];
    if (list.length === 0) {
      notFound.push({
        class: cls,
        why: `no ${cls === "F1" ? "workload" : cls === "F2" ? "human" : "CI"} principal found`,
      });
      continue;
    }
    if (cls !== "F2") {
      const pick = list[0] as RankedCandidate;
      chosen.push({ cls, pick, why: `the widest of ${list.length}, reaching ${pick.reach} by the graph` });
      continue;
    }
    // The human class: the widest human that IAM says is not an administrator.
    let admins = 0;
    let silent = 0;
    let pick: RankedCandidate | undefined;
    for (const c of list.slice(0, REACH_CAPS.admin_tries)) {
      const a = await isAdmin(aws, c.arn);
      if (a === false) {
        pick = c;
        adminAnswers.set("F2", false);
        break;
      }
      if (a === true) admins += 1;
      else silent += 1;
    }
    if (pick === undefined) {
      notFound.push({ class: "F2", why: "every human principal found is an administrator, or IAM would not say" });
      continue;
    }
    const over = [
      admins === 0 ? "" : `, ${admins} administrator${admins === 1 ? "" : "s"} passed over`,
      silent === 0 ? "" : `, ${silent} IAM would not answer for passed over`,
    ].join("");
    chosen.push({
      cls,
      pick,
      why: `the widest non-administrator of ${list.length}, reaching ${pick.reach} by the graph${over}`,
    });
  }

  const stores = [...input.stores].sort((a, b) => (a.arn < b.arn ? -1 : 1)).slice(0, REACH_CAPS.stores);
  const storeAnswers = new Map<string, SimAnswer>();
  for (const c of chosen) {
    if (!adminAnswers.has(c.cls)) adminAnswers.set(c.cls, await isAdmin(aws, c.pick.arn));
    for (const s of stores) {
      const service = STORE_ARN.exec(s.arn)?.[1];
      const reads = service === undefined ? undefined : DATA_READS[service];
      storeAnswers.set(
        `${c.cls}|${s.arn}`,
        reads === undefined ? "unread" : await ask(aws, c.pick.arn, reads.actions, reads.on(s.arn)),
      );
    }
  }
  const answers: Answers = { stores: storeAnswers, admin: adminAnswers };
  return assembleReachMap({ ...input, stores }, ranked, chosen, notFound, answers);
}
