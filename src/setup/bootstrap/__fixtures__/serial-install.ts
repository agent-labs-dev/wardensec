import { readFileSync } from "node:fs";
import { z } from "zod";
import { shippedTemplate } from "../../../../tools/release/shipped.js";
import type { Transport } from "../../../awslite/http.js";
import { cloudFormationClient } from "../../../awslite/svc/cloudformation.js";
import { AWS_SDK_CLIENTS, runtimeAwsCaller } from "../../../install/aws-call.js";
import { closeCredentialDigest } from "../../../install/window-close-authority.js";
import { escHtml } from "../../../render/html-escape.js";
import { xmlAnswer } from "../../../testing/__fixtures__/awslite-fake.js";
import { makeTempDir } from "../../../testing/__fixtures__/temp.js";
import { verifiedWith } from "../../__fixtures__/verified.js";
import { type A02Values, a02Plan, bootstrapPortOf, runEcsA02, serialSetupGrant, walkA02 } from "../../a02.js";
import { Answers } from "../../answers.js";
import { a02Commits, ecsA02Commits } from "../../go-commits.js";
import { SetupHeldSession } from "../../held-session.js";
import type { BootstrapProposalReads } from "../door.js";
import {
  SERIAL_ACCOUNT,
  SERIAL_ADMIN,
  SERIAL_INSTALL,
  SERIAL_REGION,
  SERIAL_SESSION,
  SERIAL_START_MS,
  serialAccount,
} from "./serial-account.js";

// Test-only: A02 of a fresh install as setup runs it, over the in-memory account in serial-account.ts.

// The fixture's hard stop, so a loop fails the run instead of hanging it.
export const CALL_CAP = 20_000;
export const DEPLOY_V2 = "Wardensec-DeployV2";
export const SERIAL_KEYS = { accessKeyId: "ASIAEXAMPLEEXAMPLE01", sessionToken: "session-token" };
const enc = (s: string) => new TextEncoder().encode(s);

export function freshRelease(generation: "V2" | "legacy") {
  const foundation = shippedTemplate(readFileSync("infra/cloudformation/wardensec-release-foundation.yaml"));
  const cfn = (name: string) => readFileSync(`infra/cloudformation/${name}`);
  const files: Record<string, Uint8Array> = {
    "wardensec-base.yaml": shippedTemplate(cfn("wardensec-base.yaml")),
    "wardensec-base-sign-in.yaml": shippedTemplate(cfn("wardensec-base-sign-in.yaml")),
    "wardensec-boundaries.yaml": shippedTemplate(cfn("wardensec-boundaries.yaml")),
    "wardensec-base-deploy.yaml": cfn("wardensec-base-deploy.yaml"),
    "wardensec-base-deploy-ecs.yaml": cfn("wardensec-base-deploy-ecs.yaml"),
    // The release carries the signed foundation in the store template's metadata; an earlier release does not.
    "wardensec-release.yaml":
      generation === "V2"
        ? Buffer.concat([
            cfn("wardensec-release.yaml"),
            Buffer.from(`\nMetadata:\n  WardensecReleaseFoundation: "${foundation.toString("base64")}"\n`),
          ])
        : cfn("wardensec-release.yaml"),
    "wardensec-gate.yaml": cfn("wardensec-gate.yaml"),
    "wardensec-gate.zip": enc("PK gate zip bytes"),
    "wardensec-applier.yaml": shippedTemplate(cfn("wardensec-applier.yaml")),
    "wardensec-applier.zip": enc("PK applier zip bytes"),
    ...Object.fromEntries(
      [
        "hub",
        "cluster",
        "ecs",
        "edge",
        "defend",
        "address",
        "org",
        "hub-global",
        "defend-cluster",
        "member",
        "member-defend",
      ].map((name) => [`wardensec-${name}.yaml`, cfn(`wardensec-${name}.yaml`)]),
    ),
    "wardensec-notary.zip": enc("notary archive"),
    "wardensec-checks.zip": enc("checks archive"),
    "wardensec-advisories.zip": enc("advisories archive"),
  };
  const verified = verifiedWith(
    Object.fromEntries(
      Object.entries(files).map(([name, bytes]) => [
        name,
        { bytes, delivery: [name.endsWith(".yaml") && name !== "wardensec-gate.yaml" ? "inline" : "bucket"] },
      ]),
    ),
  );
  return { verified, read: (name: string) => files[name] ?? null };
}

function approvedValues(hosting: "ecs" | "eks"): Extract<A02Values, { ok: true }> {
  const eks = {
    ClusterName: "demo",
    ClusterSecurityGroupId: "sg-0123456789abcdef0",
    VpcId: "vpc-0123456789abcdef0",
    PrivateSubnetIds: "subnet-0123456789abcdef0",
  };
  return {
    ok: true,
    // The values readA02Values reads for a this-account install with no public zone and the operator roles made.
    base: {
      ConsoleHostname: "console.example.com",
      SigningHostname: "signing.example.com",
      ApprovedTrailLogGroupArn: "",
      ApprovedEksAuditLogGroupArn: "",
      PublicZoneName: "",
      ExistingPublicZoneId: "",
      InstallerTrust: "iam-role",
      InstallerPrincipals: SERIAL_ADMIN,
      DefendProduct: "watch",
      SbomSourceAccount: SERIAL_ACCOUNT,
      OrgId: "",
      NodeRoleArn: "",
      ...(hosting === "eks"
        ? {
            InstallerClusterName: "demo",
            ApprovedEksNetwork: JSON.stringify({
              vpcId: eks.VpcId,
              securityGroupId: eks.ClusterSecurityGroupId,
              subnets: [eks.PrivateSubnetIds],
              routes: ["rtb-0123456789abcdef0"],
            }),
          }
        : {}),
      OperatorRoles: "create",
      OperatorPermissionSets: "",
      PolicyCheckSubjects: "",
      GitHubOidcProviderArn: "",
    },
    gate: {
      ...(hosting === "ecs"
        ? { Hosting: "ecs", ClusterName: "", ClusterSecurityGroupId: "", VpcId: "", PrivateSubnetIds: "" }
        : eks),
      S3PrefixListId: "pl-6ea54007",
      OwnerEmail: "owner@example.com",
      PagerEmail: "owner@example.com",
      NodeRoleArn: "",
    },
    applierReservation: "no",
    principalArn: SERIAL_ADMIN,
    notes: [],
  };
}

const textOf = (value: unknown): string =>
  value instanceof Date
    ? value.toISOString()
    : Array.isArray(value)
      ? value.map((each) => `<member>${textOf(each)}</member>`).join("")
      : typeof value === "object" && value !== null
        ? Object.entries(value)
            .filter(([, each]) => each !== undefined)
            .map(([name, each]) => `<${name}>${textOf(each)}</${name}>`)
            .join("")
        : escHtml(String(value));

/** The proposal reader production signs its own requests with, over this process's wire. */
function proposalReads(world: World): BootstrapProposalReads {
  const transport: Transport = async (req) => {
    const { Action, Version: _version, ...input } = Object.fromEntries(new URLSearchParams(req.body.toString("utf8")));
    const { pkg, client } = AWS_SDK_CLIENTS.cloudformation;
    const sdk = (await world.loader(pkg)) as Record<string, new (input?: unknown) => SdkSender>;
    const [Client, Command] = [sdk[client], sdk[`${Action}Command`]];
    if (Client === undefined || Command === undefined) throw new Error(`the fixture SDK has no ${Action}`);
    try {
      const output = await new Client().send(new Command(input));
      return xmlAnswer(`<${Action}Response><${Action}Result>${textOf(output)}</${Action}Result></${Action}Response>`);
    } catch (error) {
      if (!(error instanceof Error && "$metadata" in error)) throw error;
      const status = (error.$metadata as { httpStatusCode: number }).httpStatusCode;
      const body = textOf({ Error: { Code: error.name, Message: error.message } });
      return xmlAnswer(`<ErrorResponse>${body}</ErrorResponse>`, status);
    }
  };
  return cloudFormationClient({
    region: SERIAL_REGION,
    credentials: () => ({ ...SERIAL_KEYS, secretAccessKey: "example" }),
    now: () => new Date(world.now()),
    transport,
  });
}

interface SdkSender {
  send(command: unknown): Promise<unknown>;
}

type World = Pick<ReturnType<typeof serialAccount>, "loader" | "now" | "sleep">;

export interface SetupProcess {
  readonly hosting: "ecs" | "eks";
  readonly generation: "V2" | "legacy";
  readonly release: ReturnType<typeof freshRelease>;
  /** The SDK, the clock and the disk this process sees. */
  readonly world: World;
  readonly journalDir: string;
  readonly approvalSha: string;
  /** One window held across the whole act, as `setup go` runs it. */
  readonly heldSession?: SetupHeldSession | undefined;
  readonly execution?: string;
}

/** One process of the approved A02, with the walk, grant and port dispatch.ts a02Run supplies. */
export function setupProcess(o: SetupProcess) {
  const { hosting, generation, release, world, approvalSha, heldSession } = o;
  const values = approvedValues(hosting);
  const plan = a02Plan(release.verified, values, {
    release,
    region: SERIAL_REGION,
    account: SERIAL_ACCOUNT,
    partition: "aws",
    generation,
  });
  if (!plan.ok) throw new Error(plan.unread);
  const walk = {
    approval: "c".repeat(64),
    approvalSha,
    installId: SERIAL_INSTALL,
    account: SERIAL_ACCOUNT,
    region: SERIAL_REGION,
    committed: hosting === "ecs" ? ecsA02Commits(plan.changes) : a02Commits(plan.changes),
  };
  const serialGrant = serialSetupGrant({
    walk,
    credentials: SERIAL_KEYS,
    sessionExpires: SERIAL_START_MS + 8 * 3_600_000,
    approvalExpires: SERIAL_START_MS + 24 * 3_600_000,
    account: SERIAL_ACCOUNT,
    arn: SERIAL_SESSION,
    source: () => ({
      credentialDigest: closeCredentialDigest(SERIAL_KEYS.accessKeyId, SERIAL_KEYS.sessionToken),
      issuedAt: SERIAL_START_MS - 1000,
      ...(o.execution === undefined ? {} : { serialExecution: o.execution }),
    }),
  });
  if (serialGrant === undefined) throw new Error("the fixture session gave no setup grant");
  const settles: number[] = [];
  const made = bootstrapPortOf({
    region: SERIAL_REGION,
    account: SERIAL_ACCOUNT,
    partition: "aws",
    releaseDir: { release },
    journalDir: o.journalDir,
    loader: world.loader,
    now: world.now,
    sleep: world.sleep,
    settling: (until) => void settles.push(until),
  });
  if (made === null) throw new Error("no bootstrap port");
  const port = { ...made, proposalReads: proposalReads(world) };
  // Setup's own door, which reads the session back for the grant.
  const read = runtimeAwsCaller({ region: SERIAL_REGION, allow: [["sts", "GetCallerIdentity"]], loader: world.loader });
  const said: string[] = [];
  const io = {
    heldSession,
    plannedInstallId: SERIAL_INSTALL,
    walk,
    ask: async () => "A02",
    say: (lines: readonly string[]) => void said.push(...lines),
    drawBytes: (n: number) => new Uint8Array(n),
    sleep: world.sleep,
  };
  const start = (): ReturnType<typeof walkA02> => {
    if (hosting === "ecs") {
      const answers = Answers.parse({
        v: 2,
        region: SERIAL_REGION,
        zone: "wardensec.example.com",
        cluster: "demo",
        whereDnsLives: "elsewhere",
        firstOperatorEmail: "owner@example.com",
        stateRetentionDays: "30",
        watchScope: "this-account",
      });
      return runEcsA02(
        { port, read, answers, account: SERIAL_ACCOUNT, callerArn: SERIAL_SESSION },
        { ok: true, values, sha: walk.approvalSha, changes: plan.changes, lines: [] },
        { ...io, serialGrant },
      );
    }
    // dispatch.ts a02Run: the grant's approval, verified by reading the session back with setup's own door.
    const serialApproval = {
      ...serialGrant.approval,
      async verify() {
        return serialGrant.check(
          await read.call("sts", "GetCallerIdentity", {}, z.object({ Account: z.string(), Arn: z.string() })),
        );
      },
    };
    return walkA02({ port, values, account: SERIAL_ACCOUNT, read, serialApproval, ...io });
  };
  const run = async (): Promise<Awaited<ReturnType<typeof walkA02>> | Error> => {
    try {
      return await start();
    } catch (error) {
      return error instanceof Error ? error : new Error(String(error));
    }
  };
  return { plan, port, said, serialGrant, settles, start, run };
}

/** A02 as setup runs it on a fresh account, start to end in one process. */
export async function freshA02(
  hosting: "ecs" | "eks",
  generation: "V2" | "legacy" = "V2",
  before?: (world: ReturnType<typeof serialAccount>) => void,
  continuous = false,
  approvalSha = "d".repeat(64),
) {
  const world = serialAccount(hosting, continuous ? 120_000 : CALL_CAP, generation);
  before?.(world);
  const heldSession = continuous
    ? new SetupHeldSession(approvalSha, SERIAL_INSTALL, world.now, SERIAL_START_MS + 3_600_000)
    : undefined;
  const { run, start, ...process } = setupProcess({
    hosting,
    generation,
    release: freshRelease(generation),
    world,
    journalDir: makeTempDir("serial-journey-"),
    approvalSha,
    heldSession,
  });
  const result = await run();
  return { ...process, world, result, heldSession, resume: hosting === "eks" ? start : undefined };
}

export function tally(calls: readonly string[]) {
  return Object.fromEntries([...new Set(calls)].map((name) => [name, calls.filter((c) => c === name).length]));
}

/** The SDK calls from one CloudFormation write to the next one named, both by the stack they name. */
export function between(world: ReturnType<typeof serialAccount>, from: string, to: string): string[] {
  const start = world.writes.find((w) => `${w.action} ${w.stack}` === from);
  const end = world.writes.find((w) => `${w.action} ${w.stack}` === to && w.at > (start?.at ?? -1));
  if (start === undefined || end === undefined) return [`missing ${start === undefined ? from : to}`];
  return world.calls.slice(start.at + 1, end.at);
}
