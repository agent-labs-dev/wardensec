import { readFileSync } from "node:fs";
import { join } from "node:path";
import { ACCOUNT, ENV, INSTALL, REGION } from "../../gate/__fixtures__/head-world.js";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import type { ReleaseDirPort } from "../a03.js";
import { Answers } from "../answers.js";
import { bindCatalogue, CatalogueFile } from "../catalogue.js";
import { buildWholePlan, type GoPort, runGo, signerZipOf, type WholePlan, wholePlanSha256 } from "../go.js";
import { performedCommits } from "../go-commits.js";
import { goApproval, goSessionReceipt, parseGoSessionReceipt, writeGoPlan } from "../go-output.js";
import { releaseOffersEks } from "../hosting.js";
import { openJournal } from "../journal.js";
import type { prepareNetwork } from "./eks-journey-network.js";

export function approveJourney(
  dir: ReleaseDirPort,
  config: {
    base: { ApprovedEksNetwork: string; ConsoleHostname: string; SigningHostname: string };
    gate: Record<string, string>;
    principalArn: string;
    applierReservation: "yes" | "no";
  },
  network: Awaited<ReturnType<typeof prepareNetwork>>,
  access: string,
  prefix: string,
) {
  const bytes = dir.release.read("acts.json");
  if (!releaseOffersEks(dir.release) || !bytes) throw new Error("Missing verified embedded hosting catalogue");
  const bound = bindCatalogue(CatalogueFile.parse(JSON.parse(Buffer.from(bytes).toString())), {
    account: ACCOUNT,
    region: REGION,
  });
  if (!bound.ok) throw new Error(bound.lines.join("\n"));
  const answers = Answers.parse({
    v: 2,
    region: REGION,
    zone: "wardensec.example.com",
    cluster: "prod-eks",
    whereDnsLives: "elsewhere",
    firstOperatorEmail: ENV.OWNER_EMAIL,
    stateRetentionDays: "400",
    watchScope: "this-account",
  });
  const releaseSha256 = dir.release.verified.release_sha256;
  const performed = performedCommits({
    release: dir,
    releaseSha256,
    hosting: "eks",
    organizationId: "",
    answers,
    operatorRoles: { roles: "create" },
    approvedNetwork: config.base.ApprovedEksNetwork,
    applierReservation: config.applierReservation,
    trust: {
      principalArn: config.principalArn,
      InstallerTrust: "iam-role",
      InstallerPrincipals: config.principalArn,
      PermissionSetName: "",
    },
    bootstrap: { parameters: config.gate, region: REGION, account: ACCOUNT, partition: "aws" },
    foundation: {
      ConsoleHostname: config.base.ConsoleHostname,
      SigningHostname: config.base.SigningHostname,
      PublicZoneName: "",
      ExistingPublicZoneId: "",
      ApprovedTrailLogGroupArn: "",
      ApprovedEksAuditLogGroupArn: "",
    },
  });
  const plan = {
    ...buildWholePlan({
      catalogue: bound.catalogue,
      hosting: "eks",
      answers,
      organizationId: "",
      capabilitiesSha256: dir.release.verified.manifest.capabilities_sha256,
      account: ACCOUNT,
      region: REGION,
      releaseSha256,
      signerZipSha256: signerZipOf(dir.release.verified),
      commitment: null,
      typed: {},
      performed: performed.committed,
      performedDerived: performed.derived,
      inventory: performed.inventory,
      resourceIds: performed.resourceIds,
    }),
    install_id: INSTALL,
    embedded_network: network,
    eks_access_sha256: access,
    eks_target_prefix: prefix,
  };
  for (const act of plan.acts)
    if (Object.keys(act.committed).some((key) => key.includes("cannot be planned")))
      throw new Error(JSON.stringify(act.committed));
  const directory = makeTempDir("eks-install-");
  const context = {
    install_id: "01J0000000000000000000000A",
    actor: config.principalArn,
    account: ACCOUNT,
    sessionExpires: null,
    release: plan.release,
    capabilitiesSha256: dir.release.verified.manifest.capabilities_sha256,
    actsSha256: plan.acts_sha256,
  };
  const journal = () => {
    const opened = openJournal(directory, context);
    if (!opened.ok) throw new Error(opened.reason);
    return opened.journal;
  };
  const sha = wholePlanSha256(plan),
    short = sha.slice(0, 8);
  if (!goApproval(short, short, false)) throw new Error("Whole-plan approval failed");
  writeGoPlan(directory, "plan.json", JSON.stringify(plan));
  writeGoPlan(directory, "session", goSessionReceipt(sha, 900, 0, "renew"));
  journal().append({ act_id: "-", event: "approved", status: "go", plan_sha256: sha }, new Date());
  const reopen = () => {
    const saved = JSON.parse(readFileSync(join(directory, "plan.json"), "utf8")) as WholePlan;
    if (parseGoSessionReceipt(readFileSync(join(directory, "session"), "utf8"))?.sha !== wholePlanSha256(saved))
      throw new Error("Approved plan changed");
    return saved;
  };
  return {
    saveChartPlan(kube_plan_sha256: string) {
      journal().append(
        {
          act_id: "A11",
          event: "approved",
          status: "chart-started",
          plan_sha256: sha,
          release: { release_sha256: releaseSha256, kube_plan_sha256 },
        },
        new Date(),
      );
    },
    pendingChartPlan() {
      return journal()
        .lines()
        .filter(
          (line) =>
            line.status === "chart-started" && line.plan_sha256 === sha && line.release_sha256 === releaseSha256,
        )
        .at(-1)?.kube_plan_sha256;
    },
    allows(id: string) {
      return reopen().acts.some((act) => act.id === id);
    },
    async run(apply: GoPort["apply"], remainingMs: () => number | null = () => null) {
      const saved = reopen();
      const states = new Map<string, "done">([
        ["A00", "done"],
        ["A01", "done"],
      ]);
      for (const line of journal().lines())
        if (line.event === "executed" && line.status === "journey-step" && line.plan_sha256 === sha && line.reason)
          states.set(line.reason, "done");
      const lines: string[] = [];
      const result = await runGo(
        {
          catalogue: bound.catalogue,
          states: () => Promise.resolve(states),
          async apply(act) {
            const step = await apply(act);
            if (step.code === 0) {
              journal().append(
                { act_id: "-", event: "executed", status: "journey-step", reason: act.id, plan_sha256: sha },
                new Date(),
              );
              states.set(act.id, "done");
            }
            return step;
          },
          delegate: () => Promise.resolve(true),
          freshLine: () => Promise.resolve(`warden setup go --plan-sha ${sha}`),
          remainingMs,
          sleep: () => Promise.resolve(),
          say: () => undefined,
          fail: (messages) => void lines.push(...messages),
        },
        saved,
        () => 1,
      );
      return { result, lines };
    },
  };
}
