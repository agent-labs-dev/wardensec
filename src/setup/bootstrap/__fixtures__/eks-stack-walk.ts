import { createHash } from "node:crypto";
import { buildCatalogue } from "../../../../tools/acts/index.js";
import { ACCOUNT, ENV, startingValues, templateParams } from "../../../gate/__fixtures__/head-world.js";
import { FACT_PARAMETERS, GATE_STACK_NAMES, type GateStack, STACKS } from "../../../gate/api.js";
import { SILENCE_COUNTS_FROM, STACK_NAMES } from "../../../install/contract.js";
import { deploymentTemplateLocation } from "../../../install/deployment-intent.js";
import type { BootstrapEstate } from "../../../testing/__fixtures__/fake-estate.js";
import { makeTempDir } from "../../../testing/__fixtures__/temp.js";
import { checkResult, memoryJournal } from "../../__fixtures__/acts.js";
import { runA06c } from "../../a06c.js";
import { Answers } from "../../answers.js";
import { bindCatalogue, CatalogueFile } from "../../catalogue.js";
import { executeAct, type Prepared, preparePlan } from "../../execute.js";
import type { Ledger } from "../../gate-client.js";
import { offeredOn } from "../../hosting-view.js";
import { resolveSources } from "../../resolve.js";
import { setupSessionWindow } from "../../session.js";
import { bootstrapChangeSetReceipts } from "../change-set-receipts.js";
import { type BootstrapDeploymentScope, bootstrapStackOps } from "../deployment.js";
import { initialDeploymentPlan } from "../initial-plan.js";
import { approvedEstate } from "./approved-estate.js";

/** The walk's stack acts from A05 to A10, as this release's catalogue orders them. */
export function stackActs(): { id: string; stack: GateStack }[] {
  const acts = buildCatalogue({ release: "v0.0.0-test" }).acts as unknown as {
    id: string;
    kind: string;
    stack?: { nameKey: keyof typeof STACK_NAMES };
  }[];
  const from = acts.findIndex((a) => a.id === "A05");
  const to = acts.findIndex((a) => a.id === "A10");
  return (
    acts
      .slice(from, to + 1)
      // The EKS walk's steps: A05e is ECS hosting's, and an EKS install is never offered it.
      .filter((a) => a.kind === "stack" && a.stack !== undefined && offeredOn("eks", a.id))
      .map((a) => ({ id: a.id, stack: STACKS[STACK_NAMES[a.stack?.nameKey as keyof typeof STACK_NAMES]] as GateStack }))
  );
}

export const catalogue = bindCatalogue(CatalogueFile.parse(buildCatalogue({ release: "v0.0.0-test" })), {
  account: ACCOUNT,
  region: ENV.HOME_REGION,
});
if (!catalogue.ok) throw new Error(catalogue.lines.join("\n"));

function actOf(id: string) {
  const act = catalogue.ok ? catalogue.catalogue.acts.find((act) => act.id === id) : undefined;
  if (!act?.stack) throw new Error(`missing stack step ${id}`);
  return act;
}

/** Setup's values for a stack's template (what its act resolves from the answers and the estate). */
export function setupValues(e: BootstrapEstate, stack: GateStack): Record<string, string> {
  const live = e.world.stacks.get(GATE_STACK_NAMES[stack])?.params ?? {};
  const all = {
    ...startingValues(stack),
    ...(stack === "edge" ? { ConsoleTargetNaming: "install" } : {}),
    ...live,
    ...(stack === "hub" ? { GlobalRegion: "us-east-1" } : {}),
  };
  return Object.fromEntries(Object.entries(all).filter(([k]) => !FACT_PARAMETERS.includes(k)));
}

const proposalJournals = new WeakMap<BootstrapEstate, string>();

export async function walkAct(
  e: BootstrapEstate,
  at: () => number,
  id: string,
  stack: GateStack,
  options: {
    issuedAt?: number;
    ledger?: () => Ledger;
    beforeExecute?: () => void;
    journal?: ReturnType<typeof memoryJournal>["journal"];
    prepared?: Prepared;
    onPrepared?: (prepared: Prepared) => void;
    /** The approved whole walk: the request is proven before it is sent, and a colliding proposal may be replaced. */
    walk?: true;
  } = {},
) {
  const lines: string[] = [];
  const params: Record<string, string> = {
    ...startingValues(stack),
    ...setupValues(e, stack),
    ...(stack === "hub" ? { AuthorityGeneration: "01" } : {}),
    ...(stack === "hubGlobal" ? { ReconHubRegion: "" } : {}),
    ...(templateParams(stack).has("InstallId") ? { InstallId: ENV.INSTALL_ID } : {}),
  };
  if (id === "A10b") params.EdgeDeletionProtection = "on";
  if (stack === "edge") {
    const resolved = await resolveSources(
      {
        aws: e.aws,
        account: ACCOUNT,
        region: ENV.AWS_REGION,
        partition: "aws",
        hosting: "eks",
        answers: Answers.parse({
          v: 2,
          region: ENV.AWS_REGION,
          zone: "warden.example.com",
          cluster: "prod-eks",
          whereDnsLives: "elsewhere",
          firstOperatorEmail: ENV.OWNER_EMAIL,
          stateRetentionDays: "30",
          watchScope: "this-account",
        }),
      },
      new Set(["consoleTargetNaming"]),
    );
    const mode = resolved.values.get("consoleTargetNaming");
    if (!mode) throw new Error("could not resolve the edge naming mode");
    params.ConsoleTargetNaming = mode;
  }
  const act = actOf(id);
  const region = act.stack?.region ?? ENV.HOME_REGION;
  const name = GATE_STACK_NAMES[stack];
  const file = `${name}.yaml`;
  const bytes = e.world.rel.contents.get(file);
  if (!bytes) return { out: { state: "refused", code: "BOOTSTRAP_TEMPLATE_UNREAD" }, lines, journal: [] };
  const templateSha256 = createHash("sha256").update(bytes).digest("hex");
  const location = {
    account: ACCOUNT,
    installId: ENV.INSTALL_ID,
    storeRegion: ENV.HOME_REGION,
    stack: name,
    sha256: templateSha256,
  };
  const { key } = deploymentTemplateLocation({ ...location, version: "" });
  if (!e.world.release.latest(key)) e.world.putBytes(e.world.release, key, Buffer.from(bytes));
  const templateVersion = e.world.release.latest(key)?.versionId ?? "";
  const templateUrl = deploymentTemplateLocation({ ...location, version: templateVersion }).url;
  const { reads, cfn, door } = approvedEstate(e, region, templateParams(stack));
  const journal = options.journal ?? memoryJournal().journal;
  let observedAt = at();
  const deps = {
    aws: reads,
    journal,
    verify: (row: Parameters<typeof checkResult>[0]) => Promise.resolve(checkResult(row, "done")),
    now: () => new Date(Math.max(at(), observedAt)),
    sleep: (ms: number) => {
      observedAt += ms;
      return Promise.resolve();
    },
    out: (line: string) => lines.push(line),
    confirmExecute: () => {
      options.beforeExecute?.();
      return Promise.resolve(true);
    },
  };
  const planned = await preparePlan(deps, { act, parameters: params, templateUrl, templateSha256 });
  if (!planned.ok)
    return {
      out: { state: "refused", code: "PLAN_UNREAD" },
      lines: [...lines, ...planned.lines],
      journal: journal.lines(),
    };
  const issuedAt = options.issuedAt ?? at();
  const approvedSilence =
    planned.prepared.changeSetType === "CREATE"
      ? String(Math.floor(at() / 1000))
      : (e.world.stacks.get(name)?.params[SILENCE_COUNTS_FROM] ?? "0");
  const prepared =
    options.prepared ??
    (await initialDeploymentPlan(
      planned.prepared,
      name === STACK_NAMES.hub ? { ...params, [SILENCE_COUNTS_FROM]: approvedSilence } : params,
      () => Promise.resolve(e.world.stacks.get(name)?.params ?? null),
    ));
  if (!prepared) throw new Error("the initial stack changed");
  options.onPrepared?.(prepared);
  const windowSeconds = setupSessionWindow(15);
  const scope: BootstrapDeploymentScope = {
    account: ACCOUNT,
    homeRegion: ENV.HOME_REGION,
    region,
    installId: ENV.INSTALL_ID,
    hosting: "eks",
    stack: name,
    name: prepared.changeSetName,
    plannedStackId: prepared.stackId,
    templateVersion,
    templateSha256,
    windowSeconds,
    session: { issuedAt, deadline: issuedAt + windowSeconds * 1000 },
    ...(options.walk ? { walkProof: () => undefined } : {}),
  };
  let proposalDir = proposalJournals.get(e);
  if (!proposalDir) {
    proposalDir = makeTempDir("walk-proposals-");
    proposalJournals.set(e, proposalDir);
  }
  // The fixture's provider records its acceptance at the same clock as the issuing session.
  e.world.reviewCreatedAt = new Date(at()).toISOString();
  const proposalJournal = bootstrapChangeSetReceipts(proposalDir);
  const stackOps = bootstrapStackOps(
    door,
    { ...scope, proposalJournal },
    () => Promise.resolve(options.ledger?.() ?? "pre_genesis"),
    at,
    cfn,
  );
  const result = await executeAct({ ...deps, stackOps }, prepared, {
    approvedBy: "flags",
    approvedPlanSha256: prepared.planSha256,
  });
  const out =
    result.state === "done" || result.state === "already"
      ? { ...result, state: "applied", stack: name }
      : {
          ...result,
          state: "refused",
          code: result.state === "failed" ? result.reason.split(" ").at(-1) : result.state,
        };
  return { out, lines, journal: journal.lines() };
}

export function walkGateBindings(e: BootstrapEstate, at: () => number) {
  const name = GATE_STACK_NAMES.gate;
  const region = ENV.HOME_REGION;
  const { reads, cfn, door } = approvedEstate(e, region, templateParams("gate"));
  const contents = e.world.rel.contents.get(`${name}.yaml`);
  if (!contents) throw new Error("no Gate template in the verified fixture");
  const templateSha256 = createHash("sha256").update(contents).digest("hex");
  const location = {
    account: ACCOUNT,
    installId: ENV.INSTALL_ID,
    storeRegion: region,
    stack: name,
    sha256: templateSha256,
  };
  const { key } = deploymentTemplateLocation({ ...location, version: "" });
  e.world.putBytes(e.world.release, key, Buffer.from(contents));
  const templateVersion = e.world.release.latest(key)?.versionId ?? "";
  const windowSeconds = setupSessionWindow(15);
  return runA06c({
    aws: reads,
    gate: null,
    initial: {
      url: deploymentTemplateLocation({ ...location, version: templateVersion }).url,
      region,
      verifyInputs: () => {
        const current = e.world.stacks.get(name);
        return Promise.resolve(current ? { stackId: current.id } : { refusal: "test Gate stack is missing" });
      },
      issue: (change, plannedStackId) =>
        Promise.resolve(
          bootstrapStackOps(
            door,
            {
              account: ACCOUNT,
              homeRegion: region,
              region,
              installId: ENV.INSTALL_ID,
              hosting: "eks",
              stack: name,
              name: change,
              templateSha256,
              templateVersion,
              plannedStackId,
              windowSeconds,
              session: { issuedAt: at(), deadline: at() + windowSeconds * 1000 },
            },
            () => Promise.resolve("pre_genesis"),
            at,
            cfn,
          ),
        ),
    },
    releaseSha256: e.releaseSha256,
    confirm: async () => true,
    sleep: () => Promise.resolve(),
  });
}
