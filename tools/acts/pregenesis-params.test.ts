import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { readParamsManifest } from "../../src/authority/kernel/kinds/install-params.js";
import { manifestJson } from "../../src/authority/kernel/kinds/release-adopt.js";
import { FACT_PARAMETERS, type GateStack } from "../../src/gate/api.js";
import { administratorNetworkFacts, bootstrapSilenceCountsFrom, planParams } from "../../src/gate/apply/params.js";
import { PRE_GENESIS_STACKS } from "../../src/gate/mode.js";
import { SILENCE_COUNTS_FROM } from "../../src/install/contract.js";
import type { Json } from "../../src/release/canon.js";
import { parseTemplateStrict } from "../../src/release/canon.js";
import { ANSWER_KEYS, Answers } from "../../src/setup/answers.js";
import { bindCatalogue, CatalogueFile } from "../../src/setup/catalogue.js";
import { EMPTY_RESOLUTION, type Resolution } from "../../src/setup/resolve.js";
import type { ParameterSource } from "../../src/setup/sources.js";
import { parametersFor } from "../../src/setup/walk.js";
import { paramsJson } from "../param-class.js";
import { ROOT } from "../plan.js";
import { shippedTemplate } from "../release/shipped.js";
import { releaseTemplates } from "../release/tree.js";
import { ACT_SPECS, buildCatalogue } from "./index.js";

// The setup request each stack act sends the gate before genesis, built the way setup builds it (the released act
// catalogue, every read the act names answered), planned by the gate's own planParams against the released params.json
// and template, as the head plans it inside the bootstrap window.

const shipped = new Map(
  releaseTemplates().map((name) => [name, shippedTemplate(readFileSync(resolve(ROOT, "infra/cloudformation", name)))]),
);
const manifest = readParamsManifest(manifestJson(paramsJson([...shipped].map(([name, bytes]) => ({ name, bytes })))));
const catalogue = buildCatalogue({ release: "v0.0.0-test" });
const bound = bindCatalogue(CatalogueFile.parse(JSON.parse(JSON.stringify(catalogue))), {
  account: "444455556666",
  region: "eu-central-1",
});
const answers = Answers.parse({
  v: 1,
  region: "eu-central-1",
  zone: "wardensec.example.com",
  cluster: "demo-cluster",
  whereDnsLives: "elsewhere",
  alertEmail: "you@example.com",
  releaseBucket: "wardensec-releases-444455556666",
  release: "v0.0.0-test",
  repositoryUrl: "",
  firstOperatorEmail: "you@example.com",
  trailLogGroupName: "/aws/cloudtrail/org",
  wardensecSourceAddressPrefix: "10.42.7.",
  stateRetentionDays: "30",
  watchScope: "this-account",
  consoleProvider: "alb-cognito",
  nodeGroupName: "wardensec",
});

type Params = Record<string, { Type?: string; Default?: unknown }>;
const paramsOf = (template: Json): Params => ((template as { Parameters?: Params }).Parameters ?? {}) as Params;

/** A read value of the shape the gate takes for the parameter: a public SSM path, a commitment, else plain text. */
function readValue(name: string, spec: { Type?: string; Default?: unknown } | undefined): string {
  if (spec?.Type?.startsWith("AWS::SSM::Parameter::Value") === true && typeof spec.Default === "string")
    return spec.Default;
  if (spec?.Type === "CommaDelimitedList" && typeof spec.Default === "string") return spec.Default;
  if (name === "GenesisCommitment") return "c".repeat(64);
  // Before the first signature the keeper's management-read opt-in reads its fallback; the gate refuses any other.
  if (name === "ReconEnabled") return "no";
  return `read-${name}`;
}

const stackActs = ACT_SPECS.filter(
  (s) => s.stack !== undefined && (PRE_GENESIS_STACKS as readonly string[]).includes(s.stack.nameKey),
);

describe("every stack step's first-install request, planned by the install service before the first signature", () => {
  it("covers every stack the install service plans before the first signature that a step submits", () => {
    const submitted = new Set<string>(stackActs.map((s) => s.stack?.nameKey ?? ""));
    // The gate stack is planned only from its own live parameters (A02 creates it; A06c carries them back).
    expect(PRE_GENESIS_STACKS.filter((s) => s !== "gate" && !submitted.has(s))).toEqual([]);
    expect(manifest).not.toBeNull();
    expect(bound.ok).toBe(true);
  });

  it.each(
    stackActs.flatMap((s) =>
      ["", "V2"].map((generation) => [s.id, s.stack?.nameKey as GateStack, generation] as const),
    ),
  )(
    "%s: the install service plans the %s stack for deploy generation %j with no parameter left unread",
    (id, stack, generation) => {
      if (!bound.ok || manifest === null) throw new Error("the catalog or params.json did not load");
      const act = bound.catalogue.acts.find((a) => a.id === id);
      const file = act?.stack?.templateFile;
      const bytes = file === undefined ? undefined : shipped.get(file);
      if (act === undefined || bytes === undefined) throw new Error(`${id} names no released template`);
      const template = parseTemplateStrict(bytes);
      const declared = paramsOf(template);
      const sources = (bound.catalogue.parameters.get(id) ?? []).filter(
        (p) => !(ANSWER_KEYS as readonly string[]).includes(p.from),
      );
      const resolution: Resolution = {
        ...EMPTY_RESOLUTION,
        // A kept value is the template's default on a first install (src/setup/sources.ts KEPT_SOURCE); every other
        // source answers a read.
        values: new Map<ParameterSource, string>(
          sources.map((p) => {
            const dflt = declared[p.name]?.Default;
            return [
              p.from,
              p.from.startsWith("kept.") && typeof dflt === "string" ? dflt : readValue(p.name, declared[p.name]),
            ];
          }),
        ),
      };
      const typed = Object.fromEntries(
        (bound.catalogue.typed.get(id) ?? []).map((name) => [name, readValue(name, declared[name])]),
      );
      const versions = {
        helperCodeVersion: "v-helper",
        responderCodeVersion: "v-responder",
        signerCodeVersion: "v-signer",
      };
      const all = parametersFor({
        catalogue: bound.catalogue,
        act,
        answers,
        capabilitiesSha256: "d".repeat(64),
        versions,
        resolution,
        extra: typed,
      });
      const requested = Object.fromEntries(Object.entries(all).filter(([k]) => !FACT_PARAMETERS.includes(k)));
      const facts = {
        ...administratorNetworkFacts(stack, {}),
        InstallId: "abcdefgh",
        DeployRoleSuffix: generation,
        ReleaseBucket: "wardensec-release-444455556666-abcdefgh",
        AuthorityBucket: "",
        [SILENCE_COUNTS_FROM]: bootstrapSilenceCountsFrom(null, undefined, Date.UTC(2026, 10, 19)),
      };
      const own = Object.fromEntries(Object.entries(facts).filter(([k]) => Object.hasOwn(declared, k)));
      const plan = planParams({
        stack,
        template,
        target: manifest,
        adopted: null,
        targetAdopted: true,
        mode: "pre_genesis",
        requested: { ...requested, ...own },
        live: null,
        derive: () => ({ ok: false, notRead: "before the first signature a derived value is the request's" }),
        signed: () => null,
        derivedFromRequest: true,
      });
      expect(plan.ok ? [] : plan.refusals).toEqual([]);
    },
  );
});

it("uses only the administrator's recorded group for each pre-genesis stack", () => {
  const gate = {
    AdministratorNodeSecurityGroupId: "approved-node",
    AdministratorChecksSecurityGroupId: "approved-checks",
    AdministratorAlbSecurityGroupId: "approved-alb",
    AdministratorConsoleSecurityGroupId: "approved-console",
  };
  expect(administratorNetworkFacts("cluster", gate)).toEqual({ AdministratorNodeSecurityGroupId: "approved-node" });
  expect(administratorNetworkFacts("hub", gate)).toEqual({ AdministratorChecksSecurityGroupId: "approved-checks" });
  expect(administratorNetworkFacts("edge", gate)).toEqual({
    AdministratorAlbSecurityGroupId: "approved-alb",
    AdministratorConsoleSecurityGroupId: "approved-console",
  });
  expect(administratorNetworkFacts("gate", gate)).toEqual({});
});
