import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse as parseYaml, stringify as toYaml } from "yaml";
import type { ConverseInput, ConverseReply } from "../../awslite/svc/bedrock-runtime.js";
import { chartValues, readChart, renderChart } from "../../chart/render.js";
import { notFound } from "../../collectors/aws/__fixtures__/context.js";
import { WARDEN_IMAGE, wardenPod } from "../../collectors/k8s/__fixtures__/cluster.js";
import { makeEstate } from "../../config/__fixtures__/estate.js";
import { loadConfig, NEEDS_RUN } from "../../config/load.js";
import { createObsLogger } from "../../log.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import { type EmberRegistry, ModelsLock } from "../../model/config.js";
import { chartFilesOf } from "../../release/blob.js";
import { installImageRepositoryUri } from "../../release/image-source.js";
import type { FollowupPorts } from "../agents/followup.js";
import { ALWAYS_DUE, type RunGate, type RunStages, runLifecycle } from "../lifecycle.js";
import { buildStages } from "../stages.js";
import type { TriggerCall } from "../tick.js";
import {
  deterministicRandom,
  ENV,
  ESTATE_CONFIG_YAML,
  ESTATE_EDGE,
  type Estate,
  HOME_REGION,
  HUB,
  IMAGE_DIGEST,
  installAwsMocks,
  makeOfflineEstate,
} from "./estate.js";

// the offline estate run through the production stages (buildStages, runLifecycle) into the in-memory state bucket,
// with the agents off or on behind a fake model. The case index, its pointer and the console's live snapshot these runs
// write are what the acceptance tests read back.

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const LOCK_TEXT = readFileSync(`${ROOT}models.lock`, "utf8");
const LOCK = ModelsLock.parse(JSON.parse(LOCK_TEXT));
export const LIVE_INSTANCE = "wardensec";
const log = createObsLogger({ level: "silent" });
const MODELS = {
  lead: callIdOf(LOCK, "lead"),
  triage: callIdOf(LOCK, "triage"),
  hunt: callIdOf(LOCK, "hunt"),
  refuter: callIdOf(LOCK, "refuter"),
};

// A triage item's schema carries `verdicts`: the fake calls its first unit "needs a look", every other turn just ends.
function reply(input: ConverseInput): ConverseReply {
  const triage = JSON.stringify(input.schema).includes('"verdicts"');
  return {
    turn: {
      queries: [],
      reads: [],
      claims: [],
      ...(triage ? { verdicts: [{ unit: "u1", call: "needs_look", because: [] }] } : {}),
      done: true,
    },
    turnStatus: "ok",
    turnId: "tu1",
    stopReason: "tool_use",
    usage: {
      inputTokens: 1000,
      outputTokens: 40,
      totalTokens: 1040,
      cacheReadInputTokens: 0,
      cacheWriteInputTokens: 0,
    },
    latencyMs: 1,
    attempts: 1,
    requestId: null,
  };
}

const NO_READS: FollowupPorts = {
  lookupEvents: () => Promise.resolve({ events: [] }),
  insights: () => Promise.reject(new Error("FOLLOWUP_NOT_WIRED")),
  iamEntity: () => Promise.resolve({ evidence: [] }),
  simulate: () => Promise.resolve({ evidence: [] }),
  sweepCache: () => ({ evidence: [] }),
  storedEvents: () => [],
  lookupSlack: () => 0,
  keyed: (v) => v,
};

export interface LiveRunOptions {
  /** Sign models for every role and answer every model call from a fake that ends each turn. */
  readonly agents?: boolean;
  readonly embers?: { registry: EmberRegistry; fixture: string };
  /** A run after the first one of a cadence (the gate is always due). */
  readonly again?: boolean;
  readonly gate?: RunGate;
  readonly caseWriter?: "held" | "overlap";
  /** An install id with signed hub facts, which require eight base32 characters. */
  readonly instance?: string;
  /** the hourly companion's ConfigMap instead of the daily run's. */
  readonly profile?: "log";
  /** A change check a tick started (with `profile: "log"`): it reads the lane's objects for its events. */
  readonly tick?: TriggerCall;
  /** The account and organization configuration rendered for this scanner. */
  readonly watchConfig?: { readonly accounts: unknown; readonly org: unknown };
  /** The hostnames of the install's console and signing page: the scan checks a signed request against the second. */
  readonly hosts?: { readonly hostname: string; readonly signing_hostname: string };
  /** A logger to read the run's lines back from; absent, a silent one. */
  readonly log?: ReturnType<typeof createObsLogger>;
  /** Stage dependencies over the estate's own, such as a signed ledger as the authority source. */
  readonly deps?: Partial<Parameters<typeof buildStages>[0]>;
  /** The production stages, wrapped: a stage that runs past its wall, say. */
  readonly around?: (stages: RunStages) => RunStages;
}

export async function liveRun(estate: Estate, index: number, o: LiveRunOptions = {}) {
  installAwsMocks(estate.clock, estate.scenario);
  const paths = makeEstate({
    modelsLock: LOCK_TEXT,
    ...(o.embers === undefined ? {} : { embers: o.embers.fixture }),
    config: [
      o.watchConfig === undefined ? ESTATE_CONFIG_YAML : toYaml({ ...parseYaml(ESTATE_CONFIG_YAML), ...o.watchConfig }),
      ...(o.hosts === undefined ? [] : [toYaml({ console: { ...o.hosts } })]),
      ...(o.profile === "log" ? ["scan:\n  profile: log\n"] : []),
      ...(o.instance === undefined ? [] : [`instance_id: ${o.instance}\n`]),
    ].join(""),
  });
  const deps = estate.deps(index);
  const namespace = "/apis/batch/v1/namespaces/wardensec";
  const loaded = loadConfig({ paths, env: {}, needs: NEEDS_RUN });
  const packedChart = process.env.WD_CASE_NOTICE_PACKED_CHART;
  const archive = packedChart === undefined ? null : readFileSync(packedChart);
  const chart =
    archive === null
      ? readChart(`${ROOT}charts/wardensec`)
      : chartFilesOf(archive, createHash("sha256").update(archive).digest("hex"));
  const values = chartValues(chart) as {
    aws: { installId: string };
    image: { ref: string };
    admission: { allowedImageRefsBySa: Record<string, string[]> };
  };
  const fixtureId = loaded.config.instance_id;
  if (/^[a-z2-7]{8}$/.test(fixtureId)) values.aws.installId = fixtureId;
  const image =
    archive === null
      ? WARDEN_IMAGE
      : `${installImageRepositoryUri(HUB, HOME_REGION, values.aws.installId)}@${IMAGE_DIGEST}`;
  values.image.ref = image;
  for (const sa of Object.keys(values.admission.allowedImageRefsBySa))
    values.admission.allowedImageRefsBySa[sa] = [image];
  const docs = renderChart(chart, values).objects as {
    kind: string;
    metadata: { name: string };
    spec: {
      jobTemplate: {
        spec: {
          template: {
            metadata?: { annotations?: Record<string, string> };
            spec: {
              containers: {
                env: { name: string; value?: string; valueFrom?: { fieldRef?: { fieldPath?: string } } }[];
              }[];
            };
          };
        };
      };
    };
  }[];
  const scheduled = docs
    .filter((o) => o.kind === "CronJob")
    .map((o) => ({
      ...o,
      metadata: { ...o.metadata, uid: o.metadata.name, resourceVersion: "1" },
    }));
  const scanner = scheduled.find((o) => o.metadata.name === "wardensec");
  if (scanner === undefined) throw new Error("scanner CronJob was not rendered");
  const podSpec = scanner.spec.jobTemplate.spec.template.spec;
  const pod = wardenPod();
  const uid = "fixture-scanner-pod";
  const livePod = {
    ...pod,
    metadata: {
      ...(pod.metadata as object),
      annotations: scanner.spec.jobTemplate.spec.template.metadata?.annotations,
      uid,
      ownerReferences: [{ kind: "Job", uid: "scanner-job", controller: true }],
    },
    spec: podSpec,
    status: { phase: "Running", containerStatuses: [{ name: "container", imageID: image }] },
  };
  const job = {
    metadata: {
      uid: "scanner-job",
      ownerReferences: [{ kind: "CronJob", uid: scanner.metadata.uid, controller: true }],
    },
    spec: { template: { spec: podSpec } },
  };
  estate.transport
    .set(`${namespace}/cronjobs`, scheduled)
    .set(`${namespace}/jobs`, [
      job,
      ...(o.caseWriter === "overlap"
        ? [
            {
              metadata: { name: "predecessor", uid: "predecessor" },
              spec: {
                template: {
                  spec: {
                    serviceAccountName: "wardensec",
                    containers: [{ image: `predecessor@sha256:${"a".repeat(64)}` }],
                  },
                },
              },
            },
          ]
        : []),
    ])
    .set("/api/v1/namespaces/wardensec/pods", [livePod]);
  const ns = docs.find((obj) => obj.kind === "Namespace" && obj.metadata.name === "wardensec");
  if (!ns) throw new Error("The chart has no namespace.");
  estate.transport.objects.set("/api/v1/namespaces/wardensec", {
    ...ns,
    metadata: { ...ns.metadata, resourceVersion: "7" },
  });
  for (const [kind, path] of [
    ["ValidatingAdmissionPolicy", "validatingadmissionpolicies"],
    ["ValidatingAdmissionPolicyBinding", "validatingadmissionpolicybindings"],
  ]) {
    const object = docs.find((o) => o.kind === kind && o.metadata.name === "wardensec-images");
    if (object === undefined) throw new Error("images policy or binding was not rendered");
    const key = `/apis/admissionregistration.k8s.io/v1/${path}/wardensec-images`;
    if (o.caseWriter === "held") estate.transport.objects.delete(key);
    else {
      // Older scan fixtures use a synthetic instance id outside the chart's install-id grammar.
      const metadata = object.metadata as {
        name: string;
        labels: Record<string, string>;
        annotations?: Record<string, string>;
      };
      estate.transport.objects.set(key, {
        ...object,
        metadata: {
          ...metadata,
          labels: { ...metadata.labels, "wardensec.ai/install-id": fixtureId },
          ...(metadata.annotations === undefined
            ? {}
            : {
                annotations: { ...metadata.annotations, "wardensec.ai/case-notice-writer": fixtureId },
              }),
          resourceVersion: "1",
        },
      });
    }
  }
  const writerEnv = Object.fromEntries(
    (podSpec.containers[0]?.env ?? [])
      .filter((e) => e.name.startsWith("WARDEN_CASE_NOTICE_"))
      .map((e) => [e.name, e.value ?? (e.valueFrom?.fieldRef?.fieldPath === "metadata.uid" ? uid : undefined)]),
  );
  // An estate with a console endpoint: the config names its load balancer and the two ranges of its subnets.
  const config =
    estate.scenario.edgeEnis === undefined
      ? loaded
      : {
          ...loaded,
          config: {
            ...loaded.config,
            console: {
              ...loaded.config.console,
              edge: {
                ...loaded.config.console.edge,
                alb_arn: ESTATE_EDGE.alb_arn,
                setup_secret_name: `wardensec/${fixtureId}/bootstrap-operator`,
                edge_subnet_cidrs: [...ESTATE_EDGE.edge_subnet_cidrs],
              },
            },
          },
        };
  // Agents off is a signed `off` for every role: an unsigned role takes its preferred model's route and runs.
  const models = o.agents === true ? MODELS : { lead: "off", triage: "off", hunt: "off", refuter: "off" };
  const signed = {
    ...config,
    policy: {
      ...config.policy,
      agents: { ...config.policy.agents, models },
      ...(o.embers === undefined ? {} : { assets: { ...config.policy.assets, embers: o.embers.registry } }),
    },
  };
  const built = buildStages({
    ...deps,
    setupSecretReads: () => ({ describeSecret: () => Promise.reject(notFound("ResourceNotFoundException")) }),
    ...o.deps,
    ...(o.agents === true
      ? {
          agents: {
            converse: () => Promise.resolve(async (input: ConverseInput) => reply(input)),
            followup: () => NO_READS,
            ...o.deps?.agents,
          },
        }
      : {}),
  });
  return await runLifecycle({
    config: signed,
    log: o.log ?? log,
    env: { ...ENV, ...writerEnv },
    paths,
    clock: estate.clock,
    random: deterministicRandom("live"),
    ...built,
    ...(o.around === undefined ? {} : { stages: o.around(built.stages) }),
    ...(o.again === true ? { gate: ALWAYS_DUE } : {}),
    ...(o.gate === undefined ? {} : { gate: o.gate }),
    ...(o.tick === undefined
      ? {}
      : {
          gate: () => Promise.resolve({ run: true, trigger: "tick", sentence: "A tick asked." }),
          lane: o.tick,
        }),
  });
}

/**
 * A baseline run, then an hour later the plants arrive and the second run finds the attack. The plants are made half an
 * hour before the second run, after the install began watching: what came before it is history and makes no case.
 */
export async function attackedEstate(o: Pick<LiveRunOptions, "agents" | "around"> = {}) {
  const estate = makeOfflineEstate();
  const first = await liveRun(estate, 1, { ...(o.agents === undefined ? {} : { agents: o.agents }) });
  estate.clock.advance(60 * 60 * 1000);
  estate.scenario.plants = true;
  estate.scenario.planted_at = new Date(estate.clock.now() - 30 * 60 * 1000).toISOString();
  const attacked = await liveRun(estate, 2, { ...o, again: true });
  return { estate, first, attacked };
}
