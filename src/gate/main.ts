// First import: the kernel captures its crypto and buffer references before any third-party module evaluates
// (tools/entry-order.test.ts); src/obs/boot.ts then refuses a debug variable and guards stdout and stderr.
import "../authority/kernel/intrinsics.js";
import "../obs/boot.js";
import { createHash } from "node:crypto";
import { readGenesis } from "../authority/kernel/genesis.js";
import { parseEnvelope, recordKey } from "../authority/kernel/record.js";
import type { DefendPlanRequest } from "../install/defend-plan-request.js";
import type { DeploymentRequest } from "../install/deployment-request.js";
import type { RuntimePublication } from "../runtime/ecs-runtime-inputs.js";
import { type InstallHosting, installHosting } from "../verifier/inputs.js";
import {
  deployWindowBusy,
  GateResponse,
  type GateStack,
  parseGateRequest,
  type ReleaseRefAnswer,
  refused,
  STACKS,
} from "./api.js";
import { type AuthorityListing, type GateVariables, gateMode, opAllowed } from "./genesis.js";
import type { ReadbackAsk } from "./readback.js";

// The gate never runs as Warden's own identity: it is its own function with its own role, builds no AWS client and
// reads no credential. An operation whose port is not passed in answers GATE_OP_UNAVAILABLE: the gate fails closed and
// never half-does a write.

/** The only variables the gate reads. */
export const GATE_ENV = [
  "GENESIS_HASH",
  "RELEASE_BUCKET",
  "AUTHORITY_BUCKET",
  "CLUSTER_ARN",
  "HOSTING",
  "INSTALL_ID",
  "HOME_REGION",
  "DEPLOY_ROLE_SUFFIX",
  // Optional: empty before setup sets the owner address.
  "OWNER_EMAIL",
] as const;

export interface GateConfig extends GateVariables {
  readonly releaseBucket: string;
  /** The owner address, or "" before setup sets it. */
  readonly ownerEmail: string;
  readonly clusterArn: string;
  readonly installedHosting: InstallHosting;
  readonly installId: string;
  readonly homeRegion: string;
  readonly deployRoleSuffix?: "V2";
}

const HEX64 = /^[0-9a-f]{64}$/;
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;
const OWNER_EMAIL = /^[^@\s"]{1,64}@[a-z0-9.-]{1,253}$/;
const INSTALL_ID = /^[a-z2-7]{8}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-\d{1,2}$/;
const CLUSTER_ARN = /^arn:aws:eks:[a-z]{2}(-[a-z]+)+-\d{1,2}:\d{12}:cluster\/[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;

export class GateConfigError extends Error {}

/** The head's answer to kube.plan and kube.apply on an install with no cluster. */
export const NO_CLUSTER_WORDS =
  "this install runs on ECS and has no Kubernetes cluster, so the install service applies no chart to one";

/** The gate's configuration from its environment. A malformed value is an error, never read as absent. */
export function readGateConfig(env: Readonly<Record<string, string | undefined>>): GateConfig {
  const v = (name: (typeof GATE_ENV)[number]) => env[name] ?? "";
  const need = (name: (typeof GATE_ENV)[number], re: RegExp, optional: boolean): string => {
    const value = v(name);
    if (value === "" && optional) return "";
    if (!re.test(value)) throw new GateConfigError(`${name} is not well formed`);
    return value;
  };
  const installedHosting = installHosting(env.HOSTING);
  const clusterArn = need("CLUSTER_ARN", CLUSTER_ARN, !installedHosting.hasCluster);
  const homeRegion = need("HOME_REGION", REGION, false);
  const deployRoleSuffix = need("DEPLOY_ROLE_SUFFIX", /^V2$/, true);
  if (installedHosting.hasCluster ? clusterArn.split(":")[3] !== homeRegion : clusterArn !== "")
    throw new GateConfigError("CLUSTER_ARN disagrees with the installed hosting or home Region");
  return {
    genesisHash: need("GENESIS_HASH", HEX64, true),
    releaseBucket: need("RELEASE_BUCKET", BUCKET, false),
    authorityBucket: need("AUTHORITY_BUCKET", BUCKET, true),
    clusterArn,
    installedHosting,
    installId: need("INSTALL_ID", INSTALL_ID, false),
    homeRegion,
    ...(deployRoleSuffix === "V2" ? { deployRoleSuffix } : {}),
    ownerEmail: need("OWNER_EMAIL", OWNER_EMAIL, true),
  };
}

/** The authority bucket's reads the mode needs: a strongly consistent listing and one object. */
export interface AuthorityReader {
  /** Every key under `prefix` (ListObjectsV2, strongly consistent). */
  listKeys(prefix: string): Promise<readonly string[]>;
  get(key: string): Promise<Uint8Array | null>;
}

/**
 * What the listing shows at position 0. A position-0 object that is not a verifiable genesis is not "no genesis": the
 * gate cannot be pre-genesis over it, so it reads as unreadable and the mode is degraded.
 */
export async function authorityListing(reader: AuthorityReader): Promise<AuthorityListing> {
  try {
    const key = recordKey(0);
    const keys = await reader.listKeys(key);
    if (!keys.includes(key)) return { read: true, genesis: null };
    const raw = await reader.get(key);
    if (raw === null) return { read: false };
    const env = parseEnvelope(raw, { source: "hub", key });
    if (!env.ok) return { read: false };
    const g = readGenesis(env.record.body_c14n);
    if (!g.ok) return { read: false, refusal: g.reason };
    const hash = createHash("sha256").update(raw).digest("hex");
    return { read: true, genesis: { hash, authority_bucket: g.facts.authority_bucket } };
  } catch {
    return { read: false };
  }
}

export interface GateDeps {
  readonly config: GateConfig;
  /** Reads the authority bucket named by the configuration; absent while it is empty. */
  readonly authority: AuthorityReader | null;
  /** While AUTHORITY_BUCKET is empty, the first-generation bucket, so a genesis there is never read as pre-genesis. */
  readonly firstGeneration?: AuthorityReader | null;
  readonly reconcile?: () => Promise<GateResponse>;
  /** After genesis: `plan` of one stack against a verified release, `apply` of a stored plan by its hash. */
  readonly plan?: (r: StackPlanAsk) => Promise<GateResponse>;
  readonly apply?: (plan_sha256: string) => Promise<GateResponse>;
  readonly deploy?: (request: DeploymentRequest) => Promise<GateResponse>;
  readonly defendPlan?: (archives: DefendPlanRequest) => Promise<GateResponse>;
  /** In either mode: deletes the change set of a stored plan its caller will not apply. */
  readonly discard?: (plan_sha256: string) => Promise<GateResponse>;
  /** Before genesis, inside the bootstrap window, for the stacks a first install creates. */
  readonly bootstrapPlan?: (r: StackPlanAsk) => Promise<GateResponse>;
  readonly bootstrapApply?: (plan_sha256: string, stillPreGenesis: () => Promise<boolean>) => Promise<GateResponse>;
  /** Narrows GateBootstrap once the window has lapsed. Absent: the sweep answers empty. */
  readonly bootstrapSweep?: () => Promise<GateResponse>;
  /** Inside the bootstrap window only: after genesis the chart moves only by release.adopt. */
  readonly bootstrapKubePlan?: (r: { release_sha256: string; index_chain: readonly string[] }) => Promise<GateResponse>;
  readonly bootstrapKubeApply?: (
    plan_sha256: string,
    phase: "union" | "narrow",
    stillPreGenesis: () => Promise<boolean>,
    resumeOnly?: true,
  ) => Promise<GateResponse>;
  /** In either mode: the live images policy's lists, read through the hands (A11's narrow observed). Writes nothing. */
  readonly kubeAdmission?: (release: string | undefined, founded: boolean) => Promise<GateResponse>;
  readonly sweep?: () => Promise<GateResponse>;
  /** The deploy window's rings, in every mode and before anything else of the op; each never refuses. */
  readonly frozenWindow?: (
    sweep: boolean,
    defendPoll?: boolean,
  ) => Promise<"frozen" | "ambiguous" | { stage: "prepare" | "activate" } | null>;
  readonly ring?: () => Promise<void>;
  readonly sweepRing?: () => Promise<void>;
  /** The verified adoption and the one before it, for `status`; unread, status names neither and never refuses. */
  readonly rollback?: (sha: string, phase: "plan" | "apply") => Promise<GateResponse>;
  readonly runtime?: () => Promise<GateResponse>;
  readonly adoption?: () => Promise<{ adopted: ReleaseRefAnswer | null; previous_adopted: ReleaseRefAnswer | null }>;
  /** After genesis: the A17 readback, recorded once through the hub stack (readback.ts). */
  readonly readback?: (r: ReadbackAsk) => Promise<GateResponse>;
  readonly previewDefend?: (targets: readonly string[]) => Promise<GateResponse>;
}

/** A `plan` request as the head hands it on: the stack by its key. */
export interface StackPlanAsk {
  readonly release_sha256: string;
  readonly index_chain: readonly string[];
  readonly stack: GateStack;
  readonly instance?: string;
  readonly keeper_params: Readonly<Record<string, string>>;
  /** A preview: read and not applied; its change set is deleted once read. */
  readonly preview?: true;
  readonly runtime_publication?: RuntimePublication;
}

/** The head's handler: untrusted event in, strict answer out. */
export function createGate(deps: GateDeps): (event: unknown) => Promise<GateResponse> {
  return async (event) => {
    const parsed = parseGateRequest(event);
    if (!parsed.ok) return GateResponse.parse(refused(null, parsed.code, parsed.detail));
    const { op } = parsed.request;
    let held: Awaited<ReturnType<NonNullable<GateDeps["frozenWindow"]>>> | undefined;
    try {
      held =
        op === "status" ? null : await deps.frozenWindow?.(op === "sweep" || op === "reconcile", op === "defend.plan");
    } catch {
      return GateResponse.parse(
        refused(op, "GATE_FOLD_DEGRADED", "The deployment window could not be verified. No deployment was started."),
      );
    }
    if (held) {
      if (typeof held === "object" && op === "defend.plan")
        return GateResponse.parse({
          ok: true,
          op,
          plan: { state: "waiting", stage: held.stage, target: "wardensec-defend", reason: "receipt" },
        });
      return GateResponse.parse(deployWindowBusy(op, held === "ambiguous" ? held : "frozen"));
    }
    // A window nothing holds closes on every ring, whatever the ledger reads: it needs no fold.
    try {
      if (op === "reconcile") await deps.ring?.();
      if (op === "sweep") await deps.sweepRing?.();
    } catch {
      if (op === "sweep")
        return GateResponse.parse(refused(op, "GATE_FOLD_DEGRADED", "Deploy-window cleanup could not be confirmed."));
    }
    const readMode = async () => {
      const listing =
        deps.config.authorityBucket === "" || deps.authority === null ? null : await authorityListing(deps.authority);
      const first =
        deps.config.authorityBucket === "" && deps.firstGeneration !== undefined && deps.firstGeneration !== null
          ? await authorityListing(deps.firstGeneration)
          : null;
      return gateMode(deps.config, listing, first);
    };
    const mode = await readMode();
    if (!opAllowed(op, mode)) {
      const detail = mode.mode === "degraded" ? mode.detail : "not allowed in this mode";
      return GateResponse.parse(refused(op, "GATE_FOLD_DEGRADED", detail));
    }
    if (op === "status") {
      let adoption: { adopted: ReleaseRefAnswer | null; previous_adopted: ReleaseRefAnswer | null } = {
        adopted: null,
        previous_adopted: null,
      };
      if (mode.mode === "post_genesis" && deps.adoption !== undefined) {
        try {
          adoption = await deps.adoption();
        } catch {
          // Unread is unnamed: the status still answers its mode.
        }
      }
      return GateResponse.parse({
        ok: true,
        op,
        mode: mode.mode,
        genesis_hash: mode.mode === "post_genesis" ? mode.genesis_hash : null,
        install_id: deps.config.installId,
        adopted: adoption.adopted,
        previous_adopted: adoption.previous_adopted,
      });
    }
    if (parsed.request.op === "rollback") {
      return GateResponse.parse(
        mode.mode === "post_genesis" && deps.rollback !== undefined
          ? await deps.rollback(parsed.request.release_sha256, parsed.request.phase)
          : refused(op, "GATE_OP_UNAVAILABLE", "the installed gate cannot verify a signed rollback"),
      );
    }
    if (parsed.request.op === "kube.admission") {
      return GateResponse.parse(
        deps.kubeAdmission !== undefined
          ? await deps.kubeAdmission(parsed.request.release_sha256, mode.mode === "post_genesis")
          : refused(op, "GATE_OP_UNAVAILABLE", "the install service cannot read the images policy"),
      );
    }
    if (op === "runtime") {
      return GateResponse.parse(
        mode.mode === "post_genesis" && deps.runtime !== undefined
          ? await deps.runtime()
          : refused(op, "GATE_OP_UNAVAILABLE", "the install service cannot read running releases"),
      );
    }
    // Before genesis nothing is signed: reconcile has nothing to drive to and nothing has expired. Both answer so,
    // ported or not, so the schedules' presence alarms never page through an install.
    if (op === "reconcile" && mode.mode === "pre_genesis") {
      return GateResponse.parse({ ok: true, op, seq: null, notices: [] });
    }
    if (op === "sweep" && mode.mode === "pre_genesis") {
      if (deps.bootstrapSweep !== undefined) return GateResponse.parse(await deps.bootstrapSweep());
      return GateResponse.parse({ ok: true, op, reverts: [], issues: [] });
    }
    if (parsed.request.op === "readback") {
      const r = parsed.request;
      if ("preview" in r) {
        if (r.install_id !== deps.config.installId)
          return GateResponse.parse(refused(op, "GATE_READBACK_MISMATCH", "The preview names a different install."));
        return GateResponse.parse(
          (await deps.previewDefend?.(r.path_targets)) ??
            refused(op, "GATE_OP_UNAVAILABLE", "Defend deployment facts are unavailable."),
        );
      }
      if (mode.mode !== "post_genesis")
        return GateResponse.parse(
          refused(
            op,
            "GATE_READBACK_NO_GENESIS",
            "the ledger holds no first signature, so there is nothing to read back",
          ),
        );
      if (r.install_id !== deps.config.installId || r.genesis_hash !== mode.genesis_hash)
        return GateResponse.parse(
          refused(op, "GATE_READBACK_MISMATCH", "the readback names another install or first signature than this one"),
        );
      if (deps.readback !== undefined)
        return GateResponse.parse(
          await deps.readback(
            "check" in r
              ? { genesis_hash: r.genesis_hash, check: true, release_sha256: r.release_sha256 }
              : "signed" in r
                ? { genesis_hash: r.genesis_hash, signed: true }
                : { genesis_hash: r.genesis_hash, answer_sha256: r.answer_sha256 },
          ),
        );
    }
    if (op === "reconcile" && deps.reconcile !== undefined) return GateResponse.parse(await deps.reconcile());
    if (op === "sweep" && deps.sweep !== undefined) return GateResponse.parse(await deps.sweep());
    if (parsed.request.op === "defend.plan") {
      return GateResponse.parse(
        mode.mode === "post_genesis" && deps.defendPlan !== undefined
          ? await deps.defendPlan(parsed.request.archives)
          : refused(op, "GATE_OP_UNAVAILABLE", "Defend deployment approvals require a founded install."),
      );
    }
    if (parsed.request.op === "deploy") {
      if (mode.mode === "post_genesis" && deps.deploy !== undefined)
        return GateResponse.parse(await deps.deploy(parsed.request.request));
      return GateResponse.parse(
        refused(
          op,
          "GATE_OP_UNAVAILABLE",
          "Signed deployment requests require the independent applier after founding.",
        ),
      );
    }
    // A plan's change set is the gate's own to delete in either mode: nothing is read from the ledger to do it.
    if (parsed.request.op === "discard") {
      if (deps.discard !== undefined) return GateResponse.parse(await deps.discard(parsed.request.plan_sha256));
      return GateResponse.parse(
        refused(op, "GATE_OP_UNAVAILABLE", `invariant: ${op} reached an install service with no port for it`),
      );
    }
    // The bootstrap window's own checks run in the bootstrap ports.
    if ((op === "plan" || op === "apply") && mode.mode === "pre_genesis") {
      const r = parsed.request;
      if (r.op === "plan" && deps.bootstrapPlan !== undefined) {
        const stack = r.region === undefined ? (STACKS[r.stack] as GateStack) : "memberAudit";
        const { release_sha256, index_chain, keeper_params } = r;
        return GateResponse.parse(
          await deps.bootstrapPlan({
            release_sha256,
            index_chain,
            stack,
            ...(r.region === undefined ? {} : { instance: r.region }),
            keeper_params,
            ...(r.preview === true ? { preview: true as const } : {}),
            ...(r.runtime_publication === undefined ? {} : { runtime_publication: r.runtime_publication }),
          }),
        );
      }
      if (r.op === "apply" && deps.bootstrapApply !== undefined) {
        return GateResponse.parse(
          await deps.bootstrapApply(r.plan_sha256, async () => (await readMode()).mode === "pre_genesis"),
        );
      }
      return GateResponse.parse(
        refused(op, "GATE_OP_UNAVAILABLE", "before the first signature this install service has no bootstrap ports"),
      );
    }
    if ((op === "kube.plan" || op === "kube.apply") && mode.mode === "pre_genesis") {
      // On ECS (no cluster) the stack makes no hands: the bootstrap window applies no chart. After the first
      // signature every kube op is refused below, on either hosting.
      if (!deps.config.installedHosting.hasCluster)
        return GateResponse.parse(refused(op, "GATE_OP_UNAVAILABLE", NO_CLUSTER_WORDS));
      const r = parsed.request;
      if (r.op === "kube.plan" && deps.bootstrapKubePlan !== undefined) {
        return GateResponse.parse(
          await deps.bootstrapKubePlan({ release_sha256: r.release_sha256, index_chain: r.index_chain }),
        );
      }
      if (r.op === "kube.apply" && deps.bootstrapKubeApply !== undefined) {
        return GateResponse.parse(
          await deps.bootstrapKubeApply(
            r.plan_sha256,
            r.phase,
            async () => (await readMode()).mode === "pre_genesis",
            r.resume_only,
          ),
        );
      }
      return GateResponse.parse(
        refused(op, "GATE_OP_UNAVAILABLE", "before the first signature this install service has no bootstrap ports"),
      );
    }
    if (parsed.request.op === "plan" && parsed.request.region !== undefined)
      return GateResponse.parse(
        refused("plan", "GATE_OP_UNAVAILABLE", "Regional forwarding is set up before the first signature."),
      );
    if ((op === "plan" && deps.plan !== undefined) || (op === "apply" && deps.apply !== undefined)) {
      const r = parsed.request;
      if (r.op === "plan" && deps.plan !== undefined) {
        const stack = STACKS[r.stack] as GateStack;
        const { release_sha256, index_chain, keeper_params } = r;
        return GateResponse.parse(
          await deps.plan({
            release_sha256,
            index_chain,
            stack,
            keeper_params,
            ...(r.preview === true ? { preview: true as const } : {}),
          }),
        );
      }
      if (r.op === "apply" && deps.apply !== undefined) return GateResponse.parse(await deps.apply(r.plan_sha256));
    }
    // After genesis the chart moves only by an effective release.adopt, through the reconcile.
    if (op === "kube.plan" || op === "kube.apply") {
      return GateResponse.parse(
        refused(
          op,
          "GATE_OP_UNAVAILABLE",
          "after the first signature the chart moves only by an effective release.adopt; run warden refresh",
        ),
      );
    }
    // Every other operation has its port wired in the deployed gate; one without it fails closed.
    return GateResponse.parse(
      refused(op, "GATE_OP_UNAVAILABLE", `invariant: ${op} reached an install service with no port for it`),
    );
  };
}
