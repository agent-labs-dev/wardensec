import { createHash, createPublicKey, verify } from "node:crypto";
import { PLATFORMS } from "../../src/release/text.js";
import { pinnedBuilder } from "./builder-pins.js";
import { type CosignerMember, checkMember, LINK_PREDICATE, PROVENANCE_MEMBER } from "./feed-cosigner-update.js";
import { BUILDKIT_IMAGE, EMULATOR_IMAGE } from "./images.js";
import { BUILDER_IDS } from "./two-builders.js";

// `provenance.intoto.json`: an in-toto Statement v1 whose subjects are every release file and both image platforms by
// digest. The co-signer reads the legacy predicate without receipts and Link after both receipts verify.

export class ProvenanceError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ProvenanceError";
  }
}

export const PREDICATE_TYPE = "https://wardensec.ai/provenance/v1";
// The Link command field identifies the fixed build entry point. Invocation flags are not recorded.
const BUILD_ENTRY_POINT = ["tsx", "tools/release/build.ts"] as const;
export const BASE_IMAGE_ARGS = ["NODE_IMAGE", "RUNTIME_IMAGE"] as const;
export const TOOLCHAIN_PACKAGES = ["typescript", "esbuild"] as const;

const sha256 = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const PINNED = /^[a-z0-9.-]+(?:\/[a-z0-9._-]+)+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$/;

/** The base image references the Dockerfile's `ARG <NAME>=` lines pin, each required and digest-pinned. */
export function baseImages(dockerfile: string): Record<(typeof BASE_IMAGE_ARGS)[number], string> {
  const out: Partial<Record<(typeof BASE_IMAGE_ARGS)[number], string>> = {};
  for (const arg of BASE_IMAGE_ARGS) {
    const refs = [...dockerfile.matchAll(new RegExp(`^ARG ${arg}=(\\S+)$`, "gm"))].map((m) => m[1] as string);
    if (refs.length !== 1) throw new ProvenanceError(`Dockerfile: ARG ${arg} must appear once`);
    if (!PINNED.test(refs[0] as string)) throw new ProvenanceError(`Dockerfile: ${arg} is not pinned by digest`);
    out[arg] = refs[0] as string;
  }
  return out as Record<(typeof BASE_IMAGE_ARGS)[number], string>;
}

/** The pinned version and integrity of each toolchain package in the root lockfile. */
export function toolchainPackages(lockfile: Buffer): Record<string, { version: string; integrity: string }> {
  const doc = JSON.parse(lockfile.toString("utf8")) as { packages?: Record<string, Record<string, unknown>> };
  const out: Record<string, { version: string; integrity: string }> = {};
  for (const name of TOOLCHAIN_PACKAGES) {
    const p = doc.packages?.[`node_modules/${name}`];
    if (typeof p?.version !== "string" || typeof p.integrity !== "string") {
      throw new ProvenanceError(`package-lock.json: toolchain package ${name} is not pinned`);
    }
    out[name] = { version: p.version, integrity: p.integrity };
  }
  return out;
}

export interface BuilderReceipt {
  identity_uri: string;
  run_id: string;
  signature: string;
  public_key: string;
}

export function builderMessage(id: string, digest: string, identity: string, run: string, commit: string): Buffer {
  return Buffer.from(JSON.stringify(["wardensec-builder-v2", id, identity, run, commit, digest, BUILD_ENTRY_POINT]));
}

export interface Measurements {
  record_sha256: string;
  date: string;
  release: string;
  install_minutes: number;
  upgrade_minutes: number;
}
export interface ReleaseEvidence {
  generators: { file: string; generator: string; generator_sha256: string; source: string; args: string[] }[];
  verifier_sha256: string;
  measurements?: Measurements;
  offline_containment?: {
    basis: "simulated-inputs";
    scope: string;
    release: string;
    date: string;
    swarm_source_sha256: string;
    digest_scope: string;
    runs: number;
    containment_decisions: number;
  };
  containment?: {
    basis: "measured";
    release: string;
    date: string;
    verifier_sha256: string;
    record_sha256: string;
    first_move_to_denial_ms: number[];
  };
}

export function measuredDate(date: string): boolean {
  return (
    /^\d{4}-\d{2}-\d{2}$/.test(date) &&
    Number.isFinite(Date.parse(date)) &&
    new Date(date).toISOString().slice(0, 10) === date
  );
}

export interface ProvenanceInput {
  evidence?: ReleaseEvidence;
  builderReceipts?: Record<string, BuilderReceipt>;
  commit: string;
  sourceDateEpoch: number;
  dockerfile: string;
  /** `package-lock.json` first, then `setup/package-lock.json`. */
  lockfiles: { path: string; bytes: Buffer }[];
  /** Every release file this statement covers, by name. */
  files: { name: string; sha256: string }[];
  /** Each image platform's manifest digest (`sha256:<hex>`). */
  images: Record<(typeof PLATFORMS)[number], string>;
  builders: { id: string; digest_set_sha256: string }[];
  /**
   * A release that declares a vendor co-signer update commits to the owner's record by digest and length, as
   * the predicate's last member; an ordinary release leaves it out and its statement's bytes are unchanged.
   */
  feedCosignerUpdate?: CosignerMember;
}

/** The member in its fixed key order, refused unless it is exactly the closed shape. */
function member(m: CosignerMember): CosignerMember {
  try {
    const own = {
      version: m.version,
      authorization_sha256: m.authorization_sha256,
      authorization_bytes: m.authorization_bytes,
    };
    return checkMember(own);
  } catch (e) {
    throw new ProvenanceError(`feed_cosigner_update: ${e instanceof Error ? e.message : "refused"}`);
  }
}

/** Verify the same signed build tuple at rehearsal admission and during offline assembly. */
export function verifyBuilderReceipts(
  i: Pick<ProvenanceInput, "commit" | "builders" | "builderReceipts">,
  tagRun?: number,
) {
  for (const b of i.builders) {
    if (!/^[a-z-]{1,16}$/.test(b.id) || !/^[0-9a-f]{64}$/.test(b.digest_set_sha256)) {
      throw new ProvenanceError("builders: id and digest_set_sha256");
    }
  }
  const receipts = i.builderReceipts;
  if (receipts === undefined && BUILDER_IDS.some((id) => pinnedBuilder(id) !== null))
    throw new ProvenanceError("pinned builders require both receipts");
  if (receipts !== undefined && (!receipts || typeof receipts !== "object" || Array.isArray(receipts)))
    throw new ProvenanceError("invalid builder receipts");
  if (
    receipts &&
    (i.builders.length !== BUILDER_IDS.length ||
      i.builders.some((b, n) => b.id !== BUILDER_IDS[n] || b.digest_set_sha256 !== i.builders[0]?.digest_set_sha256))
  )
    throw new ProvenanceError("expected the two release builders and one agreed digest");
  const signed =
    receipts &&
    i.builders.map(({ id, digest_set_sha256 }) => {
      const receipt = receipts[id];
      if (
        !receipt ||
        !/^https:\/\/[a-z0-9.-]+\/[a-zA-Z0-9._/-]+$/.test(receipt.identity_uri) ||
        !/^[a-zA-Z0-9_.-]{1,128}$/.test(receipt.run_id)
      )
        throw new ProvenanceError("invalid builder receipt");
      const { identity_uri, run_id, signature, public_key } = receipt;
      const der = Buffer.from(public_key, "base64");
      const pin = pinnedBuilder(id);
      if (!pin || pin.identity_uri !== identity_uri || pin.spki_sha256 !== sha256(der))
        throw new ProvenanceError(`unpinned builder: ${id}`);
      const pub = createPublicKey({ key: der, format: "der", type: "spki" });
      const sig = Buffer.from(signature, "base64");
      if (
        pub.asymmetricKeyType !== "ed25519" ||
        pub.export({ type: "spki", format: "der" }).toString("base64") !== public_key ||
        sig.toString("base64") !== signature ||
        !verify(null, builderMessage(id, digest_set_sha256, identity_uri, run_id, i.commit), pub, sig)
      )
        throw new ProvenanceError("invalid builder signature");
      return { id, digest_set_sha256, identity_uri, run_id, signature, public_key };
    });
  if (
    signed &&
    (!signed.length ||
      Object.keys(receipts ?? {}).length !== signed.length ||
      new Set(signed.map((b) => b.id)).size !== signed.length ||
      new Set(signed.map((b) => b.public_key)).size !== signed.length ||
      new Set(signed.map((b) => b.identity_uri)).size !== signed.length)
  )
    throw new ProvenanceError("builders must be distinct");
  if (
    tagRun !== undefined &&
    (!signed || signed[0]?.run_id !== `gh-${tagRun}-build` || signed[1]?.run_id !== `gh-${tagRun}-rebuild`)
  )
    throw new ProvenanceError("expected both receipts from the compared tag run");
  return signed;
}

/** The statement, as the exact bytes the release carries. */
export function provenance(i: ProvenanceInput): Buffer {
  if (!/^[0-9a-f]{40}$/.test(i.commit)) throw new ProvenanceError("commit must be 40 lowercase hex");
  if (!Number.isSafeInteger(i.sourceDateEpoch) || i.sourceDateEpoch < 1) throw new ProvenanceError("SOURCE_DATE_EPOCH");
  const root = i.lockfiles.find((l) => l.path === "package-lock.json");
  if (root === undefined) throw new ProvenanceError("package-lock.json is required");
  const names = i.files.map((f) => f.name);
  if (new Set(names).size !== names.length) throw new ProvenanceError("a file is named twice");
  for (const f of i.files) if (!/^[0-9a-f]{64}$/.test(f.sha256)) throw new ProvenanceError(`${f.name}: sha256`);
  const subject = [...i.files]
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((f) => ({ name: f.name, digest: { sha256: f.sha256 } }));
  for (const p of PLATFORMS) {
    const d = i.images[p];
    if (!/^sha256:[0-9a-f]{64}$/.test(d ?? "")) throw new ProvenanceError(`image ${p}: manifest digest`);
    subject.push({ name: `oci-image ${p}`, digest: { sha256: d.slice("sha256:".length) } });
  }
  const signed = verifyBuilderReceipts(i);
  // Keep the nested Link available to readers of the earlier receipt format.
  const build_provenance = signed && {
    _type: "https://in-toto.io/Statement/v1",
    subject,
    predicateType: LINK_PREDICATE,
    predicate: {
      name: "release-build",
      command: BUILD_ENTRY_POINT,
      materials: [{ name: "source", digest: { gitCommit: i.commit } }],
      byproducts: {
        builders: signed.map(({ identity_uri, run_id, ...entry }) => ({
          ...entry,
          identity: identity_uri,
          runId: run_id,
        })),
      },
    },
  };
  const statement = {
    _type: "https://in-toto.io/Statement/v1",
    subject,
    predicateType: signed ? LINK_PREDICATE : PREDICATE_TYPE,
    predicate: {
      ...build_provenance?.predicate,
      commit: i.commit,
      source_date_epoch: i.sourceDateEpoch,
      base_images: baseImages(i.dockerfile),
      lockfiles: Object.fromEntries(
        [...i.lockfiles].sort((a, b) => (a.path < b.path ? -1 : 1)).map((l) => [l.path, sha256(l.bytes)]),
      ),
      toolchain: {
        buildkit: BUILDKIT_IMAGE,
        emulator: EMULATOR_IMAGE,
        frontend: "built-in",
        ...toolchainPackages(root.bytes),
      },
      ...(i.evidence ? { release_evidence: i.evidence } : {}),
      ...(build_provenance ? { build_provenance } : {}),
      builders:
        signed?.map((b) => ({
          ...b,
          identity: b.identity_uri,
          runId: b.run_id,
          command: BUILD_ENTRY_POINT,
        })) ?? i.builders.map((b) => ({ id: b.id, digest_set_sha256: b.digest_set_sha256 })),
      ...(i.feedCosignerUpdate === undefined ? {} : { [PROVENANCE_MEMBER]: member(i.feedCosignerUpdate) }),
    },
  };
  return Buffer.from(`${JSON.stringify(statement, null, 1)}\n`, "utf8");
}
