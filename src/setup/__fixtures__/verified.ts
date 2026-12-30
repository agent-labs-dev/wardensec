import { createHash } from "node:crypto";
import type { ZodType } from "zod";
import { onTheWire } from "../../install/__fixtures__/aws-wire.js";
import { AwsCallError, type AwsCaller, type AwsCallOptions, type AwsService } from "../../install/aws-call.js";
import { sampleManifest } from "../../release/__fixtures__/release.js";
import { isTemplate } from "../../release/files.js";
import type { ReleaseManifestV2 } from "../../release/manifest.js";
import type { VerifiedRelease } from "../../release/verify.js";
import type { LocalRelease } from "../gate-client.js";
import { SdkError } from "./sdk.js";

// Test-only: a verified release whose file lines agree with the bytes given, and a recording fake of the AWS door.

export const sha256 = (b: string | Uint8Array): string => createHash("sha256").update(b).digest("hex");

export function verifiedWith(
  files: Readonly<
    Record<
      string,
      { bytes: Uint8Array; delivery?: ("inline" | "bucket" | "registry" | "local")[]; canon_sha256?: string }
    >
  >,
  o: { chart?: string; seq?: number; release?: string } = {},
): VerifiedRelease {
  const manifest: ReleaseManifestV2 = sampleManifest({
    chart: o.chart ?? "1.4.2",
    ...(o.seq === undefined ? {} : { seq: o.seq }),
  });
  if (o.release !== undefined) manifest.release = o.release;
  // A fixture that does not supply an applier bundle represents the earlier administrator base workflow.
  if (!Object.hasOwn(files, "wardensec-applier.zip")) delete manifest.files["wardensec-applier.zip"];
  for (const [name, f] of Object.entries(files)) {
    const prior = manifest.files[name];
    manifest.files[name] = {
      sha256: sha256(f.bytes),
      bytes: f.bytes.length,
      ...((f.canon_sha256 ?? prior?.canon_sha256) !== undefined
        ? { canon_sha256: f.canon_sha256 ?? prior?.canon_sha256 }
        : {}),
      delivery: f.delivery ?? prior?.delivery ?? ["bucket"],
    };
  }
  const lines = Object.entries(manifest.files)
    .map(([name, f]) => ({ name, sha256: f.sha256, bytes: f.bytes }))
    .sort((a, b) => (a.name < b.name ? -1 : 1));
  const canon = lines
    .filter((l) => isTemplate(l.name))
    .map((l) => ({ name: l.name, sha256: manifest.files[l.name]?.canon_sha256 ?? "" }));
  return {
    text: {
      release: manifest.release,
      seq: manifest.seq,
      channel: manifest.channel,
      commit: manifest.commit,
      created: manifest.created,
      source_date_epoch: manifest.source_date_epoch,
      root: manifest.root,
      from: manifest.from,
      rollback_floor: manifest.rollback_floor,
      schema: manifest.schema,
      min_launcher: manifest.min_launcher,
      image: { index: manifest.image.index, platforms: manifest.image.platforms },
      chart: manifest.chart,
      files: lines,
      canon,
    },
    manifest,
    counted: ["a", "b"],
    release_sha256: sha256(`release ${JSON.stringify(lines)}`),
    root_serial: manifest.root,
  };
}

export function withEksHosting(release: LocalRelease): LocalRelease {
  const { verified } = release;
  const { text } = verified;
  const bytes = Buffer.from(JSON.stringify({ release: text.release, hosting: ["ecs", "eks"] }));
  return {
    verified: {
      ...verified,
      text: {
        ...text,
        files: [
          ...text.files.filter(({ name }) => name !== "acts.json"),
          { name: "acts.json", bytes: bytes.length, sha256: sha256(bytes) },
        ],
      },
    },
    read: (name) => (name === "acts.json" ? bytes : release.read(name)),
  };
}

export type Call = { service: string; action: string; input: Record<string, unknown> };
export type Handler = (input: Record<string, unknown>, calls: readonly Call[]) => unknown;

/** A fake AWS door that records every call and answers from `handlers`; an unhandled pair is an AccessDenied. */
export function recordingAws(handlers: Readonly<Record<string, Handler>>): AwsCaller & { calls: Call[] } {
  const calls: Call[] = [];
  return {
    calls,
    async call<T>(
      service: AwsService,
      action: string,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      opts?: AwsCallOptions,
    ) {
      opts?.onSend?.(0);
      calls.push({ service, action, input: { ...input } });
      const h = handlers[`${service}:${action}`];
      if (h === undefined) throw new AwsCallError(service, action, "AccessDenied", 403);
      try {
        return output.parse(onTheWire(service, action, await h({ ...input }, calls)));
      } catch (error) {
        if (error instanceof SdkError)
          throw new AwsCallError(service, action, error.name, error.$metadata.httpStatusCode);
        throw error;
      }
    },
  };
}

export const notFound = (service: string, action: string, code = "ValidationError"): never => {
  throw new AwsCallError(service, action, code, 400);
};
