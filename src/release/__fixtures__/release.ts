import { createHash } from "node:crypto";
import { type EarlierFileSet, ENTRYPOINTS, earlierReleaseFileNames, isTemplate, releaseFileNames } from "../files.js";
import { CATALOGUE_FIELDS, EMPTY_SHA256, manifestText, type ReleaseManifestV2 } from "../manifest.js";
import { ROOT_APPLICATION, ROOT_NAMESPACE, type RootState, verifyRootChain } from "../root.js";
import { releaseText } from "../text.js";
import { FIXTURE_ROOT_1, R1_RELEASE, R1_ROOT } from "./root-1.js";
import { rootText } from "./roots.js";
import { signer, type TestSigner } from "./sshsig/sign.js";

// A consistent release for the release suites: every hash agrees with every other place that states it. Test keys only.

const h = (s: string) => createHash("sha256").update(s).digest("hex");

export function sampleManifest(
  o: {
    seq?: number;
    chart?: string;
    root?: number;
    salt?: string;
    minLauncher?: number;
    earlierFiles?: EarlierFileSet;
    foldRules?: string[];
  } = {},
): ReleaseManifestV2 {
  const chart = o.chart ?? "1.4.2";
  const salt = o.salt ?? "";
  const files: ReleaseManifestV2["files"] = {};
  const names = o.earlierFiles === undefined ? releaseFileNames(chart) : earlierReleaseFileNames(chart, o.earlierFiles);
  for (const [n, name] of names.entries()) {
    files[name] = {
      sha256: h(`${salt}${name}`),
      bytes: 1000 + n,
      ...(isTemplate(name) ? { canon_sha256: h(`canon ${salt}${name}`) } : {}),
      delivery: isTemplate(name) ? ["inline"] : ["bucket"],
    };
  }
  const seq = o.seq ?? 15;
  const m: ReleaseManifestV2 = {
    v: 2,
    product: "wardensec",
    release: "v1.4.2",
    seq,
    channel: "stable",
    commit: "0f3c".padEnd(40, "a"),
    created: "2027-04-04T00:00:00Z",
    source_date_epoch: 1806796800,
    root: o.root ?? 2,
    from: seq - 3,
    rollback_floor: seq - 2,
    schema: {
      authority: { writes: 2, reads_min: 1 },
      config: { writes: 4, reads_min: 3 },
      ledger: { writes: 2, reads_min: 2 },
      state: { writes: 4, reads_min: 3 },
    },
    min_launcher: o.minLauncher ?? 2,
    image: {
      index: `sha256:${(files["image-index.json"] as { sha256: string }).sha256}`,
      platforms: {
        "linux/amd64": { manifest: `sha256:${h("amd m")}`, config: `sha256:${h("amd c")}` },
        "linux/arm64": { manifest: `sha256:${h("arm m")}`, config: `sha256:${h("arm c")}` },
      },
      entrypoints: [...ENTRYPOINTS],
    },
    chart: {
      name: "wardensec",
      version: chart,
      oci_manifest: `sha256:${h("chart oci")}`,
      tgz_sha256: (files[`warden-${chart}.tgz`] as { sha256: string }).sha256,
    },
    files,
    capabilities_sha256: "",
    capabilities_defend_sha256: "",
    detection_sha256: "",
    params_sha256: "",
    acts_sha256: "",
    license_keys_sha256: "",
    guards: {
      verifier: (files["wardensec-verifier.zip"] as { sha256: string }).sha256,
      fence_writer: (files["wardensec-fence-writer.zip"] as { sha256: string }).sha256,
      enclave: EMPTY_SHA256,
    },
    ...(o.foldRules === undefined ? {} : { fold_rules: [...o.foldRules] }),
    builders: [
      { id: "ci", digest_set_sha256: h("digests") },
      { id: "ceremony-a", digest_set_sha256: h("digests") },
    ],
  };
  for (const [field, file] of Object.entries(CATALOGUE_FIELDS)) {
    m[field as keyof typeof CATALOGUE_FIELDS] = (files[file] as { sha256: string }).sha256;
  }
  return m;
}

export function sampleRelease(o: Parameters<typeof sampleManifest>[0] = {}): {
  manifest: ReleaseManifestV2;
  json: Buffer;
  text: Buffer;
} {
  const manifest = sampleManifest(o);
  return {
    manifest,
    json: Buffer.from(JSON.stringify(manifest)),
    text: Buffer.from(releaseText(manifestText(manifest)), "latin1"),
  };
}

/** Root 1 (the fixture test root, ./root-1.ts) and root 2 of security keys: the roots the release suites sign under. */
export const ROOT1_RELEASE = R1_RELEASE;
export const ROOT2_ROOT = [0, 1, 2].map((i) => signer(`fixture root ${i}`, undefined, ROOT_APPLICATION));
export const ROOT2_RELEASE = [0, 1, 2].map((i) => signer(`fixture rel ${i}`)) as [TestSigner, TestSigner, TestSigner];

export function testRoots(o: { distrust?: string[] } = {}): RootState {
  const r1 = R1_ROOT;
  const root2 = rootText({ serial: 2, root: ROOT2_ROOT, release: ROOT2_RELEASE, distrust: o.distrust ?? [] });
  const r = verifyRootChain(
    FIXTURE_ROOT_1,
    [
      {
        bytes: root2,
        sigs: [r1[0], r1[1], ROOT2_ROOT[0], ROOT2_ROOT[1]].map((k) => (k as TestSigner).sign(root2, ROOT_NAMESPACE)),
      },
    ],
    { allowTestRoots: true },
  );
  if (!r.ok) throw new Error(`fixture roots: ${r.code}`);
  return r.state;
}
