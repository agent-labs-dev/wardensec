import { createHash } from "node:crypto";
import { byteOrder, deliveryOf, ENTRYPOINTS } from "./files.js";
import { CATALOGUE_FIELDS, EMPTY_SHA256, GUARD_FILES, ReleaseManifestV2 } from "./manifest.js";
import { parseReleaseText, type ReleaseText, type ReleaseTextCode } from "./text.js";

// release.json from release.txt alone. release.txt does not name release.json's hash; formsAgree binds only the facts
// both state. Every other field is a rule of those facts: delivery by file name, the catalogue hashes and guards by
// their files, the entry points fixed, and both builders' digest set the covered file lines. The declared fold rules
// are a fact both state: the signed text's `fold-rules` line, which assemble.ts writes from the building kernel's
// OWN_FOLD_RULES. So the setup image derives the exact bytes and never trusts a release.json from disk (assemble.ts
// refuses a release whose json is not this).

/** The release file the builders' digest set leaves out: the statement that names the set. */
const UNCOVERED = "provenance.intoto.json";

const sha256Hex = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");

/** `digest-set.txt` as each builder writes it (assemble.ts digestSet): the covered `file` lines, then `end`. */
function digestSetOf(t: ReleaseText): Buffer {
  const lines = t.files.filter((f) => f.name !== UNCOVERED).map((f) => `file ${f.name} sha256:${f.sha256} ${f.bytes}`);
  return Buffer.from(`${lines.join("\n")}\nend\n`, "latin1");
}

/** The release.json release.txt derives, or why it derives none. */
export function manifestOfText(
  bytes: Uint8Array,
):
  | { ok: true; manifest: ReleaseManifestV2; json: Buffer }
  | { ok: false; code: ReleaseTextCode | "RELEASE_MANIFEST_INVALID" } {
  const parsed = parseReleaseText(bytes);
  if (!parsed.ok) return parsed;
  const t = parsed.text;
  const canon = new Map(t.canon.map((c) => [c.name, c.sha256]));
  const files: ReleaseManifestV2["files"] = {};
  for (const f of [...t.files].sort((a, b) => byteOrder(a.name, b.name))) {
    const c = canon.get(f.name);
    files[f.name] = {
      sha256: f.sha256,
      bytes: f.bytes,
      ...(c === undefined ? {} : { canon_sha256: c }),
      delivery: deliveryOf(f.name),
    };
  }
  const fileSha = (name: string) => files[name]?.sha256 ?? "";
  const digest = sha256Hex(digestSetOf(t));
  const candidate: ReleaseManifestV2 = {
    v: 2,
    product: "wardensec",
    release: t.release,
    seq: t.seq,
    channel: t.channel,
    commit: t.commit,
    created: t.created,
    source_date_epoch: t.source_date_epoch,
    root: t.root,
    from: t.from,
    rollback_floor: t.rollback_floor,
    schema: t.schema,
    min_launcher: t.min_launcher,
    image: { index: t.image.index, platforms: t.image.platforms, entrypoints: [...ENTRYPOINTS] },
    chart: { ...t.chart },
    files,
    ...(Object.fromEntries(Object.entries(CATALOGUE_FIELDS).map(([field, file]) => [field, fileSha(file)])) as Record<
      keyof typeof CATALOGUE_FIELDS,
      string
    >),
    guards: Object.fromEntries(
      Object.entries(GUARD_FILES).map(([guard, file]) => [guard, file === null ? EMPTY_SHA256 : fileSha(file)]),
    ) as ReleaseManifestV2["guards"],
    ...(t.fold_rules === undefined ? {} : { fold_rules: [...t.fold_rules] }),
    builders: [
      { id: "ci", digest_set_sha256: digest },
      { id: "ceremony-a", digest_set_sha256: digest },
    ],
  };
  const checked = ReleaseManifestV2.safeParse(candidate);
  if (!checked.success) return { ok: false, code: "RELEASE_MANIFEST_INVALID" };
  return { ok: true, manifest: checked.data, json: Buffer.from(`${JSON.stringify(checked.data, null, 1)}\n`, "utf8") };
}
