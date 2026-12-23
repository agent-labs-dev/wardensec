import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { FIXTURE_ROOT_1, R1_RELEASE } from "../../../src/release/__fixtures__/root-1.js";
import { verifyRootChain } from "../../../src/release/root.js";
import type { ReleaseText } from "../../../src/release/text.js";
import { RELEASE_NAMESPACE, verifyRelease } from "../../../src/release/verify.js";
import { assemble, digestSet, prepare } from "../assemble.js";
import { packChart } from "../chart-pack.js";
import { FIXTURE_SDE, writeTree } from "./tree.js";

/** Assembles the current chart and templates with fixture OCI inputs. Only the test root can verify the result. */
export function assembleSchemaFixture(
  root: string,
  scratch: string,
  templates: readonly { name: string; bytes: Buffer }[],
  zip: Buffer,
  schema: ReleaseText["schema"],
) {
  const release = "v0.1.0-alpha.3";
  const rootSha256 = createHash("sha256").update(FIXTURE_ROOT_1).digest("hex");
  const chart = packChart(join(root, "charts/wardensec"), FIXTURE_SDE, true);
  const stage = (slot: string) => {
    const dir = writeTree(join(scratch, slot), { release, rootSha256 });
    for (const template of templates) writeFileSync(join(dir, template.name), template.bytes);
    writeFileSync(join(dir, chart.name), chart.tgz);
    writeFileSync(join(dir, "warden"), readFileSync(join(root, "launcher/warden")));
    writeFileSync(join(dir, "wardensec-gate.zip"), zip);
    prepare(dir, { sourceDateEpoch: FIXTURE_SDE });
    return { dir, set: digestSet(dir) };
  };
  const a = stage("fixture-schema-a");
  const b = stage("fixture-schema-b");
  assemble(
    a.dir,
    {
      release,
      seq: 4,
      channel: "stable",
      // The fixture tree contains placeholder binaries. This commit is deliberately outside product history.
      commit: "f".repeat(40),
      sourceDateEpoch: FIXTURE_SDE,
      root: 1,
      from: 3,
      rollbackFloor: 3,
      schema,
      minLauncher: 3,
    },
    { ci: a.set, "ceremony-a": b.set },
    root,
    rootSha256,
  );
  const text = readFileSync(join(a.dir, "release.txt"));
  const json = readFileSync(join(a.dir, "release.json"));
  const sigs = R1_RELEASE.slice(0, 2).map((key) => ({
    name: `release.txt.${key.kid}.sig`,
    bytes: key.sign(text, RELEASE_NAMESPACE),
  }));
  const roots = verifyRootChain(FIXTURE_ROOT_1, [], { allowTestRoots: true });
  if (!roots.ok) throw new Error(roots.code);
  const verified = verifyRelease(text, sigs, roots.state, json);
  if (!verified.ok) throw new Error(verified.code);
  return verified.release.text.schema;
}
