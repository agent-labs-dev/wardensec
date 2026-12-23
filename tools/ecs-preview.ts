import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { chartArchiveName } from "../src/release/blob.js";
import { type RootFile, verifyRootChain } from "../src/release/root.js";
import { verifyRelease } from "../src/release/verify.js";
import { ecsOwnedNetworkPreview } from "../src/runtime/ecs-network.js";

// The parked owned-network preview: reads a signed release and prints the network template it would plan, with its
// cost, and nothing else. Intentionally separate from the deployable template catalogue: no AWS port, apply, or gate
// request. It previews no deployment: the ECS install plans wardensec-ecs through the install service, whose task
// trust is the two statements the sandbox proved (src/runtime/ecs-workload-render.ts).
export function main(args: readonly string[], stdout: (s: string) => void): number {
  if (args.length !== 6 || args[0] !== "--network")
    throw new Error(
      "usage: tsx tools/ecs-preview.ts --network <release-dir> <selection.json> <install-id> <generation> <account:region>",
    );
  const [, dir = "", input = "", installId = "", generation = "", location = ""] = args;
  const [account = "", region = "", extra] = location.split(":");
  if (extra !== undefined || !/^[1-9][0-9]*$/.test(generation)) throw new Error("invalid installation scope");
  const read = (name: string) => readFileSync(join(dir, name));
  const signatures = (file: string) =>
    readdirSync(dir)
      .filter((n) => n.startsWith(`${file}.`) && n.endsWith(".sig"))
      .sort()
      .map((name) => ({ name, bytes: read(name) }));
  const roots: RootFile[] = [];
  for (let serial = 2; readdirSync(dir).includes(`root-${serial}.txt`); serial++) {
    const file = `root-${serial}.txt`;
    roots.push({ bytes: read(file), sigs: signatures(file).map((s) => s.bytes) });
  }
  const root = verifyRootChain(readFileSync(new URL("../src/release/data/root-1.txt", import.meta.url)), roots);
  if (!root.ok) throw new Error(`root refused: ${root.code}`);
  const verified = verifyRelease(read("release.txt"), signatures("release.txt"), root.state, read("release.json"));
  if (!verified.ok) throw new Error(`release refused: ${verified.code}`);
  const chart = read(chartArchiveName(verified.release.text.chart.version));
  const scope = { installId, generation: Number(generation), account, region };
  const plan = ecsOwnedNetworkPreview(chart, verified.release, scope, JSON.parse(readFileSync(input, "utf8")));
  stdout(`${JSON.stringify(plan, null, 2)}\n`);
  // A rendered partial preview is deliberately not a successful deployable-plan result.
  return 2;
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
  } catch (e) {
    process.stderr.write(`ecs-preview: ${e instanceof Error ? e.message : "input refused"}\n`);
    process.exitCode = 1;
  }
}
