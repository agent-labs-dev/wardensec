import { readFileSync, renameSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { ECS_NETWORK_FILE } from "../src/release/blob.js";
import { canonTemplate } from "../src/release/canon.js";
import { isTemplate, releaseFileNames } from "../src/release/files.js";
import { shippedTemplate } from "../tools/release/shipped.js";
import { writeTar } from "../tools/release/tar.js";
import { type IndexSpec, type Rel, releaseFiles, serveIndex, sha, type World, world } from "./fixture.js";

const SHIPPED_FILES = releaseFileNames("1.0.0", false);
const ECS_CHART = writeTar(
  [{ path: `wardensec/${ECS_NETWORK_FILE}`, data: readFileSync(join("charts/wardensec", ECS_NETWORK_FILE)) }],
  1,
);
const TEMPLATE_FIXTURES = new Map<string, { bytes: Buffer; canon: string }>();

function shippedFixture(name: string) {
  let fixture = TEMPLATE_FIXTURES.get(name);
  if (!fixture) {
    const bytes = shippedTemplate(readFileSync(join("infra/cloudformation", name)));
    fixture = { bytes, canon: sha(canonTemplate(bytes)) };
    TEMPLATE_FIXTURES.set(name, fixture);
  }
  return fixture;
}

// `offersEks` signs an acts.json that declares EKS hosting, as a release that passed the embed gates would.
function publishSetup(w: World, release: Rel, offersEks: boolean) {
  const files: ReturnType<typeof releaseFiles> = {
    ...Object.fromEntries(SHIPPED_FILES.map((name) => [name, Buffer.from(name)])),
    ...releaseFiles(release),
    "image-index.json": Buffer.from("index"),
    "warden-1.0.0.tgz": ECS_CHART,
  };
  Reflect.deleteProperty(files, "release.json");
  if (offersEks) files["acts.json"] = Buffer.from(JSON.stringify({ release: release.name, hosting: ["ecs", "eks"] }));
  const canon: Record<string, string> = {};
  for (const name of Object.keys(files).filter(isTemplate)) {
    const fixture = shippedFixture(name);
    files[name] = fixture.bytes;
    canon[name] = fixture.canon;
  }
  w.publish(release, { minLauncher: 3, files, canon });
}
export function setupWorld(release: Rel, index: Partial<IndexSpec> = {}, session = false, offersEks = false) {
  const w = world();
  for (const listed of index.releases ?? [release]) publishSetup(w, listed, offersEks);
  serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust/index.txt"))), releases: [release], ...index });
  renameSync(join(w.bin, "docker"), join(w.bin, "docker-base"));
  writeFileSync(
    join(w.bin, "docker"),
    `#!/bin/sh\nif [ "$1" = run ]; then exec '${process.execPath}' --import '${resolve("node_modules/tsx/dist/loader.mjs")}' '${resolve("launcher/setup-process.ts")}' "$@"; fi\nexec '${join(w.bin, "docker-base")}' "$@"\n`,
    { mode: 0o755 },
  );
  if (!session)
    writeFileSync(
      join(w.bin, "aws"),
      '#!/bin/sh\nif [ "$1" = --version ]; then echo "aws-cli/2.15.0 Python/3.11.6 Linux/6.1"; exit 0; fi\necho tripwire >>"$WD_AWS_LOG"\nexit 99\n',
      { mode: 0o755 },
    );
  return w;
}
