import { chmodSync, copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { openCore, publicLinks, ROOT } from "../open-core-paths.js";

/** Stage only the metadata needed by the two Node entry points. The source manifests still drive the build. */
export function runtimePackages(out: string, root = ROOT): void {
  const { publication } = openCore(root);
  if (!publication.npm) throw new Error("Missing public package repository");
  mkdirSync(join(out, "setup"), { recursive: true });
  for (const dir of ["", "setup"]) {
    const { name, version, author, type, engines, dependencies, wardenOpenCore } = JSON.parse(
      readFileSync(join(root, dir, "package.json"), "utf8"),
    );
    const pkg = {
      name,
      version,
      private: true,
      description: dir
        ? "Warden installation and administration"
        : "Self-hosted AWS and Kubernetes security with Warden Watch and Defend",
      author,
      type,
      engines,
      dependencies,
      wardenOpenCore,
      license: "SEE LICENSE IN LICENSE",
      ...publicLinks(publication.npm.repository, dir),
    };
    const target = join(out, dir, "package.json");
    writeFileSync(target, `${JSON.stringify(pkg, null, 2)}\n`);
    chmodSync(target, 0o644);
  }
  const commercial = join(out, "LICENSE-EE");
  copyFileSync(join(root, publication.defend.draft), commercial);
  chmodSync(commercial, 0o644);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const out = process.argv[2];
  if (!out || resolve(out) === resolve(ROOT)) throw new Error("Provide a staging directory");
  runtimePackages(out);
}
