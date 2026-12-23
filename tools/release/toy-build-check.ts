// The release image build on the real buildx and the pinned BuildKit, with a toy Dockerfile shaped like the product's:
// the same seven stages, the same platforms and the same copies into the runtime stage, each stage one quick RUN.
// It runs buildImages itself (tools/release/build.ts: the builder it creates, its empty configuration, the prune, the
// emulator, the five builds — uncached test target then four filtered runtime builds — and every check after them) and
// prints, per build, which stages ran and which BuildKit took from its cache. Expected: deps, build and test run in
// build 1 (the test target) only; every other stage runs in each of the four runtime builds.
//
// Run by a person, not by CI: it needs docker with buildx, pulls the pinned BuildKit, emulator and toy base images,
// installs the emulator for the foreign platform as the release build does, and creates and removes the builder
// `wardensec-release`.
//
//   npx tsx tools/release/toy-build-check.ts [--scratch-docker-config]
//
// While the builds run, this process's own environment holds EXPERIMENTAL_BUILDKIT_SOURCE_POLICY naming a policy that
// denies the toy's base image: the builds succeed only if no docker call is given that variable. With
// --scratch-docker-config, docker's configuration directory is a scratch one holding a buildkitd.default.toml
// (`debug = true`), which buildx would read for a builder created without a file; the builder's configuration must
// still be empty. Use that flag only where docker finds its daemon without a context of the real configuration
// directory (Linux with the default socket, or DOCKER_HOST).

import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { BUILDER, BuildError, buildImages, type Exec, spawnExec } from "./build.js";

/** busybox 1.37.0, by digest: a small base with a shell on both platforms. */
const TOY_BASE =
  "docker.io/library/busybox:1.37.0@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec";

/** The product Dockerfile's stages, platforms and runtime copies, each stage's work one RUN that names the stage. */
export const TOY_DOCKERFILE = `ARG BASE=${TOY_BASE}
FROM --platform=$BUILDPLATFORM \${BASE} AS deps
WORKDIR /app
RUN echo deps > deps.txt

FROM deps AS build
RUN mkdir -p dist setup && echo build > dist/main.js && echo '{}' > package.json && echo models > models.lock \\
 && echo '{}' > setup/package.json

FROM --platform=$BUILDPLATFORM build AS setup-build
RUN mkdir -p setup-dist/setup && echo setup-build > setup-dist/setup/main.js

FROM build AS test
ARG SOURCE_DATE_EPOCH
RUN echo test "$SOURCE_DATE_EPOCH" > /dev/null

FROM \${BASE} AS prod-deps
WORKDIR /app
RUN mkdir node_modules && echo prod-deps > node_modules/x

FROM \${BASE} AS setup-deps
WORKDIR /setup
RUN mkdir node_modules && echo setup-deps > node_modules/y

FROM \${BASE} AS runtime
WORKDIR /app
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
COPY --from=build /app/dist ./dist
COPY --from=build /app/models.lock ./models.lock
COPY --from=setup-build /app/setup-dist/ /opt/wardensec/
COPY --from=setup-deps /setup/node_modules /opt/wardensec/node_modules
COPY --from=build /app/setup/package.json /opt/wardensec/package.json
RUN echo runtime > /runtime.txt
`;

/** One BuildKit vertex as `--progress=rawjson` reports it, field by field over the stream. */
interface Vertex {
  name?: string;
  cached?: boolean;
  completed?: string;
}

/** Per stage, whether its RUN step ran or came from the cache, from one build's `--progress=rawjson` stream. */
export function stagesRun(rawjson: string): Map<string, "ran" | "cached"> {
  const seen = new Map<string, Vertex>();
  for (const line of rawjson.split("\n")) {
    if (!line.startsWith("{")) continue;
    const status = JSON.parse(line) as { vertexes?: (Vertex & { digest: string })[] };
    for (const v of status.vertexes ?? []) seen.set(v.digest, { ...seen.get(v.digest), ...v });
  }
  const out = new Map<string, "ran" | "cached">();
  for (const v of seen.values()) {
    const m = /^\[(?:linux\/\S+ )?([a-z0-9-]+) \d+\/\d+\] RUN /.exec(v.name ?? "");
    if (m === null) continue;
    out.set(m[1] as string, v.cached === true ? "cached" : v.completed !== undefined ? "ran" : "cached");
  }
  return out;
}

function hostArch(): "amd64" | "arm64" {
  if (process.arch === "x64") return "amd64";
  if (process.arch === "arm64") return "arm64";
  throw new BuildError(`host architecture ${process.arch} builds neither platform natively`);
}

export function main(argv: readonly string[], write: (s: string) => void): number {
  const work = makeTempDir("wd-toy-build-");
  const context = join(work, "context");
  mkdirSync(context);
  writeFileSync(join(context, "Dockerfile"), TOY_DOCKERFILE);
  const hostEnv: Record<string, string | undefined> = { ...process.env };
  if (argv.includes("--scratch-docker-config")) {
    const dc = join(work, "docker-config");
    mkdirSync(join(dc, "buildx"), { recursive: true });
    writeFileSync(join(dc, "buildx", "buildkitd.default.toml"), "debug = true\n");
    hostEnv.DOCKER_CONFIG = dc;
  }
  const policy = join(work, "deny-base.json");
  writeFileSync(
    policy,
    JSON.stringify({
      rules: [{ action: "DENY", selector: { identifier: "docker-image://docker.io/library/busybox*" } }],
    }),
  );
  const builds: { label: string; stages: Map<string, "ran" | "cached"> }[] = [];
  let configBytes = -1;
  let control = "";
  const exec: Exec = (cmd, args, env) => {
    if (args[0] === "buildx" && args[1] === "build" && control === "") {
      // The control: the same policy, given to docker this time, stops a build of the toy's first stage.
      const r = spawnSync(
        cmd,
        ["buildx", "build", "--builder", BUILDER, "--no-cache", "--target", "deps", "--progress=plain", context],
        { env: { ...env, EXPERIMENTAL_BUILDKIT_SOURCE_POLICY: policy }, stdio: ["ignore", "ignore", "pipe"] },
      );
      control = r.status !== 0 && /denied by policy/.test(r.stderr?.toString("utf8") ?? "") ? "denied" : "not denied";
    }
    if (args[0] === "buildx" && args[1] === "build") {
      const target = args[args.indexOf("--target") + 1] as string;
      const pIdx = args.indexOf("--platform");
      const p = pIdx === -1 ? target : (args[pIdx + 1] as string);
      const cache = args.includes("--no-cache") ? "uncached" : "--no-cache-filter";
      const r = spawnSync(cmd, [...args.slice(0, -1), "--progress=rawjson", args.at(-1) as string], {
        env: { ...env },
        stdio: ["ignore", "inherit", "pipe"],
        maxBuffer: 256 * 1024 * 1024,
      });
      const err = r.stderr?.toString("utf8") ?? "";
      if (r.status !== 0)
        throw new BuildError(`build ${builds.length + 1} exited ${String(r.status)}:\n${err.slice(-4000)}`);
      builds.push({ label: `build ${builds.length + 1} ${p} (${cache})`, stages: stagesRun(err) });
      return;
    }
    spawnExec(cmd, args, env);
    if (args[1] === "create") {
      const toml = execFileSync(
        "docker",
        ["exec", `buildx_buildkit_${BUILDER}0`, "cat", "/etc/buildkit/buildkitd.toml"],
        {
          env: { ...env },
        },
      );
      configBytes = toml.length;
    }
  };
  try {
    process.env.EXPERIMENTAL_BUILDKIT_SOURCE_POLICY = policy;
    buildImages({
      context,
      out: join(work, "out"),
      commit: "0".repeat(40),
      sourceDateEpoch: 1_700_000_000,
      release: "v0.0.0",
      hostArch: hostArch(),
      exec,
      hostEnv,
    });
  } catch (e) {
    write(`toy build: ${e instanceof Error ? e.message : "failed"}\n`);
    return 1;
  } finally {
    delete process.env.EXPERIMENTAL_BUILDKIT_SOURCE_POLICY;
    rmSync(work, { recursive: true, force: true });
  }
  const order = ["deps", "build", "setup-build", "test", "prod-deps", "setup-deps", "runtime"];
  const total = new Map(order.map((s) => [s, 0]));
  for (const b of builds) {
    write(`${b.label}: ${order.map((s) => `${s} ${b.stages.get(s) ?? "absent"}`).join(", ")}\n`);
    for (const [s, how] of b.stages) if (how === "ran") total.set(s, (total.get(s) ?? 0) + 1);
  }
  write(`runs in ${builds.length} builds: ${order.map((s) => `${s} ${total.get(s)}`).join(", ")}\n`);
  write(`the builder's configuration file: ${configBytes} bytes\n`);
  write(`the denying source policy given to docker directly (the control): ${control}\n`);
  write("the same policy in this process's environment only: not applied (every build succeeded)\n");
  const ok =
    builds.length === 5 &&
    control === "denied" &&
    configBytes === 0 &&
    order.every((s) => total.get(s) === (["deps", "build", "test"].includes(s) ? 1 : 4)) &&
    ["deps", "build", "test"].every((s) => builds[0]?.stages.get(s) === "ran");
  write(ok ? "as expected\n" : "NOT as expected\n");
  return ok ? 0 : 1;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2), (s) => process.stdout.write(s));
}
