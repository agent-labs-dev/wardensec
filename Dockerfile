# Warden image: supply chain, workload and repository invariants.
#
# Toolchain: npm with a v3 lockfile (D16).
# Stages: deps (network: fetch + signature audit) -> build (offline) -> setup-build (offline: the setup tree) and
# test (offline; a failing suite fails the build); prod-deps (offline: prune verified packages) and setup-deps (network: the
# setup tree's own install); runtime (distroless, nonroot, by digest), which copies from build, setup-build, prod-deps and setup-deps.
# Node 22 LTS with the patch pinned; both base images pinned by digest - bump the two digests together.
# Build and test on the build platform. Install runtime dependencies for the target platform.
# No `# syntax=` line: the frontend is the one built into the pinned BuildKit, never one fetched by tag
# (tools/dockerfile-frontend.test.ts). Use no instruction flag that frontend may lack (--mount, --link, --chmod, heredocs).
ARG NODE_IMAGE=docker.io/library/node:22.22.1-bookworm-slim@sha256:4f77a690f2f8946ab16fe1e791a3ac0667ae1c3575c3e4d0d4589e9ed5bfaf3d
ARG RUNTIME_IMAGE=gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b7570658e8477de39e2f4a1dd25db2f836d68a0ba771251572d23bb4f8e

# ---- deps: the only stage that talks to the registry -------------------------------------------
# Build platform, not target platform: deps and build produce platform-neutral JS and test runs the suite on it, so a
# multi-platform build compiles and tests once, natively, instead of once more per target under QEMU.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS deps
WORKDIR /app
ENV CI=true \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false
# The four tools the suite runs that are not npm packages, by exact Debian version (deps.allowlist `# tools`):
# The build and test stages use ssh-keygen, dash, openssl and git. The runtime uses its own base.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client=1:9.2p1-2+deb12u10 dash=0.5.12-2 openssl=3.0.22-1~deb12u2 git=1:2.39.5-0+deb12u3 \
 && rm -rf /var/lib/apt/lists/*
COPY package.json package-lock.json .npmrc ./
# The signature audit runs twice and passes only on two equal passes (the script says why).
COPY tools/release/audit-signatures.sh /usr/local/lib/wardensec-build/audit-signatures.sh
RUN npm ci --ignore-scripts \
 && sh /usr/local/lib/wardensec-build/audit-signatures.sh

# ---- build: compile, no network ----------------------------------------------------------------
FROM deps AS build
COPY . .
# npm run build emits with tsconfig.build.json: no comments and no source maps reach dist/ (and build:setup's
# project extends it, so none reach setup-dist/ either).
RUN --network=none NODE_OPTIONS=--max-old-space-size=8192 npm run build
# The runbooks travel inside the image. The console serves /runbooks/<id> from this one file,
# written from runbooks/*.md, and reads nothing outside /app; the runtime stage already copies dist/. A runbook with an
# id the console would refuse, a NUL, an oversize page or no index fails the build here.
RUN --network=none npx tsx tools/build-runbooks.ts --out dist/runbooks.json
RUN --network=none chmod 0644 models.lock NOTICE LICENSE

# ---- setup-build: the second tree ----------------------------------------------------------------
# The same source, a different tsc project: src/setup/** and what it imports, emitted to setup-dist/ and copied to
# /opt/wardensec in the runtime stage. tsconfig.json excludes src/setup, so dist/ and setup-dist/ are disjoint and the
# deployed entry point carries no byte of the setup code. Its entry is /opt/wardensec/setup/main.js.
FROM --platform=$BUILDPLATFORM build AS setup-build
ARG RELEASE=unreleased
RUN --network=none NODE_OPTIONS=--max-old-space-size=8192 npm run build:setup
# The act catalogue travels INSIDE the image, beside the entry point that reads it, because setup mode holds no
# s3:GetObject and so cannot fetch the release's own copy (src/setup/catalogue.ts). tools/acts.ts builds it from the
# same templates this image was built from and hashes it the way capabilities.json is hashed; the release publishes
# an identical file under the same name, and the operator can hold the two hashes to each other.
RUN --network=none npx tsx tools/acts.ts --release "$RELEASE" --out setup-dist/setup/acts.json
# The two files the install checklist's own rows read beside themselves, so setup mode runs the SAME rows the hosted
# /install page runs rather than a second implementation (src/setup/rows.ts, src/install/bundle.ts). Neither is a
# power: capabilities.json is the list of what Warden may do, and the public suffix list decides where one hostname
# sits under another.
RUN --network=none npx tsx tools/capabilities.ts --release "$RELEASE" --out setup-dist/setup/capabilities.json \
 && cp data/public-suffix-list.dat data/measured-run-times.json setup-dist/setup/
# Pass the release tag as RELEASE when building a release image. The catalogue hash covers { v, release, acts },
# so an image built with the default `unreleased` fails the operator's `--expect-acts-sha` check for a release.
# Verify that RELEASE is a release tag or `unreleased` and both generated files record that exact value.
RUN --network=none set -eu; \
    case "$RELEASE" in unreleased|v[0-9]*) : ;; \
      *) echo "RELEASE=$RELEASE is neither a v* release tag nor 'unreleased'" >&2; exit 1 ;; esac; \
    for f in setup-dist/setup/acts.json setup-dist/setup/capabilities.json; do \
      got=$(node -e 'process.stdout.write(String(JSON.parse(require("fs").readFileSync(process.argv[1],"utf8")).release))' "$f"); \
      [ "$got" = "$RELEASE" ] || { echo "$f records release $got; this image was built as $RELEASE" >&2; exit 1; }; \
    done

ARG WD_BUILD_PROFILE=""
RUN --network=none node tools/release/profile-artifacts.mjs
RUN --network=none mkdir -p setup-dist/trial/relay setup-dist/trial/worker \
 && npx tsx tools/release/trial-helper.ts setup-dist/trial \
 && find dist setup-dist -type f -exec chmod 0644 {} + \
 && find dist setup-dist -type d -exec chmod 0755 {} + \
 && chmod 0750 setup-dist/trial/relay setup-dist/trial/worker \
 && chown 65529:65528 setup-dist/trial/relay && chown 65530:65528 setup-dist/trial/worker
RUN --network=none npx tsx tools/release/runtime-package.ts /app/runtime-meta

# ---- test: typecheck + lint + hermetic suites gate the image ------------------------------------
FROM build AS test
# The build's own date, so src/authority/kernel/license-keys.test.ts holds the built-in license keys' horizon to it.
ARG SOURCE_DATE_EPOCH
# The launcher refuses to run as root (ROOT_USER), so the suite that drives it runs as the image's unprivileged user.
# Only what vitest writes is handed over: its cache directory and /app for its temporary bundled config file.
RUN mkdir -p /app/node_modules/.vite && chown -R node:node /app/node_modules/.vite && chown node:node /app
USER node
RUN --network=none NODE_OPTIONS=--max-old-space-size=8192 npm run typecheck \
    && npm run lint \
    && npm test

# ---- prod-deps: production dependency set only ---------------------------------------------------
FROM ${NODE_IMAGE} AS prod-deps
WORKDIR /app
ENV CI=true \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false
COPY package.json package-lock.json .npmrc ./
# Only deps contacts the registry for this lock. Its two signature audits cover the whole tree.
COPY --from=deps /app/node_modules ./node_modules
RUN --network=none npm prune --offline --ignore-scripts --omit=dev --no-audit
# The runtime needs neither the tests, the docs nor the source maps of its dependencies. Pruning them also keeps the
# example credentials that dependency test suites carry (zod ships its TypeScript tests) out of the rootfs secret scan.
# License and notice files stay: redistribution terms require them, whatever their extension.
COPY tools/release/dependency-licences.sh /usr/local/lib/wardensec-build/dependency-licences.sh
RUN --network=none sh /usr/local/lib/wardensec-build/dependency-licences.sh
RUN --network=none find node_modules -depth -type d \( -name tests -o -name test -o -name __tests__ -o -name .github \) -exec rm -rf {} +  && find node_modules -type f \( -name '*.test.*' -o -name '*.spec.*' -o -name '*.md' -o -name '*.markdown' -o -name '*.map' \)       ! -iname 'LICENSE*' ! -iname 'LICENCE*' ! -iname 'NOTICE*' ! -iname 'COPYING*' -delete

# ---- setup-deps: the setup tree's own dependency set ----------------------------------------------
# A separate manifest and lockfile, installed and audited for each target platform, followed by the same prune.
# It becomes /opt/wardensec/node_modules, and Node resolves bare specifiers upward from the importing
# file, so it is reachable from /opt/wardensec/setup/*.js and from nothing under /app.
#
# WHAT IT HOLDS, AND WHY IT IS NOT THE DEPLOYED SET. One @aws-sdk/client-* per service named in SETUP_ACTIONS
# (src/setup/actions.ts) and nothing else — src/setup/mode.test.ts derives that list from the constant and holds this
# manifest to it in both directions. So the setup tree carries @aws-sdk/client-cloudformation, which the deployed
# tree must not be able to construct even by defect, and it does NOT carry the scanner's own clients (kms, rds,
# guardduty, eventbridge, cloudwatch-logs, s3-control, account, route53resolver): a package that no allowed pair can
# reach is a client somebody could still call, so it is absent rather than unused.
FROM ${NODE_IMAGE} AS setup-deps
WORKDIR /setup
ENV CI=true \
    NPM_CONFIG_UPDATE_NOTIFIER=false \
    NPM_CONFIG_FUND=false
COPY setup/package.json setup/package-lock.json setup/.npmrc ./
COPY tools/release/audit-signatures.sh /usr/local/lib/wardensec-build/audit-signatures.sh
RUN npm ci --ignore-scripts --omit=dev \
 && sh /usr/local/lib/wardensec-build/audit-signatures.sh
COPY tools/release/dependency-licences.sh /usr/local/lib/wardensec-build/dependency-licences.sh
RUN --network=none sh /usr/local/lib/wardensec-build/dependency-licences.sh
RUN --network=none find node_modules -depth -type d \( -name tests -o -name test -o -name __tests__ -o -name .github \) -exec rm -rf {} +  && find node_modules -type f \( -name '*.test.*' -o -name '*.spec.*' -o -name '*.md' -o -name '*.markdown' -o -name '*.map' \)       ! -iname 'LICENSE*' ! -iname 'LICENCE*' ! -iname 'NOTICE*' ! -iname 'COPYING*' -delete

# ---- runtime: distroless nodejs22, numeric nonroot, read-only root filesystem -----------------------
FROM ${RUNTIME_IMAGE} AS runtime
LABEL org.opencontainers.image.vendor="Agent Labs Inc."
ARG GIT_SHA=unknown
WORKDIR /app
COPY --from=prod-deps /app/node_modules ./node_modules
COPY --from=setup-build /app/runtime-meta/package.json ./package.json
COPY --from=build /app/NOTICE ./NOTICE
COPY --from=build /app/LICENSE ./LICENSE
COPY --from=setup-build /app/runtime-meta/LICENSE-EE ./LICENSE-EE
COPY --from=setup-build /app/dist ./dist
COPY --from=build /app/models.lock ./models.lock
# The setup tree. It is in the image so that one digest is both the scanner and the
# operator's CLI, and it is under /opt because the deployed CMD below grants --allow-fs-read=/app and nothing else:
# a deployed process that reached for this path fails with ERR_ACCESS_DENIED before the module is evaluated, which is
# the capability that is not present rather than the code path that is not called
# (tools/setup-isolation.test.ts proves it against the running Node).
# Each tree resolves its own node_modules and neither reads the other's path, and the two sets are now genuinely
# different sets from two lockfiles: /app gets the deployed production set, /opt/wardensec gets setup/package-lock.json.
# That is what makes "the deployed image cannot construct a CloudFormation client" a statement about a package that
# is not on the path rather than about a call nobody writes — and it is why the act engine works at all, since
# @aws-sdk/client-cloudformation is deliberately absent from the root manifest (src/setup/mode.test.ts holds both).
COPY --from=setup-build /app/setup-dist/ /opt/wardensec/
COPY --from=setup-deps /setup/node_modules /opt/wardensec/node_modules
# The setup tree's own manifest, not the deployed one: it is the nearest package.json to /opt/wardensec/setup/*.js, so
# it is the file whose "type": "module" makes those files ESM, and a reader who runs `cat` on it should find the
# dependency set that is actually beside it.
COPY --from=setup-build /app/runtime-meta/setup/package.json /opt/wardensec/package.json
COPY --from=build /app/LICENSE /opt/wardensec/LICENSE
RUN ["/nodejs/bin/node", "/opt/wardensec/setup/main.js", "setup", "--help"]
RUN ["/nodejs/bin/node", "--permission", "--allow-fs-read=/app", "--disallow-code-generation-from-strings", "/app/dist/main.js", "--help"]
# Only /tmp (a memory-backed emptyDir in the CronJob) is writable; the image assumes readOnlyRootFilesystem.
ENV NODE_ENV=production \
    TMPDIR=/tmp \
    WARDEN_CONFIG=/etc/wardensec/config.yaml
USER 65532:65532
# On ECS Fargate a task's /tmp is a volume: one the image does not declare comes up root-owned and 65532 cannot write
# it; one it declares takes the base image's mode (1777). Declared after the last RUN, so no build step's /tmp writes
# are dropped. On EKS every pod mounts its own emptyDir at /tmp, which stands over this (tools/check-manifests.test.ts).
VOLUME ["/tmp"]
# ENTRYPOINT of the base image is the node binary; the CronJob overrides these args.
# Node 22 has no --allow-net flag (it rejects it as a bad option); the permission model covers fs only.
# This CMD is DEPLOYED mode and grants no read under /opt: that is what keeps the setup tree unreadable from here.
# The `warden setup` command supplies the flags for the setup entry point.
CMD ["--permission", "--allow-fs-read=/app", "--allow-fs-read=/var/run/secrets", "--allow-fs-read=/etc/wardensec", \
     "--allow-fs-read=/tmp", "--allow-fs-write=/tmp", "--disallow-code-generation-from-strings", "--use-env-proxy", \
     "--max-old-space-size=900", "/app/dist/main.js"]
