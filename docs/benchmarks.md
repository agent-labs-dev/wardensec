# Benchmarks and proof artifacts

Every number here comes from a shipped verification suite, a recorded console replay, or a signed release artifact for
`v0.1.1`. Each row says how to check it: **reproduce from this repo** with the named command, or **inspect in the
signed bundle** (fetch it with
`warden --root-sha256=05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83 bundle fetch --to v0.1.1`, adding
`--now` during the 72-hour wait; the named file sits at the bundle root). The README keeps only the headline
numbers; this page is the full table.

| Proof surface | Result | Inspect or verify |
|---|---|---|
| Rule & check engine | 59 code rules + 13 live-event rules, with live forwarding from the regions included in setup | Reproduce from this repo: [rule catalog](reference/CATALOG.md) and [coverage map](reference/COVERAGE.md) |
| Offline detection self-play | 95 / 95 attacks detected across 55 techniques (12 / 13 benign scenarios quiet) | Reproduce from this repo: `npx vitest run src/cli/selfplay-verify.test.ts`; scores pinned in `tools/selfplay-score.json`. With an eligible stored release, `warden selfplay --verify` runs the same check offline |
| Vulnerability & threat intel | 29 / 29 (100% precision & recall) across 21 cases (KEV, malicious hashes, distro backports, lying tags), scored on advisories built into the suite. Separately, the live feed publishes 25 signed advisory files (shards) plus the KEV list, and each release image carries 18,873 threat indicators | Reproduce from this repo: `npx vitest run src/replay/vulns.bench.test.ts`; build-time results pinned in `tools/selfplay-score.json` |
| Standing-order swarm simulation | 200 / 200 expected attacker targets contained, plus 10 / 40 race-condition keys contained, 0 false-positive actions across 144 harmless operations (72 matched and held for human review) | Inspect in the signed bundle: `swarm-bench.json` at the bundle root (`warden --root-sha256=05219e5db699baea4fbd907704cb46b6ac218eedf256a5af44e622d4acf3cd83 bundle fetch --to v0.1.1`) |
| Containment pipeline simulation (virtual clock) | 31 s median (37 s p95) from the event reaching Warden to a plan; AWS delivery comes first, assumed at 60 to 150 s (111 s median); 72 s p95 (excluding throttle wait) sign-to-containment (up to 10 steps); 100% containment on unrestricted runs | Inspect in the signed bundle: `contain-bench.json` at the bundle root (168-run release benchmark) |
| Local zero-deploy trial | Zero AWS deployment, to a local browser viewer; 0 AWS resources created; 0 leftover containers | Reproduce from this repo: run `warden try` on Linux (15 allowlisted operations, `src/trial/operations.ts`) |
| Recorded EKS console replay | 96 findings, ranked into 7 fixes that close 28 of them, including all 9 criticals; 80 s to 8-step plan, 34 s after passkey signing | Recorded demo (sample accounts, fixed-clock replay with a simulated passkey schedule, human review excluded; not a live measurement of an install): [demo.wardensec.ai](https://demo.wardensec.ai) |
| AWS hosting cost (reference sizing in us-east-1) | $0 Watch licence (~$216/mo ECS or ~$201/mo EKS reusing VPC endpoints; ~$7/day sandbox pilot); a shared EKS hub can watch multiple AWS accounts, with additional usage billed by AWS | [Pricing](https://wardensec.ai/pricing#aws) |
