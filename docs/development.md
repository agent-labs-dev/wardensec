# Development

How to build, run and test Warden from this public source snapshot. How to report a problem is in
[CONTRIBUTING.md](../CONTRIBUTING.md); the rules a change must keep are in [security-model.md](security-model.md).

## Build and gates

Use Node.js 22.21 or newer and npm. Install the locked dependencies with lifecycle scripts disabled.

```
npm ci --ignore-scripts
npm run typecheck
npm run build
npm run lint
npm test
```

`npm run build:setup` builds the setup tree and `npm run format` applies the formatter.
The test script runs the exported suites under `src/`. Pass a test path after `npm test --` to run an individual suite.

## Capability manifests

Pass the required release name to print a capability manifest. The first command covers Watch.
The second includes Defend.

```
npm run capabilities -- --release v0.1.0
npm run capabilities -- --release v0.1.0 --defend
```

## Fixtures and replay

- `src/<area>/__fixtures__/` holds that area's builders and recorded inputs. A fixture value is fictional.
- `data/` holds checked-in oracles and generated tables. Tools that compare against a document read it from here.
- `src/replay/` runs a recorded day through the same code a run uses, so a variant replays byte for byte.
  `src/selfplay/` holds the technique and benign corpora and the score.

## Releases

The public snapshot includes code for assembling releases and checking their contents in `tools/release/`.
The vendor signs releases and publishes the signed index. See [Verify an installation](https://wardensec.ai/docs/verify-install)
for the trust record and verification commands.
