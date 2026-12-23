import { describe, expect, it } from "vitest";
import { type EstateOptions, estate, FOREIGN, foreignManifest, MANIFEST, shapeIssues } from "../__fixtures__/estate.js";
import { BundleError } from "../bundle.js";
import { r03Capabilities } from "./r03-capabilities.js";

async function r3(opts: EstateOptions = {}) {
  const e = estate(opts);
  const result = await r03Capabilities(e.deps).run(e.ctx);
  expect(shapeIssues(result)).toEqual([]);
  return { e, result };
}

const sha4 = MANIFEST.sha256.slice(0, 4);

describe("R3 What Warden may read, write, dial and receive", () => {
  it("is done when every widening stack carries this release's manifest hash, and shows the manifest in words", async () => {
    const { result } = await r3();
    expect(result.status).toBe("done");
    expect(result.summary).toBe(
      `Every stack that widens what Warden may do was launched with this release's manifest (${MANIFEST.sha256.slice(0, 12)}...).`,
    );
    const evidence = Object.fromEntries(result.evidence.map((e) => [e.label, e.value]));
    // The provenance is read before any value, because every line after it is this release's declaration of itself.
    expect(result.evidence[0]?.label).toBe("Where these lines come from");
    expect(evidence["Where these lines come from"]).toContain("Warden read none of it from your environment");
    expect(evidence.Manifest).toBe(`r1 · ${MANIFEST.sha256}`);
    expect(evidence.Reads).toBe("2 AWS roles; 1 Kubernetes identity");
    expect(evidence["Writes, declared"]).toBe(
      "console: Warden's state bucket, under wardensec/wardensec/console/*; scanner: logs:/wardensec/ledger; scanner: Warden's state bucket, under wardensec/wardensec/*",
    );
    expect(evidence["Dials, declared"]).toBe(
      "scanner proxy: 1 host; sink: nothing; console: the load balancer's public keys; this page: AWS APIs, public DNS resolvers, the load balancer's public keys, this install's own addresses",
    );
    expect(evidence["Receives, declared"]).toBe(
      "the console address (alb-cognito); the signing address (alb-cognito); the console address at /install* (alb-cognito, until finish-setup)",
    );
    expect(evidence["wardensec-edge reviewed"]).toBe(`${MANIFEST.sha256.slice(0, 12)}...`);
  });

  // The manifest is deliberately built against the repository's fictional estate, so that one release names no
  // customer's account and its hash is the same string for everyone. This row renders it, and must never render it in
  // the same grammar as a live-read row: an operator read s3://wardensec-state-000000000000-abcdefgh/... and
  // hosts in a region they do not run in as facts about their own account. A manifest bound to a fictional estate that
  // is not this fixture's is the only way to see it, because the fixture builds both from the same constants.
  it("prints no binding of the environment the manifest was built against", async () => {
    const manifest = foreignManifest();
    const { result } = await r3({
      bundle: { capabilities: () => manifest },
      edge: { parameters: { ReviewedCapabilities: manifest.sha256 } },
      hub: { parameters: { ReviewedCapabilities: manifest.sha256 } },
    });
    expect(result.status).toBe("done");
    const values = result.evidence.map((e) => e.value);
    for (const foreign of [FOREIGN.account, FOREIGN.console, FOREIGN.signer, FOREIGN.region]) {
      expect(values.filter((v) => v.includes(foreign))).toEqual([]);
    }
    // The roles those bindings play are what the operator reads instead, and the hash still covers the exact list.
    const evidence = Object.fromEntries(result.evidence.map((e) => [e.label, e.value]));
    expect(evidence["Writes, declared"]).toBe("scanner: Warden's state bucket, under wardensec/wardensec/runs/*");
    expect(evidence["Receives, declared"]).toBe(
      "the console address (alb-cognito); the signing address (alb-cognito); the console address at /install* (alb-cognito, until finish-setup)",
    );
    expect(evidence.Manifest).toBe(`r1 · ${manifest.sha256}`);
  });

  it("names both hashes when a stack was reviewed against another manifest", async () => {
    const reviewed = `3f9a${"0".repeat(60)}`;
    const { result } = await r3({ hub: { parameters: { ReviewedCapabilities: reviewed } } });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      `This release's capability manifest changed (3f9a0000... -> ${MANIFEST.sha256.slice(0, 8)}...), so wardensec-hub has no record that you reviewed it.`,
    );
    expect(result.fix?.copy).toBe("warden --root-sha256=<root-sha256> setup show --to <release> --step A04");
    expect(result.fix?.text).toBe(
      "Read it with `warden --root-sha256=<root-sha256> setup show --to <release> --step A04`; running A06 (the hub) again records that you reviewed it (it fills wardensec-hub's ReviewedCapabilities from this release).",
    );
    expect(result.fix?.link).toMatch(
      /^https:\/\/signin\.aws\.amazon\.com\/switchrole\?account=111111111111&roleName=wardensec-iac-deploy/,
    );
    expect(decodeURIComponent(result.fix?.link ?? "")).toContain("#/stacks/update/template?stackId=");
  });

  // THE REMEDY NAMED SOMETHING THAT COULD NOT BE DONE. "update <stack> and set ReviewedCapabilities to the value
  // below" was, until the hash reached a resource, an instruction CloudFormation refused: an update whose only
  // difference is a parameter nothing references produces no resource change, and a change set with no changes is
  // FAILED with "The submitted information didn't contain changes". An operator who re-ran the act, read the new
  // value on the card and watched AWS refuse it had done everything the row asked. Each stack now names the act that
  // submits its template, and says why that act moves the hash.
  it("names the step that records the review, per stack", async () => {
    const reviewed = `3f9a${"0".repeat(60)}`;
    const hub = await r3({ hub: { parameters: { ReviewedCapabilities: reviewed } } });
    expect(hub.result.fix?.text).toContain("running A06 (the hub) again");
    expect(hub.result.fix?.text).toContain("wardensec-hub's ReviewedCapabilities");
    const edge = await r3({ edge: { parameters: { ReviewedCapabilities: reviewed } } });
    expect(edge.result.fix?.text).toContain("running A10 (the console endpoint) again");
    expect(edge.result.fix?.text).toContain("wardensec-edge's ReviewedCapabilities");
  });

  it("refuses a stack launched with no review hash at all", async () => {
    const { result } = await r3({ edge: { parameters: { ReviewedCapabilities: "" } } });
    expect(result.summary).toBe(
      `wardensec-edge runs with no ReviewedCapabilities, so nobody recorded reviewing this release's manifest (${sha4}...).`,
    );
    expect(result.fix?.text).toContain("A10 (the console endpoint)");
    expect(result.fix?.link).toMatch(/^https:\/\/eu-central-1\.console\.aws\.amazon\.com\/cloudformation\/home/);
  });

  it("needs the hub updated when its template does not carry the parameter yet", async () => {
    const { result } = await r3({ hub: { parameters: { ReviewedCapabilities: undefined } } });
    expect(result.status).toBe("needs_you");
    expect(result.summary).toBe(
      "wardensec-hub runs a template without ReviewedCapabilities; it gains the parameter when it is updated to this release.",
    );
  });

  it("refuses a manifest that did not ship or does not match its own hash", async () => {
    const { result } = await r3({
      bundle: {
        capabilities: () => {
          throw new BundleError(
            "capabilities.json is not at /var/task/capabilities.json",
            "Publish the release again.",
          );
        },
      },
    });
    expect(result.status).toBe("problem");
    expect(result.summary).toBe(
      "This release's capability manifest could not be read: capabilities.json is not at /var/task/capabilities.json.",
    );
    // THE REMEDY IS THE BUNDLE'S, NOT THIS ROW'S. The compiled-in sentence told everybody to publish the release
    // again from its tag; from a checkout, where `--capabilities` named a manifest that had just been built, that
    // sent the operator to rebuild a release over a file that was on disk and readable.
    expect(result.fix?.text).toBe("Publish the release again.");
  });

  it("checks only the console endpoint stack before a hub exists", async () => {
    const { result } = await r3({ hub: null });
    expect(result.status).toBe("done");
    expect(result.evidence.some((e) => e.label === "wardensec-hub reviewed")).toBe(false);
  });
});
