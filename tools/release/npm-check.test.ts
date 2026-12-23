import { createHash } from "node:crypto";
import { expect, it, vi } from "vitest";
import { openCore, ROOT } from "../open-core-paths.js";
import { checkRegistry } from "./npm-check.js";
import { CORE_LICENCE, packageLicence, packageMetadata } from "./npm-pack.js";

const expected = {
  release: "v0.1.0",
  commit: "a".repeat(40),
  tarball: Buffer.from("packed bytes"),
  repository: "https://github.com/agent-labs-dev/core",
};
const { repository, commit } = expected;
const predicateType = "https://example.com/provenance/v1";
const ref = "refs/tags/npm/v0.1.0";
const path = ".github/workflows/npm-publish.yml";
const digest = createHash("sha512").update(expected.tarball).digest();
const registry = "https://registry.npmjs.org";
const url = `${registry}/-/npm/v1/attestations/wardensec@0.1.0`;

function fixture() {
  const statement = {
    _type: "https://in-toto.io/Statement/v1",
    predicateType,
    subject: [{ name: "pkg:npm/wardensec@0.1.0", digest: { sha512: digest.toString("hex") } }],
    predicate: {
      buildDefinition: {
        buildType: "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
        externalParameters: { workflow: { repository, path, ref } },
        resolvedDependencies: [{ uri: `git+${repository}@${ref}`, digest: { gitCommit: commit } }],
      },
    },
  };
  const pkg = {
    name: "wardensec",
    version: "0.1.0",
    license: "FSL-1.1-ALv2",
    repository: { type: "git", directory: "launcher/npm", url: `git+${repository}.git` },
    dist: { integrity: `sha512-${digest.toString("base64")}`, attestations: { url, provenance: { predicateType } } },
  };
  const records = new Map(
    ["0.0.0-stage", "0.0.1"].map((version) => [
      version,
      { name: "wardensec", version, deprecated: "Use the current release" },
    ]),
  );
  const attestation = {
    predicateType,
    bundle: { dsseEnvelope: { payloadType: "application/vnd.in-toto+json", payload: "" } },
  };
  const attestations = [attestation];
  const read = vi.fn(async (address: string) => {
    await Promise.resolve();
    if (address === url) {
      attestation.bundle.dsseEnvelope.payload = Buffer.from(JSON.stringify(statement)).toString("base64");
      return { attestations };
    }
    if (address === `${registry}/wardensec/0.1.0`) return pkg;
    for (const [version, record] of records) if (address === `${registry}/wardensec/${version}`) return record;
    throw Error("unexpected address");
  });
  const verify = vi.fn(() => Promise.resolve());
  return { read, verify, pkg, records, attestations, statement, run: () => checkRegistry(expected, read, verify) };
}

it("binds the verified registry subject to one exact workflow identity, tag and commit", async () => {
  const f = fixture();
  await f.run();
  expect(f.read).toHaveBeenCalledTimes(4);
  expect(f.verify).toHaveBeenCalledWith(f.attestations[0]?.bundle, {
    certificateIssuer: "https://token.actions.githubusercontent.com",
    certificateIdentityURI:
      /^https:\/\/github\.com\/agent-labs-dev\/core\/\.github\/workflows\/npm-publish\.yml@refs\/tags\/npm\/v0\.1\.0$/,
    tlogThreshold: 1,
    ctLogThreshold: 1,
  });
});
it.each([
  "missing",
  "duplicated",
  "wrong predicate",
  "wrong repository",
  "wrong workflow",
  "wrong ref",
  "commit",
  "digest",
  "bad signature",
  "redirect",
  "version",
  "licence",
  "0.0.0-stage",
  "0.0.1",
])("refuses %s", async (fault) => {
  const f = fixture();
  const build = f.statement.predicate.buildDefinition;
  const workflow = build.externalParameters.workflow;
  const dep = build.resolvedDependencies[0];
  const subject = f.statement.subject[0];
  if (!dep || !subject) throw Error("missing subject");
  switch (fault) {
    case "missing":
      f.attestations.length = 0;
      break;
    case "duplicated":
      f.attestations.push(...f.attestations);
      break;
    case "wrong predicate":
      f.statement.predicateType = "https://other.invalid/provenance/v1";
      break;
    case "wrong repository":
      workflow.repository += "-other";
      break;
    case "wrong workflow":
      workflow.path += "x";
      break;
    case "wrong ref":
      workflow.ref = "refs/heads/main";
      break;
    case "commit":
      dep.digest.gitCommit = "b".repeat(40);
      break;
    case "digest":
      subject.digest.sha512 = "0".repeat(128);
      break;
    case "bad signature":
      f.verify.mockRejectedValueOnce(Error("invalid"));
      break;
    case "redirect":
      f.pkg.dist.attestations.url = "https://other.invalid";
      break;
    case "version":
      f.pkg.version = "0.0.1";
      break;
    case "licence":
      f.pkg.license = "MIT";
      break;
    default: {
      const record = f.records.get(fault);
      if (!record) throw Error("missing legacy record");
      record.deprecated = " ";
    }
  }
  await expect(f.run()).rejects.toThrow();
});
it.each([1, 2, 3, 4])("stops at unavailable registry read %i", async (step) => {
  const f = fixture();
  const read = vi.fn(async (address: string): Promise<unknown> => {
    if (read.mock.calls.length === step) throw Error("read refused");
    return await f.read(address);
  });
  await expect(checkRegistry(expected, read, f.verify)).rejects.toThrow("read refused");
  expect(read).toHaveBeenCalledTimes(step);
});

it("selects the licence pinned by the reviewed npm cut", () => {
  const { publication } = openCore();
  const licence = packageLicence(ROOT, publication);
  expect(packageMetadata({}, publication, licence).license).toBe(CORE_LICENCE);
});

it("requires explicit private publishing to verify a registry entry without provenance", async () => {
  const f = fixture();
  Reflect.deleteProperty(f.pkg.dist, "attestations");
  await expect(f.run()).rejects.toThrow("Expected npm provenance");
  const check = () => checkRegistry({ ...expected, privatePublisher: true }, f.read, f.verify);
  await check();
  expect(f.verify).not.toHaveBeenCalled();
  f.records.clear();
  await expect(check()).rejects.toThrow();
  f.pkg.dist.integrity += "different";
  await expect(check()).rejects.toThrow("Registry package differs");
});

it("checks any advertised provenance even with a private publisher", async () => {
  const f = fixture();
  f.verify.mockRejectedValueOnce(Error("invalid signature"));
  await expect(checkRegistry({ ...expected, privatePublisher: true }, f.read, f.verify)).rejects.toThrow(
    "invalid signature",
  );
});
