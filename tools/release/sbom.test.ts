import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { dpkg, dpkgCopyright, npmManifest, ociTar } from "./__fixtures__/oci.js";
import { noticesText } from "./notices.js";
import { osPackages, SbomError, sbom } from "./sbom.js";
import { readTar, TarError, writeTar } from "./tar.js";

const ROOT = new URL("../../", import.meta.url);
const lock = { path: "package-lock.json", bytes: readFileSync(new URL("package-lock.json", ROOT)) };
const setupLock = { path: "setup/package-lock.json", bytes: readFileSync(new URL("setup/package-lock.json", ROOT)) };
const psl = readFileSync(new URL("data/public-suffix-list.dat", ROOT));
const yaml = npmManifest("yaml", "2.9.0", "ISC");
const amd = ociTar([
  [dpkg("libc6", "2.36-9+deb12u13", "amd64"), dpkgCopyright("libc6")],
  [
    dpkg("tzdata", "2025b-0+deb12u1", "all"),
    dpkgCopyright("tzdata"),
    yaml,
    { path: "app/dist/data/public-suffix-list.dat", data: psl },
  ],
]);
const arm = ociTar([[dpkg("libc6", "2.36-9+deb12u13", "arm64"), dpkgCopyright("libc6"), yaml]], "arm64");

const input = {
  release: "v1.2.3",
  sourceDateEpoch: 1_760_000_000,
  lockfiles: [lock, setupLock],
  productLicense: readFileSync(new URL("LICENSE", ROOT)),
  runtimeImages: [
    { platform: "linux/amd64", tar: amd },
    { platform: "linux/arm64", tar: arm },
  ],
  lambdas: [
    {
      zip: "checks.zip",
      files: [
        { name: "THIRD_PARTY_NOTICES", data: Buffer.from("yaml@2.9.0 (ISC)\n") },
        { name: "public-suffix-list.dat", data: psl },
      ],
    },
  ],
};

type Pkg = {
  name: string;
  versionInfo: string;
  comment?: string;
  licenseDeclared: string;
  externalRefs?: { referenceLocator: string }[];
};
const doc = () =>
  JSON.parse(sbom(input).toString("utf8")) as {
    packages: Pkg[];
    creationInfo: { created: string };
    hasExtractedLicensingInfos: { licenseId: string; extractedText: string }[];
  };

describe("sbom", () => {
  it("lists only the shipped npm packages, agrees with their notices, and names Warden and the suffix list", () => {
    const { packages, hasExtractedLicensingInfos } = doc();
    const npm = packages.filter((p) => p.externalRefs?.some((r) => r.referenceLocator.startsWith("pkg:npm/")));
    expect(npm).toMatchObject([{ name: "yaml", versionInfo: "2.9.0", licenseDeclared: "ISC" }]);
    expect(npm[0]?.comment).toContain("checks.zip");
    expect(noticesText(input.lockfiles).toString()).toContain("\nyaml 2.9.0\n  Licence: ISC\n");
    expect(packages.find((p) => p.name === "public-suffix-list.dat")).toMatchObject({ licenseDeclared: "MPL-2.0" });
    expect(packages.find((p) => p.name === "Warden")?.licenseDeclared).toMatch(/^LicenseRef-Warden-/);
    expect(packages.some((p) => /fsevents|darwin|win32/i.test(p.name))).toBe(false);
    for (const p of packages) {
      expect(p.licenseDeclared).toMatch(/^(ISC|MPL-2.0|LicenseRef-(?:Debian|Warden)-[a-f0-9]{16})$/);
      if (p.licenseDeclared.startsWith("LicenseRef-"))
        expect(hasExtractedLicensingInfos).toContainEqual({
          licenseId: p.licenseDeclared,
          extractedText: expect.stringMatching(/\S/),
        });
    }
  });

  it("lists the runtime image's operating-system packages for each platform", () => {
    const os = doc()
      .packages.filter((p) => p.comment?.startsWith("runtime image"))
      .map((p) => `${p.comment} ${p.name} ${p.versionInfo}`)
      .sort();
    expect(os).toEqual([
      "runtime image linux/amd64 libc6 2.36-9+deb12u13",
      "runtime image linux/amd64 tzdata 2025b-0+deb12u1",
      "runtime image linux/arm64 libc6 2.36-9+deb12u13",
    ]);
  });

  it("is deterministic and dated from SOURCE_DATE_EPOCH", () => {
    expect(sbom(input).equals(sbom({ ...input, lockfiles: [lock, setupLock] }))).toBe(true);
    expect(doc().creationInfo.created).toBe("2025-10-09T08:53:20Z");
  });

  it.each([
    ["unlisted-package", "1.0.0", "MIT", "has no release package notice", undefined],
    ["esbuild", "0.28.2", "MIT", "has no release package notice", { dev: true }],
    ["fsevents", "2.3.3", "MIT", "has no release package notice", { os: ["darwin"] }],
    ["yaml", "2.9.0", "UNLICENSED", "has no declared SPDX licence", { license: "ISC" }],
    ["yaml", "2.9.0", "MIT", "differs from its notice", { license: "ISC" }],
  ] as const)("refuses invalid shipped manifest %s@%s (%s)", (name, version, licence, reason, lockFields) => {
    const { packages } = JSON.parse(lock.bytes.toString("utf8")) as { packages: Record<string, unknown> };
    expect(packages[`node_modules/${name}`]).toEqual(
      lockFields === undefined ? undefined : expect.objectContaining({ version, ...lockFields }),
    );
    const tar = ociTar([[dpkg("libc6", "2.36", "amd64"), dpkgCopyright("libc6"), npmManifest(name, version, licence)]]);
    expect(() => sbom({ ...input, runtimeImages: [{ platform: "linux/amd64", tar }] })).toThrow(
      new SbomError(`linux/amd64: app/node_modules/${name}: ${name}@${version} ${reason}`),
    );
  });

  it("refuses conflicting licences for the same package across shipped images", () => {
    const armWithDifferentLicence = ociTar(
      [[dpkg("libc6", "2.36", "arm64"), dpkgCopyright("libc6"), npmManifest("yaml", "2.9.0", "MIT")]],
      "arm64",
    );
    expect(() =>
      sbom({
        ...input,
        runtimeImages: [
          { platform: "linux/amd64", tar: amd },
          {
            platform: "linux/arm64",
            tar: armWithDifferentLicence,
          },
        ],
      }),
    ).toThrow(new SbomError("linux/arm64: app/node_modules/yaml: yaml@2.9.0 has conflicting licences"));
  });

  it("reads Debian copyright through an in-directory package symlink", () => {
    const copyright = dpkgCopyright("gcc-12-base");
    const tar = ociTar([
      [dpkg("libgcc-s1", "12.2.0-14", "amd64"), { path: "usr/share/doc/libgcc-s1", link: "gcc-12-base" }, copyright],
    ]);
    const result = JSON.parse(
      sbom({ ...input, runtimeImages: [{ platform: "linux/amd64", tar }] }).toString(),
    ) as ReturnType<typeof doc>;
    const pkg = result.packages.find(({ name }) => name === "libgcc-s1");
    expect(pkg?.licenseDeclared).toMatch(/^LicenseRef-Debian-/);
    expect(result.hasExtractedLicensingInfos).toContainEqual({
      licenseId: pkg?.licenseDeclared,
      extractedText: copyright.data.toString().trim(),
    });
  });

  it.each(["../../licenses/gcc-12-base", "/usr/licenses/gcc-12-base"])(
    "refuses a Debian copyright symlink out of the documentation directory (%s)",
    (link) => {
      const copyright = dpkgCopyright("gcc-12-base");
      const tar = ociTar([
        [
          dpkg("libgcc-s1", "12.2.0-14", "amd64"),
          { path: "usr/share/doc/libgcc-s1", link },
          { ...copyright, path: "usr/licenses/gcc-12-base/copyright" },
        ],
      ]);
      expect(() => sbom({ ...input, runtimeImages: [{ platform: "linux/amd64", tar }] })).toThrow(
        new SbomError("libgcc-s1: shipped licence text missing"),
      );
    },
  );

  it("refuses packages without the shipped licence evidence and contradictory bundle notices", () => {
    expect(() => sbom({ ...input, runtimeImages: [{ platform: "linux/amd64", tar: ociTar([[]]) }] })).toThrow(
      SbomError,
    );
    expect(() =>
      sbom({
        ...input,
        runtimeImages: [{ platform: "linux/amd64", tar: ociTar([[dpkg("libc6", "2.36", "amd64")]]) }],
      }),
    ).toThrow(/libc6: shipped licence text missing/);
    expect(() =>
      sbom({
        ...input,
        lambdas: [
          { zip: "checks.zip", files: [{ name: "THIRD_PARTY_NOTICES", data: Buffer.from("yaml@2.9.0 (MIT)\n") }] },
        ],
      }),
    ).toThrow(new SbomError("checks.zip: yaml@2.9.0 has conflicting licences"));
  });

  it("refuses a shipped suffix list whose licence header is missing", () => {
    expect(() =>
      sbom({
        ...input,
        lambdas: [{ zip: "checks.zip", files: [{ name: "public-suffix-list.dat", data: Buffer.from("test\n") }] }],
      }),
    ).toThrow(/the suffix list's licence header is unreadable/);
  });

  it("lets a later layer's whiteout remove a package", () => {
    const img = ociTar([
      [dpkg("libc6", "1", "amd64"), dpkg("gone", "1", "amd64")],
      [{ path: "var/lib/dpkg/status.d/.wh.gone", data: Buffer.alloc(0) }],
    ]);
    expect(osPackages(img).map((p) => p.name)).toEqual(["libc6"]);
  });
});

describe("tar reader", () => {
  it("round-trips the writer and refuses a corrupted header or blob", () => {
    const t = writeTar([{ path: `${"d/".repeat(60)}f`, data: Buffer.from("hi") }], 7);
    expect(readTar(t).map((e) => [e.path, e.data.toString()])).toEqual([[`${"d/".repeat(60)}f`, "hi"]]);
    const bad = Buffer.from(t);
    bad[0] = 0x41;
    expect(() => readTar(bad)).toThrow(TarError);
    const img = Buffer.from(amd);
    const at = img.indexOf("Package: tzdata");
    expect(at).toBe(-1); // the layer is gzipped; alter a byte inside a blob instead
    const blobAt = img.indexOf("blobs/sha256/") + 512 + 40;
    img[blobAt] = (img[blobAt] as number) ^ 1;
    expect(() => osPackages(img)).toThrow(TarError);
  });
});
