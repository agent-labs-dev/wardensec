import { mkdirSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, describe, expect, it } from "vitest";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { COVERED_DEB_APK } from "./distro-release.js";
import { feedNameOf, loadSourceNames, parseSourceNames, SourceNamesError } from "./source-names.js";

const dir = makeTempDir("warden-source-names-test-");
afterAll(() => rmSync(dir, { recursive: true, force: true }));

describe("the shipped table", () => {
  it("names the source of the libraries every host has", () => {
    const rows: [string, string, string][] = [
      ["ubuntu-22.04", "libssl3", "openssl"],
      ["ubuntu-22.04", "libc6", "glibc"],
      ["ubuntu-22.04", "libcurl4", "curl"],
      ["ubuntu-24.04", "libssl3t64", "openssl"],
      ["ubuntu-24.04", "libcurl4t64", "curl"],
      ["debian-12", "libssl3", "openssl"],
      ["debian-12", "libc6", "glibc"],
      ["debian-12", "libcurl4", "curl"],
      ["alpine-3.22", "libssl3", "openssl"],
      ["alpine-3.22", "libcrypto3", "openssl"],
    ];
    expect(rows.map(([release, name]) => [release, name, feedNameOf(release, name)])).toEqual(rows);
  });

  it("leaves a name alone where a source could not be compared, is unknown, or the release is not covered", () => {
    // gcc-defaults has a version of its own ("1.193ubuntu1"), which the package's version does not follow.
    expect(feedNameOf("ubuntu-22.04", "gcc")).toBe("gcc");
    expect(feedNameOf("ubuntu-22.04", "openssl")).toBe("openssl");
    expect(feedNameOf("ubuntu-22.04", "a-package-of-our-own")).toBe("a-package-of-our-own");
    expect(feedNameOf("ubuntu-22.04", "linux-image-aws")).toBe("linux-image-aws");
    expect(feedNameOf("debian-11", "libssl1.1")).toBe("libssl1.1");
  });

  it("holds every Debian, Ubuntu and Alpine release the matcher covers", () => {
    for (const release of COVERED_DEB_APK) expect(loadSourceNames(release).size, release).toBeGreaterThan(10_000);
  }, 60_000);
});

describe("a table that cannot be trusted", () => {
  const good =
    "# release debian-12 2\n# release debian-13 1\ndebian-12,debian-13\topenssl\tlibssl3\ndebian-12\tcurl\tlibcurl4\n";

  it("reads one release of several", () => {
    expect([...parseSourceNames(good, "debian-12")]).toEqual([
      ["libssl3", "openssl"],
      ["libcurl4", "curl"],
    ]);
    expect([...parseSourceNames(good, "debian-13")]).toEqual([["libssl3", "openssl"]]);
  });

  it("refuses a cut, malformed or short table, and a release it does not hold", () => {
    const refused = (text: string, release = "debian-12") =>
      expect(() => parseSourceNames(text, release)).toThrow(SourceNamesError);
    refused(good.slice(0, -1));
    refused("# release debian-12 2\ndebian-12\topenssl\tlibssl3\n");
    refused("# release debian-12 1\ndebian-12\topenssl\n");
    refused("# release debian-12 1\ndebian-12\topenssl\tlibssl3\textra\n");
    refused("debian-12\topenssl\tlibssl3\n");
    refused(good, "ubuntu-24.04");
    refused("");
  });

  it("refuses a missing file and one cut short", () => {
    const at = join(dir, "data");
    mkdirSync(at);
    const file = join(at, "names.gz");
    expect(() => loadSourceNames("debian-12", [file])).toThrow(/is missing/);
    const whole = gzipSync(good);
    writeFileSync(file, whole);
    expect(loadSourceNames("debian-12", [join(dir, "absent"), file]).size).toBe(2);
    writeFileSync(file, whole.subarray(0, whole.length - 12));
    expect(() => loadSourceNames("debian-12", [file])).toThrow(/could not be read/);
  });
});
