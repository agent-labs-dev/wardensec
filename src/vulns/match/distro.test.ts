import { describe, expect, it } from "vitest";
import { advisory, affect, deb, lang, rec, res } from "./__fixtures__/feed.js";
import { underDistroPath } from "./distro-paths.js";
import { indexFeed, matchAll, type VulnMatch } from "./index.js";

// a distro package matches only its own distro's advisories, and the two package side doors (language packages and
// binaries a distro package installed) follow the distro, never upstream ranges.

const U = "purl:pkg:deb/ubuntu/openssl?distro=ubuntu-24.04";
const run = (inv: Parameters<typeof matchAll>[0], records: Parameters<typeof indexFeed>[0]): VulnMatch[] =>
  matchAll(inv, indexFeed(records));

describe("distro packages", () => {
  const usn = advisory({
    id: "USN-6900-1",
    aliases: [{ id: "CVE-2026-1000", edge: "distro_feed" }],
    source: "ubuntu",
    affects: [
      affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0", fixed: "3.0.13-0ubuntu3.4" }]),
    ],
  });
  const upstream = advisory({
    id: "CVE-2026-1000",
    source: "nvd",
    affects: [affect({ cpe: "openssl:openssl" }, [{ introduced: "3.0.0", fixed: "3.0.15" }])],
  });

  it("matches the distro's advisory with the distro's fixed version, confirmed", () => {
    const m = run(
      [res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
      [rec(U, usn), rec("cpe:openssl:openssl", upstream)],
    );
    expect(m).toHaveLength(1);
    expect(m[0]).toMatchObject({
      advisory: "USN-6900-1",
      identity: U,
      status: "affected",
      confidence: "confirmed",
      basis: "distro_advisory",
      target: "package",
      fixed: "3.0.13-0ubuntu3.4",
      reported_by: "instance",
    });
  });

  it("a backported fix is not affected, and the upstream range is never applied to the distro package", () => {
    // Upstream 3.0.13 < 3.0.15 would be affected; the distro fixed it in its own revision.
    const m = run(
      [res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.4")] })],
      [rec(U, usn), rec("cpe:openssl:openssl", upstream)],
    );
    expect(m).toEqual([]);
  });

  it("another release's advisory never applies", () => {
    const other = advisory({
      ...usn,
      affects: [affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-22.04" }, [{ introduced: "0", fixed: "9" }])],
    });
    const m = run(
      [res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
      [rec("purl:pkg:deb/ubuntu/openssl?distro=ubuntu-22.04", other)],
    );
    expect(m).toEqual([]);
  });

  it("shows not_affected and will_not_fix as the distro's word, not as something to patch", () => {
    const mk = (id: string, s: "not_affected" | "will_not_fix" | "ignored") =>
      advisory({
        id,
        source: "ubuntu",
        affects: [
          affect({ purl: "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04" }, [{ introduced: "0" }], { distro_status: s }),
        ],
      });
    const m = run(
      [res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })],
      [
        rec(U, mk("CVE-2026-2001", "not_affected")),
        rec(U, mk("CVE-2026-2002", "will_not_fix")),
        rec(U, mk("CVE-2026-2003", "ignored")),
      ],
    );
    expect(m.map((x) => [x.advisory, x.status])).toEqual([
      ["CVE-2026-2001", "not_affected"],
      ["CVE-2026-2002", "will_not_fix"],
      ["CVE-2026-2003", "will_not_fix"],
    ]);
  });

  it("an rpm on Amazon Linux matches ALAS under its own identity", () => {
    const alas = advisory({
      id: "ALAS2023-2026-100",
      source: "alas",
      affects: [
        affect({ purl: "pkg:rpm/amzn/curl?distro=amzn-2023" }, [{ introduced: "0", fixed: "8.5.0-1.amzn2023.0.4" }]),
      ],
    });
    const p = {
      kind: "package" as const,
      purl: { ecosystem: "rpm" as const, distro: "amzn-2023", name: "curl", version: "8.5.0-1.amzn2023.0.2" },
      source: "ssm" as const,
      reported_by: "instance" as const,
    };
    const m = run([res("i-2", { packages: [p] })], [rec("purl:pkg:rpm/amzn/curl?distro=amzn-2023", alas)]);
    expect(m).toHaveLength(1);
    expect(m[0]?.basis).toBe("distro_advisory");
  });

  it("Windows KB rows are presence facts: no match and no could-not-tell", () => {
    const kb = {
      kind: "package" as const,
      purl: { ecosystem: "windows" as const, name: "KB5034441", version: "installed" },
      source: "ssm" as const,
      reported_by: "instance" as const,
    };
    expect(run([res("i-3", { packages: [kb] })], [])).toEqual([]);
  });
});

describe("language packages a distro package owns (python3-urllib3)", () => {
  const PY = "purl:pkg:pypi/urllib3";
  const DEB = "purl:pkg:deb/ubuntu/python3-urllib3?distro=ubuntu-24.04";
  const ghsa = advisory({
    id: "GHSA-v845-jxx5-vc9f",
    aliases: [{ id: "CVE-2023-43804", edge: "github_reviewed" }],
    affects: [affect({ purl: "pkg:pypi/urllib3" }, [{ introduced: "0", fixed: "1.26.17" }])],
  });
  const usn = advisory({
    id: "USN-6473-1",
    aliases: [{ id: "CVE-2023-43804", edge: "distro_feed" }],
    source: "ubuntu",
    affects: [
      affect({ purl: "pkg:deb/ubuntu/python3-urllib3?distro=ubuntu-24.04" }, [
        { introduced: "0", fixed: "1.26.5-1~exp1ubuntu0.1" },
      ]),
    ],
  });
  const owned = lang("pypi", "urllib3", "1.26.5", {
    file_owner: "python3-urllib3",
    path: "/usr/lib/python3/dist-packages/urllib3/__init__.py",
  });

  it("with a backport the distro published: no match from the upstream range", () => {
    const m = run(
      [res("img", { packages: [deb("python3-urllib3", "1.26.5-1~exp1ubuntu0.1"), owned] })],
      [rec(PY, ghsa), rec(DEB, usn)],
    );
    expect(m).toEqual([]);
  });

  it("the distro package itself still matches when it is below the distro's fix", () => {
    const m = run(
      [res("img", { packages: [deb("python3-urllib3", "1.26.5-0ubuntu1"), owned] })],
      [rec(PY, ghsa), rec(DEB, usn)],
    );
    expect(m.map((x) => [x.advisory, x.basis, x.confidence])).toEqual([["USN-6473-1", "distro_advisory", "confirmed"]]);
  });

  it("before the distro publishes, the upstream advisory is unconfirmed", () => {
    const m = run(
      [res("img", { packages: [deb("python3-urllib3", "1.26.5-1~exp1ubuntu0.1"), owned] })],
      [rec(PY, ghsa)],
    );
    expect(m).toHaveLength(1);
    expect(m[0]).toMatchObject({
      advisory: "GHSA-v845-jxx5-vc9f",
      confidence: "unconfirmed",
      basis: "owned_upstream_only",
    });
  });

  it("an unowned component under a distro path is unconfirmed; elsewhere it is confirmed", () => {
    const at = (path: string) => lang("pypi", "urllib3", "1.26.5", { path });
    const m1 = run(
      [res("a", { packages: [at("/usr/lib/python3/dist-packages/urllib3/__init__.py")] })],
      [rec(PY, ghsa)],
    );
    expect(m1[0]).toMatchObject({ confidence: "unconfirmed", basis: "distro_path_upstream_only" });
    const m2 = run(
      [res("a", { packages: [at("/srv/app/.venv/lib/python3.12/site-packages/urllib3/__init__.py")] })],
      [rec(PY, ghsa)],
    );
    expect(m2[0]).toMatchObject({ confidence: "confirmed", basis: "ecosystem_advisory", fixed: "1.26.17" });
    // A path that climbs out of the distro tree is judged where it lands.
    const m3 = run(
      [res("a", { packages: [at("/usr/lib/python3/dist-packages/../../../../srv/app/urllib3")] })],
      [rec(PY, ghsa)],
    );
    expect(m3[0]?.basis).toBe("ecosystem_advisory");
  });
});

describe("binaries a distro package installed (nginx from Debian)", () => {
  const D = "purl:pkg:deb/debian/nginx?distro=debian-12";
  const dsa = advisory({
    id: "DSA-5600-1",
    aliases: [{ id: "CVE-2026-3000", edge: "distro_feed" }],
    source: "debian",
    affects: [
      affect({ purl: "pkg:deb/debian/nginx?distro=debian-12" }, [{ introduced: "0", fixed: "1.22.1-9+deb12u1" }]),
    ],
  });
  const nvd = advisory({
    id: "CVE-2026-3000",
    source: "nvd",
    affects: [affect({ cpe: "nginx:nginx" }, [{ introduced: "1.0.0", fixed: "1.25.4" }])],
  });
  const bin = (path: string, owner?: string) => ({
    kind: "binary" as const,
    cpe: "nginx:nginx",
    version: "1.22.1",
    path,
    ...(owner === undefined ? {} : { file_owner: owner }),
    source: "sbom" as const,
    reported_by: "scanner" as const,
  });

  it("an owned binary is matched as the distro package, never by CPE", () => {
    const inv = res("img", {
      packages: [deb("nginx", "1.22.1-9+deb12u1", "debian-12"), bin("/usr/sbin/nginx", "nginx")],
    });
    expect(run([inv], [rec(D, dsa), rec("cpe:nginx:nginx", nvd)])).toEqual([]);
  });

  it("an unowned binary under a distro path is unconfirmed; a compiled one elsewhere is a confirmed CPE match", () => {
    const m1 = run([res("img", { packages: [bin("/usr/sbin/nginx")] })], [rec("cpe:nginx:nginx", nvd)]);
    expect(m1[0]).toMatchObject({ basis: "distro_path_upstream_only", confidence: "unconfirmed", target: "binary" });
    const m2 = run([res("img", { packages: [bin("/opt/nginx/sbin/nginx")] })], [rec("cpe:nginx:nginx", nvd)]);
    expect(m2[0]).toMatchObject({ basis: "cpe_unowned", confidence: "confirmed", fixed: "1.25.4" });
  });
});

describe("the distro-path list", () => {
  it("is byte-prefix equality on whole segments over a normalised path", () => {
    expect(underDistroPath("/usr/lib/python3/dist-packages/x.py")).toBe(true);
    expect(underDistroPath("/usr/share/perl5/Foo.pm")).toBe(true);
    expect(underDistroPath("/usr/lib/ruby/vendor_ruby/x.rb")).toBe(true);
    expect(underDistroPath("/usr/lib/python3/dist-packagesX/x.py")).toBe(false);
    expect(underDistroPath("/usr/local/lib/python3.12/site-packages/x.py")).toBe(false);
    expect(underDistroPath("//usr//lib/python3/./dist-packages/x.py")).toBe(true);
    expect(underDistroPath("/usr/lib/python3/dist-packages/../../../../opt/x")).toBe(false);
    expect(underDistroPath("usr/lib/python3/dist-packages/x.py")).toBe(false);
    expect(underDistroPath(`/usr/lib/python3/dist-packages/${"a".repeat(5000)}`)).toBe(false);
    expect(underDistroPath("/usr/lib/python3/dist-packages/\u0000x")).toBe(false);
  });
});
