import { describe, expect, it } from "vitest";
import { componentSha256 } from "../exceptions.js";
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

  it("an exception accepted on the source package's own name still names the same component", () => {
    const [m] = run([res("i-1", { packages: [deb("openssl", "3.0.13-0ubuntu3.1")] })], [rec(U, usn)]);
    expect(componentSha256(m as VulnMatch)).toBe(componentSha256({ identity: U, installed: "3.0.13-0ubuntu3.1" }));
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

const rpm = (name: string, version: string, distro: string) => ({
  kind: "package" as const,
  purl: { ecosystem: "rpm" as const, distro, name, version },
  source: "ssm" as const,
  reported_by: "instance" as const,
});
const brief = (m: readonly VulnMatch[]) =>
  m.map((x) => [x.advisory, x.status, x.basis, x.confidence, x.fixed ?? null] as const);

describe("binary packages against advisories published by source", () => {
  const fixedIn = (purl: string, fixed: string) =>
    rec(
      `purl:${purl}`,
      advisory({ id: "CVE-2026-4000", source: "ubuntu", affects: [affect({ purl }, [{ introduced: "0", fixed }])] }),
    );
  const cases = [
    ["libssl3", "ubuntu-22.04", "3.0.2-0ubuntu1.10", "pkg:deb/ubuntu/openssl?distro=ubuntu-22.04", "3.0.2-0ubuntu1.20"],
    ["libc6", "ubuntu-22.04", "2.35-0ubuntu3.1", "pkg:deb/ubuntu/glibc?distro=ubuntu-22.04", "2.35-0ubuntu3.8"],
    ["libcurl4", "ubuntu-22.04", "7.81.0-1ubuntu1.10", "pkg:deb/ubuntu/curl?distro=ubuntu-22.04", "7.81.0-1ubuntu1.20"],
    [
      "libssl3t64",
      "ubuntu-24.04",
      "3.0.13-0ubuntu3.1",
      "pkg:deb/ubuntu/openssl?distro=ubuntu-24.04",
      "3.0.13-0ubuntu3.4",
    ],
    ["libssl3", "debian-12.5", "3.0.11-1~deb12u1", "pkg:deb/debian/openssl?distro=debian-12", "3.0.15-1~deb12u1"],
  ] as const;
  it.each(cases)("%s on %s", (name, distro, installed, purl, fixed) => {
    const records = [fixedIn(purl, fixed)];
    expect(brief(run([res("i-1", { packages: [deb(name, installed, distro)] })], records))).toEqual([
      ["CVE-2026-4000", "affected", "distro_advisory", "confirmed", fixed],
    ]);
    expect(run([res("i-1", { packages: [deb(name, fixed, distro)] })], records)).toEqual([]);
  });

  it("libssl3 on Alpine", () => {
    const at = (version: string) => ({
      kind: "package" as const,
      purl: { ecosystem: "apk" as const, distro: "alpine-3.22.1", name: "libssl3", version },
      source: "ssm" as const,
      reported_by: "instance" as const,
    });
    const records = [fixedIn("pkg:apk/alpine/openssl?distro=alpine-3.22", "3.5.4-r0")];
    expect(run([res("i-1", { packages: [at("3.5.1-r0")] })], records)).toHaveLength(1);
    expect(run([res("i-1", { packages: [at("3.5.4-r0")] })], records)).toEqual([]);
  });

  it("two binaries of one source are both reported", () => {
    const m = run(
      [
        res("i-1", {
          packages: [
            deb("libssl3", "3.0.2-0ubuntu1.10", "ubuntu-22.04"),
            deb("openssl", "3.0.2-0ubuntu1.9", "ubuntu-22.04"),
          ],
        }),
      ],
      [fixedIn("pkg:deb/ubuntu/openssl?distro=ubuntu-22.04", "3.0.2-0ubuntu1.20")],
    );
    expect(m.map((x) => x.installed).sort()).toEqual(["3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.9"]);
  });
});

describe("Red Hat Enterprise Linux and its rebuilds", () => {
  const purl = (name: string, major: number) => `pkg:rpm/redhat/${name}?distro=rhel-${major}`;
  type Statement = "pending" | "not_affected" | "will_not_fix";
  const fixed = (id: string, name: string, major: number, version: string, cve?: string) =>
    rec(
      `purl:${purl(name, major)}`,
      advisory({
        id,
        source: "redhat",
        aliases: cve === undefined ? [] : [{ id: cve, edge: "distro_feed" }],
        affects: [affect({ purl: purl(name, major) }, [{ introduced: "0", fixed: version }])],
      }),
    );
  const says = (id: string, name: string, major: number, distro_status: Statement) =>
    rec(
      `purl:${purl(name, major)}`,
      advisory({
        id,
        source: "redhat",
        affects: [affect({ purl: purl(name, major) }, [{ introduced: "0" }], { distro_status })],
      }),
    );
  const on = (distro: string, version: string, records: Parameters<typeof indexFeed>[0], name = "openssh") =>
    brief(run([res("i-1", { packages: [rpm(name, version, distro)] })], records));

  it("a minor release matches its major's advisories, confirmed", () => {
    const nine = [fixed("RHSA-2024:4312", "openssh", 9, "8.7p1-38.el9_4.1")];
    const hit = [["RHSA-2024:4312", "affected", "distro_advisory", "confirmed", "8.7p1-38.el9_4.1"]];
    expect(on("rhel-9.3", "8.7p1-34.el9_3.3", nine)).toEqual(hit);
    expect(on("rhel-9", "8.7p1-34.el9_3.3", nine)).toEqual(hit);
    expect(on("rhel-9.4", "8.7p1-38.el9_4.1", nine)).toEqual([]);
    const eight = [fixed("RHSA-2024:0606", "openssh", 8, "8.0p1-19.el8_9.2")];
    expect(on("rhel-8.9", "8.0p1-17.el8_7", eight)).toHaveLength(1);
    expect(on("rhel-8.10", "8.0p1-19.el8_9.2", eight)).toEqual([]);
    expect(on("rhel-8.9", "8.0p1-17.el8_7", nine)).toEqual([]);
  });

  it("a build from an extended update stream is unconfirmed, since its fix has a lower version than the main stream's", () => {
    const records = [fixed("RHSA-2024:4312", "openssh", 9, "8.7p1-38.el9_4.1")];
    const unsure = [["RHSA-2024:4312", "affected", "owned_upstream_only", "unconfirmed", null]];
    expect(on("rhel-9.2", "8.7p1-30.el9_2.4", records)).toEqual(unsure);
    // Not built for that stream, on the same host.
    expect(on("rhel-9.2", "8.7p1-29.el9", records)[0]?.[3]).toBe("confirmed");
    // A release that never had one.
    expect(on("rhel-9.3", "8.7p1-34.el9_3.3", records)[0]?.[3]).toBe("confirmed");
  });

  it("drops a pending statement once the same flaw has a fix, by its id or an alias", () => {
    const pending = says("CVE-2024-6387", "openssh", 9, "pending");
    const alone = [["CVE-2024-6387", "affected", "owned_upstream_only", "unconfirmed", null]];
    expect(on("rhel-9.3", "8.7p1-34.el9_3.3", [pending])).toEqual(alone);
    const records = [pending, fixed("RHSA-2024:4312", "openssh", 9, "8.7p1-38.el9_4.1", "CVE-2024-6387")];
    expect(on("rhel-9.3", "8.7p1-34.el9_3.3", records)).toEqual([
      ["RHSA-2024:4312", "affected", "distro_advisory", "confirmed", "8.7p1-38.el9_4.1"],
    ]);
    expect(on("rhel-9.4", "8.7p1-38.el9_4.1", records)).toEqual([]);
    // A fix for another flaw retires nothing.
    const other = [pending, fixed("RHSA-2024:0001", "openssh", 9, "8.7p1-30.el9", "CVE-2024-1111")];
    expect(on("rhel-9.3", "8.7p1-34.el9_3.3", other)).toEqual(alone);
  });

  it("keeps Red Hat's own not_affected and will_not_fix as its word", () => {
    const records = [
      says("CVE-2026-1001", "openssh", 9, "not_affected"),
      says("CVE-2026-1002", "openssh", 9, "will_not_fix"),
    ];
    expect(on("rhel-9.3", "8.7p1-34.el9_3.3", records).map((x) => x.slice(0, 3))).toEqual([
      ["CVE-2026-1001", "not_affected", "distro_advisory"],
      ["CVE-2026-1002", "will_not_fix", "distro_advisory"],
    ]);
  });

  it("Rocky and Alma take Red Hat's advisory as evidence: unconfirmed, no fix shown, and no not_affected", () => {
    const records = [
      fixed("RHSA-2024:4312", "openssh", 9, "8.7p1-38.el9_4.1"),
      says("CVE-2026-1001", "openssh", 9, "not_affected"),
    ];
    for (const distro of ["rocky-9.3", "almalinux-9"]) {
      expect(on(distro, "8.7p1-34.el9_3.3", records), distro).toEqual([
        ["RHSA-2024:4312", "affected", "owned_upstream_only", "unconfirmed", null],
      ]);
      expect(on(distro, "8.7p1-38.el9_4.1", records), distro).toEqual([]);
    }
  });

  it("a release the feed does not publish matches nothing", () => {
    const records = [7, 8, 9].map((major) => fixed("RHSA-2024:4312", "openssh", major, "9.9p1-99.el9"));
    for (const distro of ["rhel-7.9", "rocky-7", "centos-9", "ol-9"]) {
      expect(on(distro, "7.4p1-21.el7", records), distro).toEqual([]);
    }
  });
});

describe("Bottlerocket", () => {
  const record = (id: string, name: string, fixed: string) => {
    const purl = `pkg:rpm/bottlerocket/${name}?distro=bottlerocket`;
    return rec(
      `purl:${purl}`,
      advisory({ id, source: "bottlerocket", affects: [affect({ purl }, [{ introduced: "0", fixed }])] }),
    );
  };
  const host = (name: string, version: string) => [
    res("i-1", { packages: [rpm(name, version, "bottlerocket-1.20.0")] }),
  ];

  it("never compares a package with an advisory that states the version of the whole OS", () => {
    const records = [record("GHSA-cfgh-2345-mpqr", "runc", "1.17.0"), record("BRSA-abcdefghijkl", "runc", "1.2.8")];
    expect(run(host("runc", "1.2.7"), records).map((m) => [m.advisory, m.fixed])).toEqual([
      ["BRSA-abcdefghijkl", "1.2.8"],
    ]);
  });

  it("does not match its kernels as packages", () => {
    for (const name of ["bottlerocket-kernel-6.1", "kmod-6.1-nvidia"]) {
      expect(run(host(name, "6.1.10"), [record("BRSA-abcdefghijkl", name, "6.1.99")]), name).toEqual([]);
    }
  });
});

describe("language packages a distro package owns (python3-urllib3)", () => {
  const PY = "purl:pkg:pypi/urllib3";
  const DEB = "purl:pkg:deb/ubuntu/python-urllib3?distro=ubuntu-24.04";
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
      affect({ purl: "pkg:deb/ubuntu/python-urllib3?distro=ubuntu-24.04" }, [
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
