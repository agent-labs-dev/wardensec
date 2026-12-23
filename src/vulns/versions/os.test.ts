import { describe, expect, it } from "vitest";
import { apk } from "./apk.js";
import { COMPONENT_MAX, VERSION_MAX } from "./common.js";
import { dpkg } from "./dpkg.js";
import { compareKernel, kernelFromPackage, kernelFromUname, parseKernelIdentity, printKernel } from "./kernel.js";
import { rpm } from "./rpm.js";

// The OS comparators against each ecosystem's reference vectors, and distro kernels compared only as that distro's
// kernel package.

type Cmp = { compare(a: string, b: string): -1 | 0 | 1 | "unknown" };

function ordered(c: Cmp, chain: string[]): void {
  for (let i = 0; i + 1 < chain.length; i++) {
    const a = chain[i] as string;
    const b = chain[i + 1] as string;
    expect(c.compare(a, b), `${a} < ${b}`).toBe(-1);
    expect(c.compare(b, a), `${b} > ${a}`).toBe(1);
  }
}
const equal = (c: Cmp, a: string, b: string): void => {
  expect(c.compare(a, b), `${a} = ${b}`).toBe(0);
};

describe("dpkg (Debian Policy 5.6.12)", () => {
  it("orders tilde before everything, even the end of the string", () => {
    ordered(dpkg, ["1.0~~", "1.0~~a", "1.0~", "1.0", "1.0a"]);
    ordered(dpkg, ["1.0~rc1", "1.0~rc2", "1.0", "1.0.1"]);
  });
  it("compares epoch first, then upstream, then revision", () => {
    ordered(dpkg, ["2.0", "1:0.1", "2:0.0.1"]);
    ordered(dpkg, ["1.0-1", "1.0-2", "1.0-10", "1.0.1-1"]);
    ordered(dpkg, ["3.0.13-0ubuntu3.4", "3.0.13-0ubuntu3.5", "3.0.13-1"]);
    ordered(dpkg, ["2.30-1", "2.30-1ubuntu1"]);
    ordered(dpkg, ["1.0-1", "1.0+dfsg-1"]);
  });
  it("treats a missing epoch as 0, a missing revision as empty, and digit runs numerically", () => {
    equal(dpkg, "0:1.0", "1.0");
    equal(dpkg, "1.0", "1.0-0");
    equal(dpkg, "1.0", "1.00");
    equal(dpkg, "1.01-1", "1.1-1");
    ordered(dpkg, ["9", "10", "99999999999999999999999"]);
  });
  it("returns unknown for anything that does not parse", () => {
    for (const bad of ["", "a1.0", "1.0 1", "1:", ":1.0", "1.0-", "abc:1.0", "1.0_1", "-1", "1.0\n", "1:1:1"]) {
      expect(dpkg.parse(bad), JSON.stringify(bad)).toBeNull();
      expect(dpkg.compare(bad, "1.0")).toBe("unknown");
    }
  });
  it("prints canonically", () => {
    expect(dpkg.print(dpkg.parse("0:1.0-1") ?? fail())).toBe("1.0-1");
    expect(dpkg.print(dpkg.parse("2:1.0~rc1") ?? fail())).toBe("2:1.0~rc1");
    expect(dpkg.print(dpkg.parse("1:2.3.4-0ubuntu0.24.04.2") ?? fail())).toBe("1:2.3.4-0ubuntu0.24.04.2");
  });
});

describe("rpm EVR (rpmvercmp)", () => {
  it("matches rpm's own vectors", () => {
    equal(rpm, "1.0", "1.0");
    ordered(rpm, ["1.0", "2.0"]);
    ordered(rpm, ["2.0", "2.0.1", "2.0.1a"]);
    ordered(rpm, ["5.5p1", "5.5p2", "5.5p10"]);
    ordered(rpm, ["10xyz", "10.1xyz"]);
    ordered(rpm, ["xyz10", "xyz10.1"]);
    ordered(rpm, ["1.1.a", "1.1.1"]);
    equal(rpm, "1.0", "1_0");
    equal(rpm, "2.0.01", "2.0.1");
  });
  it("orders tilde before and caret after a base, as rpm 4.15 does", () => {
    ordered(rpm, ["1.0~rc1~git123", "1.0~rc1", "1.0~rc2", "1.0", "1.0^", "1.0^git1", "1.0.1"]);
    ordered(rpm, ["1.0^git1~pre", "1.0^git1"]);
  });
  it("compares epoch, then version, then release", () => {
    ordered(rpm, ["2.0-1", "1:1.0-1"]);
    ordered(rpm, ["1.0-1.el9", "1.0-2.el9", "1.1-1.el9"]);
    ordered(rpm, ["3.0.7-25.el9_3", "3.0.7-27.el9"]);
    equal(rpm, "0:1.0-1", "1.0-1");
  });
  it("returns unknown for anything that does not parse", () => {
    for (const bad of ["", "1.0-", "-1", ":1.0", "x:1.0", "1.0 1", "1.0-1-2-", "1/0", "1.0\u0000"]) {
      expect(rpm.parse(bad), JSON.stringify(bad)).toBeNull();
    }
  });
  it("prints canonically", () => {
    expect(rpm.print(rpm.parse("0:1.0-1.el9") ?? fail())).toBe("1.0-1.el9");
    expect(rpm.print(rpm.parse("2:1.0-1") ?? fail())).toBe("2:1.0-1");
  });
});

describe("apk (apk-tools, Gentoo-style)", () => {
  it("matches apk's vectors", () => {
    ordered(apk, ["1.0", "1.1", "1.10"]);
    ordered(apk, [
      "1.0_alpha",
      "1.0_alpha1",
      "1.0_beta",
      "1.0_pre1",
      "1.0_rc1",
      "1.0",
      "1.0_cvs",
      "1.0_git20200101",
      "1.0_p1",
      "1.0a",
      "1.0.1",
    ]);
    ordered(apk, ["1.0-r0", "1.0-r1", "1.0-r10"]);
    ordered(apk, ["1.01", "1.1"]);
    ordered(apk, ["3.1.4-r5", "3.1.5-r0"]);
    equal(apk, "1.0-r0", "1.0");
    equal(apk, "1.0_p", "1.0_p0");
  });
  it("returns unknown for anything that does not parse", () => {
    for (const bad of ["", "1.0_foo", "a1", "1.0-r", "1..0", "1.0-ra", "1.0ab", "1.0_", "1.0-r1-r2"]) {
      expect(apk.parse(bad), JSON.stringify(bad)).toBeNull();
    }
  });
  it("prints canonically", () => {
    expect(apk.print(apk.parse("1.2.3_rc1-r0") ?? fail())).toBe("1.2.3_rc1");
    expect(apk.print(apk.parse("1.2.3a_p2-r4") ?? fail())).toBe("1.2.3a_p2-r4");
  });
});

describe("distro kernels", () => {
  it("parses an Ubuntu uname release as linux-aws with its ABI", () => {
    const k = kernelFromUname("ubuntu", "5.15.0-1066-aws");
    expect(k).not.toBeNull();
    expect(printKernel(k ?? fail())).toBe("kernel:ubuntu/linux-aws 5.15.0-1066");
    const pkg = kernelFromPackage("ubuntu", "linux-aws", "5.15.0-1066.72");
    expect(printKernel(pkg ?? fail())).toBe("kernel:ubuntu/linux-aws 5.15.0-1066.72");
    expect(printKernel(kernelFromPackage("ubuntu", "linux-aws-5.15", "5.15.0-1066.72") ?? fail())).toBe(
      "kernel:ubuntu/linux-aws 5.15.0-1066.72",
    );
    expect(printKernel(kernelFromUname("ubuntu", "6.8.0-45-generic") ?? fail())).toBe("kernel:ubuntu/linux 6.8.0-45");
  });

  it("compares an Ubuntu node's ABI against a USN's fixed package version", () => {
    const node = kernelFromUname("ubuntu", "5.15.0-1066-aws") ?? fail();
    const fixed = kernelFromPackage("ubuntu", "linux-aws", "5.15.0-1068.74") ?? fail();
    expect(compareKernel(node, fixed)).toBe(-1);
    expect(compareKernel(fixed, node)).toBe(1);
    const older = kernelFromPackage("ubuntu", "linux-aws", "5.15.0-1060.66") ?? fail();
    expect(compareKernel(node, older)).toBe(1);
  });

  it("does not guess within one ABI when the node gives no upload number", () => {
    const node = kernelFromUname("ubuntu", "5.15.0-1066-aws") ?? fail();
    expect(compareKernel(node, kernelFromPackage("ubuntu", "linux-aws", "5.15.0-1066.72") ?? fail())).toBe("unknown");
    expect(
      compareKernel(
        kernelFromPackage("ubuntu", "linux-aws", "5.15.0-1066.72") ?? fail(),
        kernelFromPackage("ubuntu", "linux-aws", "5.15.0-1066.73") ?? fail(),
      ),
    ).toBe(-1);
  });

  it("never compares across flavours, series or distros, and has no upstream kernel at all", () => {
    const aws = kernelFromUname("ubuntu", "5.15.0-1066-aws") ?? fail();
    expect(compareKernel(aws, kernelFromUname("ubuntu", "5.15.0-1070-azure") ?? fail())).toBe("unknown");
    expect(compareKernel(aws, kernelFromUname("ubuntu", "6.8.0-1010-aws") ?? fail())).toBe("unknown");
    expect(compareKernel(aws, kernelFromUname("bottlerocket", "5.15.160") ?? fail())).toBe("unknown");
    // An upstream 5.15.x string is not an Ubuntu kernel.
    expect(kernelFromUname("ubuntu", "5.15.140")).toBeNull();
    expect(kernelFromPackage("ubuntu", "linux-aws", "5.15.140")).toBeNull();
  });

  it("compares Amazon Linux kernels as rpm EVR within one release marker and series", () => {
    const node = kernelFromUname("amzn", "5.10.215-203.850.amzn2.x86_64") ?? fail();
    expect(printKernel(node)).toBe("kernel:amzn/kernel 5.10.215-203.850.amzn2");
    expect(compareKernel(node, kernelFromPackage("amzn", "kernel", "5.10.216-204.855.amzn2") ?? fail())).toBe(-1);
    expect(compareKernel(node, kernelFromPackage("amzn", "kernel", "5.10.215-203.850.amzn2") ?? fail())).toBe(0);
    expect(compareKernel(node, kernelFromUname("amzn", "6.1.90-99.173.amzn2023.x86_64") ?? fail())).toBe("unknown");
  });

  it("compares RHEL-family kernels as rpm EVR within one major release", () => {
    const node = kernelFromUname("rhel", "5.14.0-362.24.1.el9_3.x86_64") ?? fail();
    expect(printKernel(node)).toBe("kernel:rhel/kernel 5.14.0-362.24.1.el9_3");
    expect(compareKernel(node, kernelFromPackage("rhel", "kernel", "5.14.0-362.24.2.el9_3") ?? fail())).toBe(-1);
    expect(compareKernel(node, kernelFromPackage("rhel", "kernel", "5.14.0-427.13.1.el9_4") ?? fail())).toBe(-1);
    expect(compareKernel(node, kernelFromPackage("rhel", "kernel", "4.18.0-513.5.1.el8_9") ?? fail())).toBe("unknown");
    expect(kernelFromUname("rhel", "5.14.0-362.24.1.x86_64")).toBeNull();
  });

  it("compares Debian kernels by ABI or by package, never one against the other", () => {
    const node = kernelFromUname("debian", "6.1.0-18-cloud-amd64") ?? fail();
    expect(printKernel(node)).toBe("kernel:debian/abi-cloud-amd64 6.1.0-18");
    expect(compareKernel(node, kernelFromUname("debian", "6.1.0-20-cloud-amd64") ?? fail())).toBe(-1);
    const pkg = kernelFromPackage("debian", "linux", "6.1.76-1") ?? fail();
    expect(printKernel(pkg)).toBe("kernel:debian/linux 6.1.76-1");
    expect(compareKernel(node, pkg)).toBe("unknown");
    expect(compareKernel(pkg, kernelFromPackage("debian", "linux", "6.1.85-1") ?? fail())).toBe(-1);
  });

  it("compares Bottlerocket kernels within one series", () => {
    const node = kernelFromUname("bottlerocket", "6.1.92") ?? fail();
    expect(printKernel(node)).toBe("kernel:bottlerocket/kernel-6.1 6.1.92");
    expect(compareKernel(node, kernelFromPackage("bottlerocket", "kernel-6.1", "6.1.94") ?? fail())).toBe(-1);
    expect(compareKernel(node, kernelFromUname("bottlerocket", "5.15.160") ?? fail())).toBe("unknown");
    expect(kernelFromPackage("bottlerocket", "kernel-5.15", "6.1.94")).toBeNull();
  });

  it("round-trips the printed identity", () => {
    for (const k of [
      kernelFromUname("ubuntu", "5.15.0-1066-aws"),
      kernelFromPackage("ubuntu", "linux", "6.8.0-45.45"),
      kernelFromUname("amzn", "6.1.90-99.173.amzn2023.aarch64"),
      kernelFromUname("rhel", "5.14.0-362.24.1.el9_3.x86_64"),
      kernelFromUname("debian", "6.1.0-18-cloud-amd64"),
      kernelFromPackage("debian", "linux", "6.1.76-1"),
      kernelFromUname("bottlerocket", "6.1.92"),
    ]) {
      const p = printKernel(k ?? fail());
      const back = parseKernelIdentity(p) ?? fail();
      expect(printKernel(back)).toBe(p);
      expect(compareKernel(back, k ?? fail())).toBe(0);
    }
    for (const bad of [
      "",
      "kernel:ubuntu/linux-aws",
      "kernel:hurd/x 1",
      "kernel:ubuntu/linux-aws 5.15.140",
      "kernel:debian/abi-x 6.1.0-18 x",
    ]) {
      expect(parseKernelIdentity(bad), bad).toBeNull();
    }
  });
});

describe("caps", () => {
  it("refuse a version over 128 characters or 32 components", () => {
    expect(VERSION_MAX).toBe(128);
    expect(COMPONENT_MAX).toBe(32);
    const many = Array.from({ length: 33 }, () => "1").join(".");
    const enough = Array.from({ length: 32 }, () => "1").join(".");
    for (const c of [dpkg, rpm, apk]) {
      expect(c.parse(many)).toBeNull();
      expect(c.parse(enough)).not.toBeNull();
      expect(c.parse(`1.${"0".repeat(127)}`)).toBeNull();
    }
    expect(kernelFromUname("ubuntu", `5.15.0-${"1".repeat(130)}-aws`)).toBeNull();
  });
});

function fail(): never {
  throw new Error("did not parse");
}
