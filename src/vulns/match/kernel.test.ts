import { describe, expect, it } from "vitest";
import type { PlatformRaw } from "../inventory.js";
import { advisory, affect, rec, res } from "./__fixtures__/feed.js";
import { indexFeed, matchAll } from "./index.js";
import { UPSTREAM_KERNEL } from "./kernel.js";

// A node's or instance's kernel is that distro's kernel package. It is compared only with that distro's kernel
// advisories; an upstream-only kernel CVE is unconfirmed, even with KEV.

const node = (name: string, version: string, reported_by: PlatformRaw["reported_by"] = "node"): PlatformRaw => ({
  resource: "node/ip-10-0-0-1",
  identity_class: "distro_kernel",
  name,
  version_reported: version,
  reported_by,
});
const KID = "distro_kernel:ubuntu/linux-aws";
const usn = (id: string, cve: string, fixed: string) =>
  advisory({
    id,
    aliases: [{ id: cve, edge: "distro_feed" }],
    source: "ubuntu",
    affects: [affect({ distro_kernel: "ubuntu/linux-aws" }, [{ introduced: "0", fixed }])],
  });
const upstream = (id: string, introduced: string, fixed: string) =>
  advisory({
    id,
    source: "nvd",
    exploitation: { kev: { added: "2026-03-01", ransomware: false }, refs: [] },
    affects: [affect({ cpe: "linux:linux_kernel" }, [{ introduced, fixed }])],
  });

describe("distro kernels", () => {
  it("an Ubuntu -aws node with a KEV kernel CVE a USN already fixed has no match", () => {
    const inv = [res("node/ip-10-0-0-1", { platforms: [node("ubuntu/linux-aws", "5.15.0-1066")] })];
    const m = matchAll(
      inv,
      indexFeed([
        rec(KID, usn("USN-6800-1", "CVE-2026-4000", "5.15.0-1060.66")),
        rec(UPSTREAM_KERNEL, upstream("CVE-2026-4000", "5.15", "5.15.150")),
      ]),
    );
    expect(m).toEqual([]);
  });

  it("below the USN's fix it is a confirmed distro-kernel match, reported by the node", () => {
    const inv = [res("node/ip-10-0-0-1", { platforms: [node("ubuntu/linux-aws", "5.15.0-1066")] })];
    const m = matchAll(inv, indexFeed([rec(KID, usn("USN-6801-1", "CVE-2026-4001", "5.15.0-1070.76"))]));
    expect(m).toHaveLength(1);
    expect(m[0]).toMatchObject({
      basis: "distro_kernel_advisory",
      confidence: "confirmed",
      target: "kernel",
      reported_by: "node",
      fixed: "5.15.0-1070.76",
      installed: "5.15.0-1066",
    });
  });

  it("an upstream-only kernel CVE is unconfirmed with no upstream fix printed, even when KEV lists it", () => {
    const inv = [res("node/ip-10-0-0-1", { platforms: [node("ubuntu/linux-aws", "5.15.0-1066")] })];
    const m = matchAll(inv, indexFeed([rec(UPSTREAM_KERNEL, upstream("CVE-2026-4002", "5.10", "5.15.160"))]));
    expect(m).toHaveLength(1);
    expect(m[0]).toMatchObject({ basis: "kernel_upstream_only", confidence: "unconfirmed", target: "kernel" });
    expect(m[0]?.fixed).toBeUndefined();
  });

  it("an upstream range for another series does not apply", () => {
    const inv = [res("n", { platforms: [node("ubuntu/linux-aws", "5.15.0-1066")] })];
    expect(matchAll(inv, indexFeed([rec(UPSTREAM_KERNEL, upstream("CVE-2026-4003", "6.1", "6.1.90"))]))).toEqual([]);
  });

  it("a fix in the same ABI as a node that reports no upload is too coarse to decide", () => {
    const inv = [res("n", { platforms: [node("ubuntu/linux-aws", "5.15.0-1066")] })];
    const m = matchAll(inv, indexFeed([rec(KID, usn("USN-6802-1", "CVE-2026-4004", "5.15.0-1066.72"))]));
    expect(m).toHaveLength(1);
    expect(m[0]).toMatchObject({ status: "could_not_tell", reason: "version_too_coarse" });
  });

  it("an Amazon Linux kernel matches ALAS kernel advisories by EVR", () => {
    const inv = [res("i-1", { platforms: [node("amzn/kernel", "5.10.215-203.850.amzn2", "instance")] })];
    const alas = advisory({
      id: "ALAS2KERNEL-5.10-2026-050",
      source: "alas",
      affects: [affect({ distro_kernel: "amzn/kernel" }, [{ introduced: "0", fixed: "5.10.220-209.869.amzn2" }])],
    });
    const m = matchAll(inv, indexFeed([rec("distro_kernel:amzn/kernel", alas)]));
    expect(m[0]).toMatchObject({ basis: "distro_kernel_advisory", reported_by: "instance" });
  });

  it("a kernel string outside the distro's grammar is never affected", () => {
    const inv = [res("n", { platforms: [node("ubuntu/linux-aws", "five")] })];
    const m = matchAll(inv, indexFeed([rec(KID, usn("USN-6803-1", "CVE-2026-4005", "5.15.0-1070.76"))]));
    expect(m.map((x) => [x.status, x.reason])).toEqual([["could_not_tell", "version_not_understood"]]);
  });
});
