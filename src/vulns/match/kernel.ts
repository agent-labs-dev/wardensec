// Distro kernels.

import type { PlatformRaw } from "../inventory.js";
import {
  compareKernel,
  KERNEL_DISTROS,
  type KernelVersion,
  parseKernelIdentity,
  printKernel,
} from "../versions/kernel.js";
import { CPE_ORDER } from "./cpe.js";
import type { Ctx } from "./index.js";
import { evaluateAll, type Order } from "./osv.js";

export const UPSTREAM_KERNEL = "cpe:linux:linux_kernel";

function distroOf(name: string): string | null {
  const slash = name.indexOf("/");
  const d = slash === -1 ? "" : name.slice(0, slash);
  return (KERNEL_DISTROS as readonly string[]).includes(d) ? d : null;
}

/** The kernel order for one kernel package name ("ubuntu/linux-aws"). */
export function kernelOrder(name: string): Order {
  const parse = (v: string): KernelVersion | null => parseKernelIdentity(`kernel:${name} ${v}`);
  return {
    canonical(s) {
      const k = parse(s);
      if (k === null) return null;
      const printed = printKernel(k);
      return printed.slice(printed.indexOf(" ") + 1);
    },
    compare(a, b) {
      const x = parse(a);
      const y = parse(b);
      return x === null || y === null ? "unknown" : compareKernel(x, y);
    },
    // A node reports its ABI without the upload ("5.15.0-1066"): a fix within the same ABI cannot be decided.
    coarse(installed, bound) {
      const x = parse(installed);
      const y = parse(bound);
      return (
        x !== null &&
        y !== null &&
        x.distro === "ubuntu" &&
        y.distro === "ubuntu" &&
        x.upload === undefined &&
        y.upload !== undefined &&
        x.flavour === y.flavour &&
        x.series === y.series &&
        x.abi === y.abi
      );
    },
  };
}

function seriesOf(k: KernelVersion): string | null {
  return k.distro === "debian" && k.form === "package" ? null : k.series;
}

export function matchKernel(ctx: Ctx, p: PlatformRaw): void {
  const version = p.version ?? p.version_reported;
  if (version === undefined || distroOf(p.name) === null) return;
  const identity = `distro_kernel:${p.name}`;
  const order = kernelOrder(p.name);
  const installed = order.canonical(version);
  const common = {
    identity,
    target: "kernel" as const,
    installed,
    reported_by: p.reported_by,
    source: "platform" as const,
  };
  for (const record of ctx.index.records(identity)) {
    if (record.advisory.kind !== "vuln") continue;
    const verdict = evaluateAll(order, version, record.advisory.affects);
    ctx.hit({ ...common, record, basis: "distro_kernel_advisory", verdict });
  }
  const parsed = parseKernelIdentity(`kernel:${p.name} ${version}`);
  const series = parsed === null ? null : seriesOf(parsed);
  for (const record of ctx.index.records(UPSTREAM_KERNEL)) {
    if (record.advisory.kind !== "vuln" || ctx.index.publishes(identity, record.advisory)) continue;
    // Upstream ranges are never applied to the distro build itself; without a series nothing can be judged.
    if (series === null) continue;
    const verdict = evaluateAll(CPE_ORDER, series, record.advisory.affects);
    if (verdict.verdict !== "affected") continue;
    ctx.hit({
      ...common,
      identity: UPSTREAM_KERNEL,
      record,
      basis: "kernel_upstream_only",
      verdict,
      printFixed: false,
    });
  }
}

export function kernelWants(p: PlatformRaw, out: Set<string>): void {
  if (distroOf(p.name) === null) return;
  out.add(`distro_kernel:${p.name}`);
  out.add(UPSTREAM_KERNEL);
}
