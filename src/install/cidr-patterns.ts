import { parseIpv4Cidr, prefixMask } from "../model/edge-shapes.js";

export const ADMISSION_DEFAULTS = Object.freeze({
  ConsoleIngressCidrs: "0.0.0.0/0",
  SignerIngressCidrs: "",
});

type AdmissionParameter = keyof typeof ADMISSION_DEFAULTS;

export function admissionParameter(name: string): name is AdmissionParameter {
  return Object.hasOwn(ADMISSION_DEFAULTS, name);
}

export const IPV4 = "(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(\\.(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}";
const IPV4_CIDR = `${IPV4}/([0-9]|[12][0-9]|3[0-2])`;
export const CONSOLE_INGRESS_CIDRS = new RegExp(`^${IPV4_CIDR}(,${IPV4_CIDR}){0,3}$`);
const SIGNER_CIDR = `${IPV4}/([1-9]|[12][0-9]|3[0-2])`;
export const SIGNER_INGRESS_CIDRS = new RegExp(`^(?:${SIGNER_CIDR}(,${SIGNER_CIDR}){0,2})?$`);

function distinctNetworks(ranges: readonly string[]): boolean {
  return (
    new Set(ranges).size === ranges.length &&
    ranges.every((range) => {
      const network = parseIpv4Cidr(range);
      return network !== null && (network.base & ~prefixMask(network.prefix)) === 0;
    })
  );
}

export function isConsoleIngressCidrs(value: string): boolean {
  return value.trim() === value && CONSOLE_INGRESS_CIDRS.test(value) && distinctNetworks(value.split(","));
}

export function isSignerIngressCidrs(value: string): boolean {
  if (value === "") return true;
  const ranges = value.split(",");
  return (
    value.trim() === value &&
    SIGNER_INGRESS_CIDRS.test(value) &&
    !ranges.includes("255.255.255.255/32") &&
    distinctNetworks(ranges)
  );
}
// AWS's limits on one VPC: at most 50 IPv4 CIDRs, each /16 to /28; private DNS sends a caller on any of them here.
export const VPC_IPV4_CIDRS_MAX = 50;
const VPC_CIDR4 = `${IPV4}/(1[6-9]|2[0-8])`;
export const ENDPOINT_INGRESS_CIDRS = new RegExp(`^${VPC_CIDR4}(,${VPC_CIDR4}){0,${VPC_IPV4_CIDRS_MAX - 1}}$`);
