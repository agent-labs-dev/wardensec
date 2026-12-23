const GLOBAL_IAM = "com.amazonaws.iam";

export function endpointServiceNames(region: string, service: string): readonly string[] {
  const regional = `com.amazonaws.${region}.${service}`;
  return service === "iam" ? [GLOBAL_IAM, regional] : [regional];
}

// "" when the name is none of the forms the hub's endpoints carry (IAM's has no region).
export function endpointServiceOf(region: string, serviceName: string | undefined): string {
  if (serviceName === GLOBAL_IAM) return "iam";
  const prefix = `com.amazonaws.${region}.`;
  return serviceName?.startsWith(prefix) ? serviceName.slice(prefix.length) : "";
}
