// A credential-environment hint, never proof of hosting, the selected SDK provider or authority.
export type IdentityMode = "pod-identity" | "ecs-task-role" | "irsa" | "unknown";

type Env = Readonly<Record<string, string | undefined>>;

// Keep the older singular names for existing installations; the SDK uses CREDENTIALS (plural).
export function containerCredentialsPresent(env: Env): boolean {
  return Boolean(
    env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI ||
      env.AWS_CONTAINER_CREDENTIALS_FULL_URI ||
      env.AWS_CONTAINER_CREDENTIAL_RELATIVE_URI ||
      env.AWS_CONTAINER_CREDENTIAL_FULL_URI,
  );
}

export function detectIdentityMode(env: Env): IdentityMode {
  const webIdentity = Boolean(env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN);
  if (webIdentity && containerCredentialsPresent(env)) return "unknown";
  // Prefer the variables actually consumed by the SDK when legacy hints also exist.
  const sdkEndpoint = Boolean(env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI || env.AWS_CONTAINER_CREDENTIALS_FULL_URI);
  const relative = sdkEndpoint ? env.AWS_CONTAINER_CREDENTIALS_RELATIVE_URI : env.AWS_CONTAINER_CREDENTIAL_RELATIVE_URI;
  const full = sdkEndpoint ? env.AWS_CONTAINER_CREDENTIALS_FULL_URI : env.AWS_CONTAINER_CREDENTIAL_FULL_URI;
  // The container provider gives the relative URI precedence over the full URI.
  if (relative) return relative.startsWith("/") && !relative.startsWith("//") ? "ecs-task-role" : "unknown";
  if (full) {
    try {
      const uri = new URL(full);
      if (uri.protocol !== "http:" || uri.username || uri.password || uri.port) return "unknown";
      if (uri.hostname === "169.254.170.23" || uri.hostname === "[fd00:ec2::23]") return "pod-identity";
      if (uri.hostname === "169.254.170.2") return "ecs-task-role";
    } catch {
      // Malformed or custom endpoints do not establish a known credential mechanism.
    }
    return "unknown";
  }
  if (webIdentity) return "irsa";
  return "unknown";
}
