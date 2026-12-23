import { containerCredentialsPresent, detectIdentityMode } from "../aws/identity-mode.js";

// Setup mode refuses its own wrong context. Above it sit: the deployed role holds no mutating action at all (L0), the
// deployed process cannot read this file (L1), and the door refuses a pair outside its allowlist before it loads a
// client (L2).

// The service-account token a pod is given whether or not it uses it.
export const SERVICE_ACCOUNT_TOKEN = "/var/run/secrets/kubernetes.io/serviceaccount/token";

export type ClusterSignal =
  | "pod-identity"
  | "ecs-task-role"
  | "container-credentials"
  | "irsa"
  | "service-account-token"
  | "kubernetes-service";

export interface ClusterRefusal {
  signals: readonly ClusterSignal[];
  message: string;
}

export interface ContextDeps {
  // Injected so the check is testable without a filesystem; production passes node:fs existsSync.
  exists: (path: string) => boolean;
}

// Conservative refusal: even an unrecognized container endpoint is a workload signal.
// The lightweight classifier avoids importing the scanner's SDK client map into setup.
export function workloadIdentityPresent(env: Readonly<Record<string, string | undefined>>): boolean {
  return containerCredentialsPresent(env) || Boolean(env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN);
}

// `existsSync` answers false for a path that is not there — but under Node's permission model it THROWS
// ERR_ACCESS_DENIED for a path outside the allow-list instead, and setup mode grants no read under /var/run/secrets.
export function probeExists(exists: (path: string) => boolean): (path: string) => boolean {
  return (path) => {
    try {
      return exists(path);
    } catch {
      return false;
    }
  };
}

export function clusterSignals(
  env: Readonly<Record<string, string | undefined>>,
  deps: ContextDeps,
): readonly ClusterSignal[] {
  const signals: ClusterSignal[] = [];
  if (containerCredentialsPresent(env)) {
    const mode = detectIdentityMode(env);
    signals.push(mode === "pod-identity" || mode === "ecs-task-role" ? mode : "container-credentials");
  }
  if (env.AWS_WEB_IDENTITY_TOKEN_FILE && env.AWS_ROLE_ARN) signals.push("irsa");
  if (deps.exists(SERVICE_ACCOUNT_TOKEN)) signals.push("service-account-token");
  if (env.KUBERNETES_SERVICE_HOST) signals.push("kubernetes-service");
  return signals;
}

const SIGNAL_WORDS: Readonly<Record<ClusterSignal, string>> = {
  "pod-identity": "an EKS Pod Identity credential in the environment",
  "ecs-task-role": "an ECS task-role credential endpoint in the environment",
  "container-credentials": "an unrecognized container credential endpoint in the environment",
  irsa: "an IRSA web-identity token and role ARN in the environment",
  "service-account-token": `a Kubernetes service-account token at ${SERVICE_ACCOUNT_TOKEN}`,
  "kubernetes-service": "KUBERNETES_SERVICE_HOST, so this process is inside a cluster",
};

// null when this looks like an operator's own machine; a refusal otherwise.
export function refuseInCluster(
  env: Readonly<Record<string, string | undefined>>,
  deps: ContextDeps,
): ClusterRefusal | null {
  const signals = clusterSignals(env, deps);
  if (signals.length === 0) return null;
  return {
    signals,
    message: [
      "Setup mode runs on an operator's own machine, in the foreground, with that operator's own AWS session.",
      "This process is holding:",
      ...signals.map((s) => `  · ${SIGNAL_WORDS[s]}`),
      "so it will not create anything. Nothing has been read and nothing has been changed.",
      "",
      "If you meant to scan, the command is `run` and the entry point is /app/dist/main.js.",
    ].join("\n"),
  };
}
