import { describe, expect, it } from "vitest";
import { detectIdentityMode } from "../aws/identity.js";
import {
  clusterSignals,
  probeExists,
  refuseInCluster,
  SERVICE_ACCOUNT_TOKEN,
  workloadIdentityPresent,
} from "./context.js";

// L4 of the mode boundary (setup): setup mode refuses its own wrong context. This is what stops a `kubectl exec` into a
// running pod from reaching a create path — the entry point is readable in there, so something has to notice that the
// process is not an operator at a keyboard.

const nothing = { exists: () => false };
const tokenPresent = { exists: (p: string) => p === SERVICE_ACCOUNT_TOKEN };

const IN_CLUSTER: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  "pod identity": { AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/v1/credentials" },
  "ECS task role, legacy relative": { AWS_CONTAINER_CREDENTIAL_RELATIVE_URI: "/v1/credentials" },
  irsa: { AWS_WEB_IDENTITY_TOKEN_FILE: "/var/run/secrets/token", AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/r" },
  "a cluster service": { KUBERNETES_SERVICE_HOST: "10.100.0.1" },
};

describe("refuseInCluster", () => {
  it("says nothing about an operator's own machine", () => {
    expect(refuseInCluster({ AWS_PROFILE: "example-mfa", AWS_REGION: "eu-central-1" }, nothing)).toBeNull();
    // A half-configured IRSA pair is not a workload identity: the SDK would not use it either.
    expect(refuseInCluster({ AWS_WEB_IDENTITY_TOKEN_FILE: "/t" }, nothing)).toBeNull();
    expect(refuseInCluster({ AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/r" }, nothing)).toBeNull();
  });

  for (const [what, env] of Object.entries(IN_CLUSTER)) {
    it(`refuses ${what}, before any credential and any call`, () => {
      const refusal = refuseInCluster(env, nothing);
      expect(refusal).not.toBeNull();
      expect(refusal?.message).toContain("will not create anything");
      expect(refusal?.message).toContain("Nothing has been read and nothing has been changed");
      expect(refusal?.message).toContain("the command is `run`");
    });
  }

  it("refuses a service-account token even with a clean environment", () => {
    const refusal = refuseInCluster({}, tokenPresent);
    expect(refusal?.signals).toEqual(["service-account-token"]);
    expect(refusal?.message).toContain(SERVICE_ACCOUNT_TOKEN);
  });

  it("names every signal it found, not just the first", () => {
    const refusal = refuseInCluster(
      { AWS_CONTAINER_CREDENTIAL_FULL_URI: "http://169.254.170.23/", KUBERNETES_SERVICE_HOST: "10.100.0.1" },
      tokenPresent,
    );
    expect(refusal?.signals).toEqual(["pod-identity", "service-account-token", "kubernetes-service"]);
  });

  it("refuses known workload credentials consistently with scanner reporting", () => {
    const table: Readonly<Record<string, string>>[] = [
      {},
      { AWS_PROFILE: "x" },
      ...Object.values(IN_CLUSTER),
      { AWS_WEB_IDENTITY_TOKEN_FILE: "/t" },
      { AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/r" },
      { AWS_CONTAINER_CREDENTIAL_RELATIVE_URI: "/v1", AWS_ROLE_ARN: "arn:aws:iam::123456789012:role/r" },
    ];
    for (const env of table) {
      expect(workloadIdentityPresent(env), JSON.stringify(env)).toBe(detectIdentityMode(env) !== "unknown");
    }
    // KUBERNETES_SERVICE_HOST is not a workload identity, and this check is deliberately wider than that one.
    expect(workloadIdentityPresent({ KUBERNETES_SERVICE_HOST: "10.100.0.1" })).toBe(false);
    expect(clusterSignals({ KUBERNETES_SERVICE_HOST: "10.100.0.1" }, nothing)).toEqual(["kubernetes-service"]);
  });
});

describe("container credential diagnostics", () => {
  it("names ECS separately and still refuses setup", () => {
    const refusal = refuseInCluster({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task" }, nothing);
    expect(refusal?.signals).toEqual(["ecs-task-role"]);
    expect(refusal?.message).toContain("will not create anything");
    expect(refusal?.message).not.toContain("EKS Pod Identity");
  });

  it("keeps unrecognized endpoints refused without claiming Pod Identity", () => {
    const env = { AWS_CONTAINER_CREDENTIALS_FULL_URI: "http://localhost/credentials" };
    expect(detectIdentityMode(env)).toBe("unknown");
    expect(workloadIdentityPresent(env)).toBe(true);
    expect(refuseInCluster(env, nothing)?.signals).toEqual(["container-credentials"]);
  });
});

describe("the filesystem probe", () => {
  it("reads a denial as a no, because a process that may not read the token does not hold one", () => {
    const denied = (): boolean => {
      const e = new Error("Access to this API has been restricted.") as Error & { code: string };
      e.code = "ERR_ACCESS_DENIED";
      throw e;
    };
    expect(probeExists(denied)(SERVICE_ACCOUNT_TOKEN)).toBe(false);
    expect(() => denied()).toThrow();
  });

  it("passes a plain answer through, both ways", () => {
    expect(probeExists(() => true)(SERVICE_ACCOUNT_TOKEN)).toBe(true);
    expect(probeExists(() => false)(SERVICE_ACCOUNT_TOKEN)).toBe(false);
  });

  it("still refuses a pod whose token it cannot read, on the environment alone", () => {
    const refusal = refuseInCluster(
      { KUBERNETES_SERVICE_HOST: "10.100.0.1" },
      {
        exists: probeExists(() => {
          throw Object.assign(new Error("denied"), { code: "ERR_ACCESS_DENIED" });
        }),
      },
    );
    expect(refusal).not.toBeNull();
    expect(refusal?.signals).toContain("kubernetes-service");
  });
});
