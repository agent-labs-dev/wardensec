import { describe, expect, it } from "vitest";
import { CLIENT_ROUTES, ClientFactory, LITE_CLIENT_ROUTES, type ServiceName } from "../aws/clients.js";
import { shouldProxy } from "../awslite/proxy.js";
import { createRequestHandler } from "../net/http.js";
import { ECS_INTERFACE_ENDPOINTS, ECS_NO_PROXY_SUB, ecsDirectHosts } from "../runtime/ecs-workload-render.js";
import { egressHosts } from "./gate-docs.js";

// The ECS counterpart of endpoint-hosts.test.ts: every host a Warden task on Fargate reaches, held against the tasks'
// NO_PROXY (as wardensec-ecs.yaml writes it) and the egress allowlist the install service renders on ECS. A host in
// neither is refused at the proxy; a host one of the stack's own interface endpoints answers (private DNS) must be
// dialled direct, because the proxy refuses a private address; S3 goes through the gateway endpoint, never the proxy.

const ACCOUNT = "111122223333";
const INSTALL = "abcd2345";
const factory = new ClientFactory({
  runId: "01HZZZZZZZZZZZZZZZZZZZZZZZ" as never,
  requestHandler: createRequestHandler({}),
});

function sdkHost(service: ServiceName, region: string): string {
  const c = factory.client(service, { region: region as never, account: ACCOUNT as never }) as unknown as {
    config: { endpointProvider: (p: object) => { url: URL } };
  };
  const region_ = ClientFactory.regionFor(service, region as never);
  const account = service === "s3control" ? { AccountId: ACCOUNT, RequiresAccountId: true } : {};
  return c.config.endpointProvider({ Region: region_, UseFIPS: false, UseDualStack: false, ...account }).url.hostname;
}

/** The NO_PROXY the stack gives every proxied task, with this region written in. */
const noProxyIn = (region: string): string =>
  ECS_NO_PROXY_SUB.replaceAll(`\${AWS::Region}`, region).replaceAll(`\${AWS::URLSuffix}`, "amazonaws.com");
const direct = (host: string, region: string): boolean => !shouldProxy(host, 443, { no_proxy: noProxyIn(region) });

/** The allowlist as the install service renders it on ECS (gate-docs.ts EGRESS_SOURCE, gate head-wiring's estate). */
const allowIn = (region: string): Set<string> =>
  new Set(
    egressHosts({
      region,
      proxiedRegions: [],
      endpointServices: [],
      workloadHosts: [],
      console: true,
      s3ControlAccounts: [ACCOUNT],
      direct: ecsDirectHosts(region),
    }),
  );

/** The hosts the stack's interface endpoints answer inside its VPC. */
const ANSWERED: Readonly<Record<(typeof ECS_INTERFACE_ENDPOINTS)[number], string | null>> = {
  "ecr.api": "api.ecr",
  // Fargate's image pulls only; no Warden task calls a registry host.
  "ecr.dkr": null,
  logs: "logs",
  secretsmanager: "secretsmanager",
};

describe("on ECS, every host a task reaches is in NO_PROXY or on the allowlist, never both", () => {
  it.each(["us-east-1", "eu-central-1"])("every client host in %s", (region) => {
    const allow = allowIn(region);
    for (const service of Object.keys(CLIENT_ROUTES) as ServiceName[]) {
      if (service === "athena") continue;
      const host = sdkHost(service, region);
      if (CLIENT_ROUTES[service].via === "s3-gateway") {
        expect(direct(host, region), `${service} ${host}`).toBe(true);
        expect(allow.has(host), `${service} ${host}`).toBe(false);
        continue;
      }
      expect(direct(host, region) !== allow.has(host), `${service} ${host}`).toBe(true);
    }
    for (const [name, route] of Object.entries(LITE_CLIENT_ROUTES)) {
      const host = `${route.host}.${region}.amazonaws.com`;
      expect(direct(host, region) !== allow.has(host), `${name} ${host}`).toBe(true);
    }
  });

  it("dials every host the stack's own endpoints answer direct, and never lists one on the allowlist", () => {
    const region = "eu-central-1";
    const allow = allowIn(region);
    for (const service of ECS_INTERFACE_ENDPOINTS) {
      const prefix = ANSWERED[service];
      if (prefix === null) continue;
      const host = `${prefix}.${region}.amazonaws.com`;
      expect(direct(host, region), host).toBe(true);
      expect(allow.has(host), host).toBe(false);
    }
  });

  it("bypasses the proxy only for the regional private runtime name", () => {
    const region = "eu-central-1";
    const host = `vpce-0123456789abcdef0-abc.bedrock-runtime.${region}.vpce.amazonaws.com`;
    expect(direct(host, region)).toBe(true);
    expect(direct(host, "us-east-1")).toBe(false);
    expect(direct(`bedrock-runtime.${region}.amazonaws.com`, region)).toBe(false);
    expect(allowIn(region).has(host)).toBe(false);
  });

  it("reaches the install's buckets through the S3 gateway, in either form, and the task address direct", () => {
    const region = "eu-central-1";
    for (const bucket of [`wardensec-release-${ACCOUNT}-${INSTALL}`, `wardensec-state-${ACCOUNT}-${INSTALL}`]) {
      expect(direct(`${bucket}.s3.${region}.amazonaws.com`, region), bucket).toBe(true);
      expect(direct(`s3.${region}.amazonaws.com`, region)).toBe(true);
    }
    expect(direct("169.254.170.2", region)).toBe(true);
    // Another region's S3 is not this VPC's gateway: it rides the proxy, as on EKS.
    expect(direct(`s3.us-west-2.amazonaws.com`, region)).toBe(false);
  });

  it("leaves the EKS allowlist as it was: no direct hosts unless the install is on ECS", () => {
    const i = {
      region: "eu-central-1",
      proxiedRegions: [],
      endpointServices: [],
      workloadHosts: [],
      console: true,
      s3ControlAccounts: [ACCOUNT],
    };
    expect(egressHosts(i)).toContain("logs.eu-central-1.amazonaws.com");
    expect(egressHosts(i)).toContain("api.ecr.eu-central-1.amazonaws.com");
    expect(egressHosts({ ...i, direct: [] })).toEqual(egressHosts(i));
  });
});
