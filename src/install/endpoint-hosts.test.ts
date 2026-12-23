import { describe, expect, it } from "vitest";
import { CLIENT_ROUTES, ClientFactory, LITE_CLIENT_ROUTES, type ServiceName } from "../aws/clients.js";
import { shouldProxy } from "../awslite/proxy.js";
import { serviceEndpoint } from "../awslite/svc/service.js";
import { createRequestHandler } from "../net/http.js";
import { INTERFACE_SERVICES } from "./checks/r05-endpoints.js";
import { egressHosts, endpointServedGlobalHosts } from "./gate-docs.js";
import { noProxyOf } from "./values.js";

// the host every AWS client resolves, held against NO_PROXY and the egress allowlist. A host that is in neither
// is refused at the proxy (or, where a VPC endpoint answers it with a private address, EGRESS_ADDRESS_REFUSED, 17
// characters for iam.amazonaws.com and 37 for organizations.us-east-1.amazonaws.com): that is the bug class. A
// host in both is a list that disagrees with itself.

const factory = new ClientFactory({
  runId: "01HZZZZZZZZZZZZZZZZZZZZZZZ" as never,
  requestHandler: createRequestHandler({}),
});

const ACCOUNT = "111122223333";

function sdkHost(service: ServiceName, region: string): string {
  const c = factory.client(service, { region: region as never, account: ACCOUNT as never }) as unknown as {
    config: { endpointProvider: (p: object) => { url: URL } };
  };
  const region_ = ClientFactory.regionFor(service, region as never);
  // S3 Control's account reads put the account in the host, as GetPublicAccessBlock does.
  const account = service === "s3control" ? { AccountId: ACCOUNT, RequiresAccountId: true } : {};
  return c.config.endpointProvider({ Region: region_, UseFIPS: false, UseDualStack: false, ...account }).url.hostname;
}

// The resolver the requests are routed by, not a copy of it.
const noProxied = (host: string, noProxy: string): boolean => !shouldProxy(host, 443, { no_proxy: noProxy });

// The route a default install does not bind: Athena rides the proxy only where the flow-log sensor names its region.
const NOT_DEFAULT: ReadonlySet<ServiceName> = new Set<ServiceName>(["athena"]);

function lists(region: string, services: readonly string[]) {
  const noProxy = noProxyOf(region, "172.20.0.1", services);
  const allow = new Set(
    egressHosts({
      region,
      proxiedRegions: [],
      endpointServices: services,
      workloadHosts: [],
      console: false,
      s3ControlAccounts: [ACCOUNT],
    }),
  );
  return { noProxy, allow };
}

describe("the hosts the clients resolve, NO_PROXY and the egress allowlist agree", () => {
  it("bypasses the proxy only for the private runtime endpoint in the home region", () => {
    const { noProxy, allow } = lists("eu-central-1", INTERFACE_SERVICES);
    const host = "vpce-0123456789abcdef0-abc.bedrock-runtime.eu-central-1.vpce.amazonaws.com";
    expect(noProxied(host, noProxy)).toBe(true);
    expect(noProxied(host.replace("eu-central-1", "us-west-2"), noProxy)).toBe(false);
    expect(noProxied("bedrock-runtime.eu-central-1.amazonaws.com", noProxy)).toBe(false);
    expect(allow.has(host)).toBe(false);
  });

  it("no client resolves a global STS or KMS host: both go to the regional one", () => {
    for (const region of ["us-east-1", "us-west-2", "eu-west-1"]) {
      expect(sdkHost("sts", region)).toBe(`sts.${region}.amazonaws.com`);
      expect(sdkHost("kms", region)).toBe(`kms.${region}.amazonaws.com`);
    }
    for (const prefix of ["sts", "kms", "sqs", "cloudtrail"]) {
      expect(serviceEndpoint(prefix, { region: "us-east-1", credentials: () => ({}) as never }).host).toBe(
        `${prefix}.us-east-1.amazonaws.com`,
      );
    }
  });

  it("pins the global hosts: IAM at iam.amazonaws.com, Organizations and Account in us-east-1", () => {
    expect(sdkHost("iam", "us-west-2")).toBe("iam.amazonaws.com");
    expect(sdkHost("organizations", "us-west-2")).toBe("organizations.us-east-1.amazonaws.com");
    expect(sdkHost("account", "us-west-2")).toBe("account.us-east-1.amazonaws.com");
  });

  it.each([
    // The global-region hub: the hub makes endpoints for the 13 services and the three global ones, private DNS on.
    ["us-east-1", [...INTERFACE_SERVICES, "iam", "organizations", "account"]],
    // Any other region: no Organizations or Account endpoint; IAM's global endpoint is served wherever it exists.
    ["us-west-2", [...INTERFACE_SERVICES]],
    ["us-west-2", [...INTERFACE_SERVICES, "iam"]],
  ])(
    "every default client host in %s with endpoints %#: in NO_PROXY or on the allowlist, never both, never neither",
    (region, services) => {
      const { noProxy, allow } = lists(region, services);
      const billHost = serviceEndpoint("ce", {
        region: "us-east-1",
        credentials: () => {
          throw new Error("unexpected request");
        },
      }).host;
      expect(allow.has(billHost)).toBe(true);
      expect(noProxied(billHost, noProxy)).toBe(false);
      for (const service of Object.keys(CLIENT_ROUTES) as ServiceName[]) {
        if (NOT_DEFAULT.has(service)) continue;
        const host = sdkHost(service, region);
        if (CLIENT_ROUTES[service].via === "s3-gateway") {
          expect(noProxied(host, noProxy), `${service} ${host}`).toBe(true);
          continue;
        }
        expect(noProxied(host, noProxy) !== allow.has(host), `${service} ${host}`).toBe(true);
        // A host a VPC endpoint answers (private DNS) must be dialled direct: the proxy refuses a private address.
        const route = CLIENT_ROUTES[service];
        const served = route.via === "endpoint" ? route.service : route.via === "global" ? service : undefined;
        const answers =
          served !== undefined &&
          services.includes(served) &&
          (route.via === "endpoint" || service === "iam" || region === "us-east-1");
        if (answers) expect(noProxied(host, noProxy), `${service} ${host} is answered by a VPC endpoint`).toBe(true);
      }
      for (const [name, route] of Object.entries(LITE_CLIENT_ROUTES)) {
        const host = `${route.host}.${region}.amazonaws.com`;
        expect(noProxied(host, noProxy) !== allow.has(host), `${name} ${host}`).toBe(true);
      }
      const queue = `sqs.${region}.amazonaws.com`;
      expect(noProxied(queue, noProxy) !== allow.has(queue)).toBe(true);
    },
  );

  it("IAM's private-DNS endpoint moves iam.amazonaws.com from the allowlist to NO_PROXY", () => {
    const served = lists("us-east-1", [...INTERFACE_SERVICES, "iam", "organizations", "account"]);
    expect(noProxied("iam.amazonaws.com", served.noProxy)).toBe(true);
    expect(served.allow.has("iam.amazonaws.com")).toBe(false);
    const open = lists("us-east-1", [...INTERFACE_SERVICES]);
    expect(noProxied("iam.amazonaws.com", open.noProxy)).toBe(false);
    expect(open.allow.has("iam.amazonaws.com")).toBe(true);
  });

  it("a regional Organizations or Account endpoint serves the global host only in the global region", () => {
    expect(endpointServedGlobalHosts("us-east-1", ["organizations", "account", "sts"])).toEqual([
      "account.us-east-1.amazonaws.com",
      "organizations.us-east-1.amazonaws.com",
    ]);
    expect(endpointServedGlobalHosts("eu-west-1", ["organizations", "account", "sts"])).toEqual([]);
    expect(endpointServedGlobalHosts("eu-west-1", ["iam"])).toEqual(["iam.amazonaws.com"]);
  });

  it("no list carries the global STS or KMS host", () => {
    for (const region of ["us-east-1", "us-west-2"]) {
      const { noProxy, allow } = lists(region, [...INTERFACE_SERVICES, "iam", "organizations", "account"]);
      for (const h of ["sts.amazonaws.com", "kms.amazonaws.com"]) {
        expect(noProxied(h, noProxy)).toBe(false);
        expect(allow.has(h)).toBe(false);
      }
    }
  });
});
