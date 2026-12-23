import { describe, expect, it } from "vitest";
import { CLIENT_ROUTES, LITE_CLIENT_ROUTES } from "../src/aws/clients.js";
import { EGRESS_ENDPOINT_SERVICES, egressHosts } from "../src/install/gate-docs.js";
import { noProxyOf } from "../src/install/values.js";
import { shouldProxy } from "../src/net/http.js";

// The awslite transport honours HTTPS_PROXY and NO_PROXY, so every host a pod's awslite call addresses is either
// served by an interface endpoint (in NO_PROXY, direct) or goes through the egress proxy, and then the proxy's
// allowlist must name it. The calls named here are the ones that ran without the proxy before: the console's Lambda
// invokes (the ledger writer, the checks function, the advisories fetch), the lane's SQS and CloudTrail clients, and
// the scanner tick's describers and CloudTrail/EventBridge lookups.

const HOME = "us-east-1";
const OTHER = "eu-west-1";
const API_SERVER = "172.20.0.1";

describe("awslite calls from a pod: reached directly through an endpoint, or listed on the egress proxy", () => {
  const allowed = new Set(
    egressHosts({
      region: HOME,
      proxiedRegions: [OTHER],
      endpointServices: EGRESS_ENDPOINT_SERVICES,
      workloadHosts: [],
      console: true,
      s3ControlAccounts: [],
    }),
  );
  const noProxy = noProxyOf(HOME, API_SERVER, EGRESS_ENDPOINT_SERVICES);
  const env = { NO_PROXY: noProxy };
  // [host, region the call addresses]
  const calls: Array<[string, string]> = [
    [`lambda.${HOME}.amazonaws.com`, HOME], // console: authority decide, checks, advisories; the notary's own reads
    [`sqs.${HOME}.amazonaws.com`, HOME], // lane
    [`cloudtrail.${HOME}.amazonaws.com`, HOME], // lane, tick, defend lookups
    [`cloudtrail.${OTHER}.amazonaws.com`, OTHER],
    [`events.${OTHER}.amazonaws.com`, OTHER],
    [`kms.${OTHER}.amazonaws.com`, OTHER],
    [`ec2.${OTHER}.amazonaws.com`, OTHER],
    [`eks.${OTHER}.amazonaws.com`, OTHER],
    [`lambda.${OTHER}.amazonaws.com`, OTHER],
    ["iam.amazonaws.com", HOME],
    ["cloudfront.amazonaws.com", HOME],
    [`oam.${HOME}.amazonaws.com`, HOME],
    [`securityhub.${HOME}.amazonaws.com`, HOME],
    [`cloudformation.${HOME}.amazonaws.com`, HOME], // tick and sweep: the member stack's recon rule
    [`cloudformation.${OTHER}.amazonaws.com`, OTHER],
  ];

  for (const [host] of calls) {
    it(`${host}: direct through an endpoint, or on the allowlist`, () => {
      const viaProxy = shouldProxy(host, 443, env);
      if (viaProxy) expect(allowed, `${host} goes through the proxy but is not allowed`).toContain(host);
      else expect(host).toMatch(/^(kms|ec2|eks|events|cloudtrail|sts|s3)\./);
    });
  }

  it("the ledger writer's host (lambda, home) rides the proxy and is on the allowlist, as the live install showed", () => {
    expect(shouldProxy(`lambda.${HOME}.amazonaws.com`, 443, env)).toBe(true);
    expect(allowed).toContain(`lambda.${HOME}.amazonaws.com`);
  });

  it("the Pod Identity address is never proxied", () => {
    expect(shouldProxy("169.254.170.23", 443, env)).toBe(false);
    expect(noProxy.split(",")).toContain("169.254.170.23");
  });

  it("every awslite-only service in the route tables is either an endpoint or on the allowlist", () => {
    const hosts = [...Object.values(CLIENT_ROUTES), ...Object.values(LITE_CLIENT_ROUTES)].flatMap((r) =>
      r.via === "proxied-scanner" ? [`${r.host}.${HOME}.amazonaws.com`] : [],
    );
    for (const h of hosts) expect(allowed, h).toContain(h);
  });
});
