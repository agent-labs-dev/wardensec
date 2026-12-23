import { describe, expect, it } from "vitest";
import {
  CLIENT_ROUTES,
  GLOBAL_SERVICES,
  proxiedHomeHost,
  SCANNER_PROXIED_HOSTS,
  SERVICE_NAMES,
} from "../src/aws/clients.js";
import { EGRESS_ENDPOINT_SERVICES, s3ControlHosts } from "../src/install/gate-docs.js";

// Every SDK client the scanner builds reaches AWS at home by one declared route: an interface endpoint the install's
// egress derivation serves (src/install/gate-docs.ts EGRESS_ENDPOINT_SERVICES), the S3 gateway, the proxied global set,
// the scanner proxy's own hosts, or a proxied home host. The gate derives NO_PROXY and the proxy's allow list itself.
describe("every SDK client of src/aws/clients.ts has a home-region route", () => {
  const region = "eu-central-1";

  it("maps each factory entry to an interface endpoint, the S3 gateway, the proxied global set or a proxied home host, and back", () => {
    expect(Object.keys(CLIENT_ROUTES).sort()).toEqual([...SERVICE_NAMES].sort());
    const homeHosts: string[] = [];
    for (const [client, route] of Object.entries(CLIENT_ROUTES)) {
      if (route.via === "s3-gateway") expect(client).toBe("s3");
      else if (route.via === "global") expect(GLOBAL_SERVICES).toContain(client);
      else if (route.via === "endpoint")
        expect(EGRESS_ENDPOINT_SERVICES, `${client}: ${route.service} is not an interface endpoint`).toContain(
          route.service,
        );
      else if (route.via === "proxied-scanner") {
        // No endpoint and no home host: the scanner proxy's own line names it in every region it reads.
        expect(SCANNER_PROXIED_HOSTS).toContain(route.host);
        expect(EGRESS_ENDPOINT_SERVICES).not.toContain(route.host);
      } else if (route.via === "proxied-region") {
        // No home host: the proxy's regional line names it where the flow-log sensor reads (its Athena).
        expect(client).toBe("athena");
      } else homeHosts.push(proxiedHomeHost(route.service, region, "111122223333"));
    }
    // Every endpoint serves a client: a dead one costs money and pads NO_PROXY.
    const used = new Set<string>(
      Object.values(CLIENT_ROUTES).flatMap((r) => (r.via === "endpoint" ? [r.service] : [])),
    );
    // The ECS console also reads its own scan schedule through the proxy.
    used.add("scheduler");
    for (const s of EGRESS_ENDPOINT_SERVICES) expect(used, `${s}: endpoint with no client`).toContain(s);
    expect(homeHosts).toEqual(s3ControlHosts(region, ["111122223333"]));
  });
});
