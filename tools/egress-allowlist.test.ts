import { describe, expect, it } from "vitest";
import { LABEL_DOMAINS } from "../src/obs/labels.js";
import {
  allowlistEntries,
  allowlistHosts,
  HOST_CLASS,
  proxyAllowlistHosts,
  proxyAllowlistText,
} from "./egress-allowlist.js";

// The egress allowlist the release states, in the proxy's one format. It replaces the squid.conf reader the capability
// manifest used (tools/capabilities.test.ts "reading a proxy's allowlist"): the same subject, the hosts a proxy
// document admits, now read with the proxy's own parser.

const inputs = {
  region: "eu-west-1",
  proxiedRegions: ["us-east-1", "eu-west-1"],
  endpointServices: ["sts", "logs", "ec2"],
  workloadHosts: ["api.model.example"],
  console: true,
  s3ControlAccounts: ["111122223333"],
};

describe("the egress allowlist", () => {
  it("HOST_CLASS is the catalog's host_class label domain, imported, never copied", () => {
    expect([...LABEL_DOMAINS.host_class]).toEqual([...HOST_CLASS]);
  });

  it("maps every allowlisted host to exactly one class", () => {
    const entries = allowlistEntries(proxyAllowlistText(inputs));
    expect(entries.map((e) => e.host)).toEqual(proxyAllowlistHosts(inputs));
    for (const e of entries) expect(HOST_CLASS, e.host).toContain(e.class);
    const by = new Map(entries.map((e) => [e.host, e.class]));
    expect(by.get("api.model.example")).toBe("model_router");
    expect(by.get("iam.amazonaws.com")).toBe("global_api");
    expect(by.get("sts.us-east-1.amazonaws.com")).toBe("sts");
    expect(by.get("logs.us-east-1.amazonaws.com")).toBe("logs");
    expect(by.get("ssm.eu-west-1.amazonaws.com")).toBe("regional_api");
    expect(by.get("public-keys.auth.elb.eu-west-1.amazonaws.com")).toBe("regional_api");
    expect(by.get("111122223333.s3-control.eu-west-1.amazonaws.com")).toBe("s3");
    // the home region's endpoint services go direct (NO_PROXY), so they are not on the list.
    expect(by.has("sts.eu-west-1.amazonaws.com")).toBe(false);
  });

  it("is exact hosts only: no wildcard, no suffix, no address literal, no port", () => {
    for (const h of allowlistHosts(proxyAllowlistText(inputs))) {
      expect(h, h).toMatch(/^[a-z0-9][a-z0-9.-]*[a-z]$/);
      expect(h).not.toContain("..");
    }
  });

  it("reads the hosts a document admits, in one sorted set, and refuses one the proxy would refuse", () => {
    const text =
      '{"v":1,"hosts":[{"host":"a.example.com","class":"model_router"},{"host":"b.example.com","class":"sts"}]}\n';
    expect(allowlistHosts(text)).toEqual(["a.example.com", "b.example.com"]);
    expect(() => allowlistHosts('{"v":1,"hosts":[{"host":".example.com","class":"sts"}]}')).toThrow(/host_name/);
    expect(() => allowlistHosts("http_port 3128\nacl x dstdomain -n a.example.com\n")).toThrow(/not_json/);
  });

  it("is the same document for the same inputs", () => {
    expect(proxyAllowlistText(inputs)).toBe(
      proxyAllowlistText({ ...inputs, proxiedRegions: ["eu-west-1", "us-east-1"] }),
    );
  });
});
