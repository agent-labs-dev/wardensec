import { describe, expect, it } from "vitest";
import { parseValuesForRender, VALUES_FOR_RENDER_MAX_BYTES, ValuesForRender } from "./values-for-render.js";

// A generic edge stack's output: account 111111111111, zone wardensec.example.com, install abcdefgh. There is no
// environment: one install per estate, and the front door's names are fixed.
function fixture(): Record<string, unknown> {
  return {
    v: 1,
    region: "eu-central-1",
    account: "111111111111",
    zone: "wardensec.example.com",
    zone_name_servers: ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"],
    console_hostname: "console.wardensec.example.com",
    signing_hostname: "sign.wardensec.example.com",
    alb_arn:
      "arn:aws:elasticloadbalancing:eu-central-1:111111111111:loadbalancer/app/wardensec-abcdefgh-e1/0123456789abcdef",
    user_pool_id: "eu-central-1_Example123",
    client_id: "1example23456789abcdefghij",
    cognito_domain: "wardensec-edge-abcdefgh.auth.eu-central-1.amazoncognito.com",
    tg_console_arn:
      "arn:aws:elasticloadbalancing:eu-central-1:111111111111:targetgroup/wardensec-edge-con/0123456789abcdef",
    tg_signer_arn:
      "arn:aws:elasticloadbalancing:eu-central-1:111111111111:targetgroup/wardensec-edge-sgn/fedcba9876543210",
    edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.64/26"],
    setup_secret_name: "wardensec/abcdefgh/bootstrap-operator",
    first_operator: "operator@example.com",
    stack_id:
      "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge/3f9a1c2e-1111-4222-8333-444455556666",
    lb_controller_service_account: "system:serviceaccount:kube-system:aws-load-balancer-controller",
  };
}

const json = (overrides: Record<string, unknown>) => JSON.stringify({ ...fixture(), ...overrides });

describe("parseValuesForRender", () => {
  it("parses a generic console endpoint stack's output, surrounding whitespace included", () => {
    expect(parseValuesForRender(`  ${JSON.stringify(fixture())}\n`)).toEqual({ ok: true, value: fixture() });
    expect(ValuesForRender.parse(fixture())).toEqual(fixture());
  });

  it.each([
    [
      "a foreign account",
      json({
        alb_arn:
          "arn:aws:elasticloadbalancing:eu-central-1:222222222222:loadbalancer/app/wardensec-abcdefgh-e1/0123456789abcdef",
      }),
      /^alb_arn names account 222222222222, but ValuesForRender is for account 111111111111: this value came from another account's stack\.$/,
    ],
    [
      "a foreign region",
      json({ region: "us-east-2" }),
      /^alb_arn is in eu-central-1, but ValuesForRender is for us-east-2: this value came from another region's stack\.$/,
    ],
    [
      "a user pool in a foreign region",
      json({ user_pool_id: "us-east-2_Example123" }),
      /^user_pool_id is in us-east-2/,
    ],
    [
      "another load balancer",
      json({
        alb_arn:
          "arn:aws:elasticloadbalancing:eu-central-1:111111111111:loadbalancer/app/wardensec-other/0123456789abcdef",
      }),
      /^alb_arn does not identify a load balancer generation of this installation\.$/,
    ],
    ["an environment", json({ env: "dev" }), /^ValuesForRender has fields Warden does not know \(env\)\./],
    [
      "a hostname issue",
      json({ signing_hostname: "sign.other.example.com" }),
      /^The signing address must be sign\.wardensec\.example\.com, not sign\.other\.example\.com\.$/,
    ],
    ["an unknown field", json({ extra: 1 }), /^ValuesForRender has fields Warden does not know \(extra\)\./],
    [
      "3 name servers",
      json({ zone_name_servers: ["ns-1.awsdns-01.org", "ns-2.awsdns-02.co.uk", "ns-3.awsdns-03.com"] }),
      /^zone_name_servers: expected the zone's 4 name servers\.$/,
    ],
    [
      "a public CIDR",
      json({ edge_subnet_cidrs: ["10.0.192.0/26", "54.240.0.0/26"] }),
      /^edge_subnet_cidrs\.1: expected a private \(RFC 1918\) range inside 10\.0\.0\.0\/8, 172\.16\.0\.0\/12 or 192\.168\.0\.0\/16\.$/,
    ],
    ["not JSON", "{v: 1, env: dev}", /^ValuesForRender is not JSON: paste the whole one-line value/],
    [
      "a /24",
      json({ edge_subnet_cidrs: ["10.0.192.0/24", "10.0.193.0/26"] }),
      /^edge_subnet_cidrs\.0: expected a \/26 or \/27/,
    ],
    ["a host address", json({ edge_subnet_cidrs: ["10.0.192.5/26", "10.0.192.64/26"] }), /network address of a \/26/],
    [
      "overlapping CIDRs",
      json({ edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.0/27"] }),
      /^edge_subnet_cidrs: the two console endpoint subnet CIDRs overlap\.$/,
    ],
    [
      "a target group of another load balancer",
      json({
        tg_signer_arn:
          "arn:aws:elasticloadbalancing:eu-central-1:111111111111:targetgroup/wardensec-other-dev-sig/fedcba9876543210",
      }),
      /^tg_signer_arn names target group wardensec-other-dev-sig, not wardensec-edge-sgn of this load balancer\.$/,
    ],
    [
      "a sign-in domain of another stack",
      json({ cognito_domain: "wardensec-edge-qrstuvwx.auth.eu-central-1.amazoncognito.com" }),
      /^cognito_domain does not match the domain of this install\.$/,
    ],
    [
      "another stack",
      json({
        stack_id:
          "arn:aws:cloudformation:eu-central-1:111111111111:stack/wardensec-edge-prod/3f9a1c2e-1111-4222-8333-444455556666",
      }),
      /^stack_id names stack wardensec-edge-prod, not wardensec-edge\.$/,
    ],
    [
      "a bootstrap secret named by an environment",
      json({ setup_secret_name: "wardensec/wardensec/prod/bootstrap-operator" }),
      /^setup_secret_name: expected wardensec\/<install id>\/bootstrap-operator\.$/,
    ],
    [
      "a name server listed twice",
      json({
        zone_name_servers: ["ns-1.awsdns-01.org", "ns-1.awsdns-01.org", "ns-3.awsdns-03.com", "ns-4.awsdns-04.net"],
      }),
      /^zone_name_servers lists ns-1\.awsdns-01\.org twice\.$/,
    ],
    [
      "a controller identity that is not a ServiceAccount",
      json({ lb_controller_service_account: "aws-load-balancer-controller" }),
      /^lb_controller_service_account: expected system:serviceaccount/,
    ],
    ["an array", "[1]", /^ValuesForRender: /],
    [
      "a value over 8 KB",
      json({ first_operator: `${"a".repeat(VALUES_FOR_RENDER_MAX_BYTES)}@example.com` }),
      /over 8,192 bytes/,
    ],
  ])("refuses %s with a sentence", (_name, text, pattern) => {
    const result = parseValuesForRender(text);
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(
      result.issues.some((issue) => pattern.test(issue)),
      result.issues.join(" | "),
    ).toBe(true);
    for (const issue of result.issues) {
      expect(issue).toMatch(/^\S.*\.$/);
      expect(issue.length).toBeLessThanOrEqual(400);
    }
  });
});
