import { describe, expect, it } from "vitest";
import {
  ACCOUNT,
  CLUSTER,
  COGNITO_DOMAIN,
  CONSOLE,
  EDGE_STACK_ID,
  PAGER_TOPIC,
  REGION,
  USER_POOL_ID,
  VPC_ID,
  ZONE_ID,
} from "./__fixtures__/estate.js";
import { INSTALL_SECTIONS } from "./copy.js";
import {
  cognitoSignInSettingsUrl,
  cognitoUsersUrl,
  connectWorkflowUrl,
  consolePageUrl,
  EXECUTION_ROLE_TEMPLATE_URL,
  eksAddonsUrl,
  eksComputeUrl,
  eksNodegroupUrl,
  executionRoleQuickCreateUrl,
  githubSlug,
  INSTALL_STEPS_PAGE,
  iamOidcProvidersUrl,
  iamRoleUrl,
  installDocUrl,
  linkAllowed,
  repoDocUrl,
  repoFromOidcSub,
  repoFromUrl,
  route53ZoneUrl,
  SITE_ORIGIN,
  siteDocUrl,
  snsTopicUrl,
  stackDetailUrl,
  stackDriftUrl,
  stackSetUrl,
  vpcEndpointsUrl,
} from "./links.js";

describe("linkAllowed", () => {
  // The subject changed: no row sends anybody to Slack's app pages any more, so Slack's host is not admitted.
  it("admits https links to AWS, GitHub, this pool's Cognito domain and the console itself", () => {
    for (const url of [
      `https://${REGION}.console.aws.amazon.com/cloudformation/home`,
      "https://console.aws.amazon.com/iam/home",
      "https://signin.aws.amazon.com/switchrole?account=111111111111",
      "https://github.com/example-org/warden",
      "https://dash.cloudflare.com/",
      `https://${COGNITO_DOMAIN}/passkeys/add`,
      `https://${CONSOLE}/passkeys`,
    ]) {
      expect(linkAllowed(url, CONSOLE), url).toBe(true);
    }
  });

  it("refuses other schemes, hosts, look-alikes, ports and credentials", () => {
    for (const url of [
      `http://${CONSOLE}/passkeys`,
      "https://console.aws.amazon.com.example.net/",
      "https://evil.example.net/?to=console.aws.amazon.com",
      `https://${CONSOLE}:8443/`,
      "https://user@github.com/",
      "https://api.slack.com/apps?new_app=1",
      `https://sign.${CONSOLE}/`,
      "javascript:alert(1)",
      "not a link",
    ]) {
      expect(linkAllowed(url, CONSOLE), url).toBe(false);
    }
  });
});

describe("GitHub links", () => {
  it("takes the repository from a GitHub OIDC subject, and nothing that is not one", () => {
    expect(repoFromOidcSub("repo:example-org/warden:ref:refs/heads/main")).toEqual({
      owner: "example-org",
      name: "warden",
    });
    expect(repoFromOidcSub("repo:example-org/warden:*")).toEqual({ owner: "example-org", name: "warden" });
    expect(repoFromOidcSub("repo:example-org/..:ref:refs/heads/main")).toBeNull();
    expect(repoFromOidcSub("repo:-bad/warden:x")).toBeNull();
    expect(repoFromOidcSub("environment:prod")).toBeNull();
  });

  it("takes the repository from the launch's RepositoryUrl, and nothing that is not one", () => {
    const repo = { owner: "example-org", name: "warden" };
    expect(repoFromUrl("https://github.com/example-org/warden")).toEqual(repo);
    expect(repoFromUrl("https://github.com/example-org/warden/")).toEqual(repo);
    expect(repoFromUrl("https://github.com/example-org/warden.git")).toEqual(repo);
    expect(repoFromUrl("  https://github.com/example-org/warden  ")).toEqual(repo);
    expect(repoFromUrl("")).toBeNull();
    expect(repoFromUrl("http://github.com/example-org/warden")).toBeNull();
    expect(repoFromUrl("https://github.com.evil.example/example-org/warden")).toBeNull();
    expect(repoFromUrl("https://github.com/example-org")).toBeNull();
    expect(repoFromUrl("https://github.com/example-org/warden/tree/main")).toBeNull();
    expect(repoFromUrl("https://github.com/example-org/..")).toBeNull();
    expect(repoFromUrl("https://gitlab.com/example-org/warden")).toBeNull();
  });

  it("links one document in the repository, at a heading or whole", () => {
    const repo = { owner: "example-org", name: "warden" };
    expect(repoDocUrl(repo, "docs/operations.md")).toBe(
      "https://github.com/example-org/warden/blob/HEAD/docs/operations.md",
    );
    expect(repoDocUrl(repo, "docs/operations.md", "Adding an id")).toBe(
      "https://github.com/example-org/warden/blob/HEAD/docs/operations.md#adding-an-id",
    );
    expect(() => repoDocUrl(repo, "../../etc/passwd")).toThrow();
    expect(() => repoDocUrl(repo, "docs/../../secret.md")).toThrow();
    expect(connectWorkflowUrl(repo)).toBe(
      "https://github.com/example-org/warden/actions/workflows/connect-console.yml",
    );
  });

  it("links an install step on the website by its heading, slugged the way the site and GitHub slug it", () => {
    expect(githubSlug(INSTALL_SECTIONS.org)).toBe("step-12--the-organization-scp-rcp-and-delegation");
    expect(githubSlug("Appendix B — proving the spoke trust before the first run")).toBe(
      "appendix-b--proving-the-spoke-trust-before-the-first-run",
    );
    expect(installDocUrl(INSTALL_SECTIONS.roles)).toBe(
      "https://wardensec.ai/docs/install-checks#step-6--the-operator-roles",
    );
    expect(siteDocUrl(INSTALL_STEPS_PAGE)).toBe(`${SITE_ORIGIN}/docs/install-checks`);
    for (const heading of Object.values(INSTALL_SECTIONS)) {
      expect(linkAllowed(installDocUrl(heading), CONSOLE), heading).toBe(true);
    }
    for (const page of ["docs", "/docs/../x", "//evil.example/x", "/docs/", "/Docs", "/docs?x=1"]) {
      expect(() => siteDocUrl(page), page).toThrow();
    }
  });
});

describe("AWS and console links", () => {
  it("builds only links the page may render", () => {
    const links = [
      consolePageUrl(CONSOLE, "/passkeys"),
      stackDetailUrl({ region: REGION, stackId: EDGE_STACK_ID }),
      stackDriftUrl({ region: REGION, stackId: EDGE_STACK_ID }),
      stackSetUrl({ region: REGION, name: "wardensec-spoke" }),
      executionRoleQuickCreateUrl({ region: REGION, administratorAccount: ACCOUNT }),
      cognitoUsersUrl({ region: REGION, userPoolId: USER_POOL_ID }),
      cognitoSignInSettingsUrl({ region: REGION, userPoolId: USER_POOL_ID }),
      eksAddonsUrl({ region: REGION, cluster: CLUSTER }),
      eksComputeUrl({ region: REGION, cluster: CLUSTER }),
      eksNodegroupUrl({ region: REGION, cluster: CLUSTER, nodegroup: "wardensec" }),
      iamOidcProvidersUrl(),
      iamRoleUrl("wardensec-install"),
      route53ZoneUrl(ZONE_ID),
      vpcEndpointsUrl({ region: REGION, vpcId: VPC_ID }),
      snsTopicUrl(PAGER_TOPIC),
    ];
    for (const link of links) expect(linkAllowed(link, CONSOLE), link).toBe(true);
  });

  it("encodes what it carries and refuses malformed values", () => {
    const quick = executionRoleQuickCreateUrl({ region: REGION, administratorAccount: ACCOUNT });
    expect(quick).toContain(`templateURL=${encodeURIComponent(EXECUTION_ROLE_TEMPLATE_URL)}`);
    expect(quick).toContain(`param_AdministratorAccountId=${ACCOUNT}`);
    expect(stackDriftUrl({ region: REGION, stackId: EDGE_STACK_ID })).toContain(encodeURIComponent(EDGE_STACK_ID));
    expect(() => consolePageUrl(CONSOLE, "/../../etc")).toThrow();
    expect(() => consolePageUrl("evil host", "/")).toThrow();
    expect(() => stackDriftUrl({ region: REGION, stackId: "wardensec-edge" })).toThrow();
    expect(() => eksNodegroupUrl({ region: REGION, cluster: CLUSTER, nodegroup: "<img>" })).toThrow();
    expect(() => snsTopicUrl("arn:aws:sns:not a region:111111111111:wardensec-pager")).toThrow();
    expect(() => executionRoleQuickCreateUrl({ region: REGION, administratorAccount: "123" })).toThrow();
  });
});
