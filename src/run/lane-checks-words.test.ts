import { describe, expect, it } from "vitest";
import { CLIENT_ROUTES, LITE_CLIENT_ROUTES } from "../aws/clients.js";
import { EGRESS_ENDPOINT_SERVICES, egressHosts } from "../install/gate-docs.js";
import type { AccountId, Region } from "../model/primitives.js";
import { notLiveSentence } from "../selfcheck/lane.js";
import { forwarderScopes, forwarderUnreadSentence } from "./lane-checks.js";

// Health names which read left the forwarders unvouched, and the recon read has a route in every region.

describe("Health's forwarder line names the unread source", () => {
  it("names the member stack's recon setting, read through CloudFormation", () => {
    expect(forwarderUnreadSentence(0, 17)).toBe(
      "Warden could not read the recon setting of 17 account-regions (hub or member stack, through CloudFormation) this run, so those rules are not vouched for.",
    );
  });

  it("names EventBridge's rules, and both when both failed", () => {
    expect(forwarderUnreadSentence(1, 0)).toBe(
      "Warden could not read the forwarder rules of 1 account-region (EventBridge) this run, so those rules are not vouched for.",
    );
    expect(forwarderUnreadSentence(2, 3)).toContain("(EventBridge) or the recon setting of 3 account-regions");
  });

  it("never says zero places", () => {
    expect(forwarderUnreadSentence(0, 0)).not.toMatch(/\b0 account/);
  });
});

describe("the recon read's route", () => {
  it("is CloudFormation through the egress proxy, listed in the home region and every proxied region", () => {
    expect(LITE_CLIENT_ROUTES.cloudformation).toEqual({
      via: "proxied-scanner",
      host: "cloudformation",
    });
    expect(Object.keys(CLIENT_ROUTES)).not.toContain("cloudformation");
    const hosts = egressHosts({
      region: "us-east-1",
      proxiedRegions: ["eu-west-1", "ap-south-1"],
      endpointServices: EGRESS_ENDPOINT_SERVICES,
      workloadHosts: [],
      console: false,
      s3ControlAccounts: [],
    });
    for (const r of ["us-east-1", "eu-west-1", "ap-south-1"])
      expect(hosts).toContain(`cloudformation.${r}.amazonaws.com`);
  });
});

describe("the account-regions owed a forwarder", () => {
  const hub = {
    account: "111111111111" as AccountId,
    region: "us-east-1" as Region,
  };
  const at = (account: string, region: string) => ({
    account: account as AccountId,
    region: region as Region,
  });

  it("is the hub account's own region only, and every region of a member account", () => {
    const scopes = [
      at("111111111111", "us-east-1"),
      at("111111111111", "eu-west-1"),
      at("222222222222", "us-east-1"),
      at("222222222222", "eu-west-1"),
    ];
    expect(forwarderScopes(scopes, hub)).toEqual([
      at("111111111111", "us-east-1"),
      at("222222222222", "us-east-1"),
      at("222222222222", "eu-west-1"),
    ]);
  });

  it("a standalone account is owed its hub region's forwarder alone", () => {
    expect(forwarderScopes([at("111111111111", "ap-south-1"), at("111111111111", "us-east-1")], hub)).toEqual([
      at("111111111111", "us-east-1"),
    ]);
  });
});

describe("Health's words for the hub account's regions with no forwarder", () => {
  it("says plainly they are not watched live, naming each region once", () => {
    expect(notLiveSentence([])).toBeNull();
    expect(notLiveSentence([{ region: "us-west-2" }, { region: "eu-west-1" }, { region: "us-west-2" }])).toBe(
      "Live write delivery is unproven in the hub account’s 2 other regions (eu-west-1, us-west-2). The hourly sweep reads Event history there.",
    );
  });
});
