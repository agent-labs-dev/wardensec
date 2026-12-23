import { describe, expect, it } from "vitest";
import { canonical } from "../policy/canonical.js";
import { CapabilityManifest, CapabilityManifestBody, capabilitiesSha256 } from "./capabilities.js";
import { sha256Hex } from "./primitives.js";

function body(): CapabilityManifestBody {
  return {
    v: 1,
    release: "r1",
    instance: "wardensec",
    read: {
      aws_roles: [
        {
          role: "Wardensec-Hub-ReadOnly",
          managed: ["SecurityAudit", "ViewOnlyAccess"],
          inline_sha256: "a".repeat(64),
          accounts: "hub",
        },
        { role: "Wardensec-Spoke-ReadOnly", accounts: ["111111111111", "222222222222"] },
        {
          role: "wardensec-wardensec-dev-install",
          until: "finish-setup",
          actions: ["cloudformation:DescribeStacks"],
        },
      ],
      kubernetes: {
        "wardensec-reader": { groups: ["core", "apps", "elbv2.k8s.aws"], never: ["secrets", "pods/log", "pods/exec"] },
        "console-reads": ["jobs get,list", "cronjob wardensec get"],
      },
    },
    write: [{ who: "scanner", where: "s3://wardensec-state-111111111111-abcdefgh/wardensec/wardensec/*" }],
    dial: {
      scanner_proxy: [".s3-control.eu-central-1.amazonaws.com"],
      sink: ["openrouter.ai", "slack.com"],
      console_proxy: ["public-keys.auth.elb.eu-central-1.amazonaws.com"],
      install_responder: ["dns:1.1.1.1", "dns:8.8.8.8"],
    },
    receive: [
      { host: "console.wardensec.example.com", auth: "cognito", to: "wardensec-console:8080" },
      { host: "sign.wardensec.example.com", auth: "cognito", to: "wardensec-signer:8080" },
      {
        host: "console.wardensec.example.com",
        path: "/install*",
        auth: "cognito",
        to: "lambda:wardensec-wardensec-dev-install",
        until: "finish-setup",
      },
    ],
    secrets: [
      {
        name: "wardensec/wardensec/sink",
        keys: ["slack_bot_token", "openrouter_api_key"],
        readers: ["wardensec-sink-secrets-reader"],
      },
    ],
  };
}

describe("capability manifest", () => {
  it("parses the plan's shape", () => {
    expect(CapabilityManifestBody.parse(body())).toEqual(body());
  });

  it("hashes RFC 8785 canonical JSON through the decision canonicaliser, without the sha256 field", () => {
    const b = body();
    const hash = capabilitiesSha256(b);
    expect(hash).toBe(sha256Hex(canonical(b)));
    expect(capabilitiesSha256({ ...b, sha256: "f".repeat(64) })).toBe(hash);
    // Key order is not content.
    const reordered = {
      secrets: b.secrets,
      receive: b.receive,
      dial: b.dial,
      write: b.write,
      read: b.read,
      instance: b.instance,
      release: b.release,
      v: b.v,
    };
    expect(capabilitiesSha256(reordered as CapabilityManifestBody)).toBe(hash);
    // Two runs, one hash.
    expect(capabilitiesSha256(body())).toBe(hash);
  });

  it("moves the hash on any widening", () => {
    const hash = capabilitiesSha256(body());
    const wider = body();
    wider.dial.console_proxy.push("example-team.cloudflareaccess.com");
    expect(capabilitiesSha256(wider)).not.toBe(hash);
    const reader = body();
    reader.secrets[0]?.readers.push("wardensec-console");
    expect(capabilitiesSha256(reader)).not.toBe(hash);
  });

  it("accepts a released manifest only when its sha256 is its own hash", () => {
    const b = body();
    expect(CapabilityManifest.safeParse({ ...b, sha256: capabilitiesSha256(b) }).success).toBe(true);
    const wrong = CapabilityManifest.safeParse({ ...b, sha256: "0".repeat(64) });
    expect(wrong.error?.issues.map((i) => i.message)).toEqual([
      "sha256 is not the RFC 8785 hash of this manifest without its sha256 field",
    ]);
  });

  it("refuses unknown keys, control characters and a malformed action", () => {
    expect(CapabilityManifestBody.safeParse({ ...body(), extra: true }).success).toBe(false);
    const ctl = body();
    ctl.write[0] = { who: "scanner", where: "s3://x" };
    expect(CapabilityManifestBody.safeParse(ctl).success).toBe(false);
    const action = body();
    action.read.aws_roles[2] = { role: "x", actions: ["DescribeStacks"] };
    expect(CapabilityManifestBody.safeParse(action).success).toBe(false);
  });
});
