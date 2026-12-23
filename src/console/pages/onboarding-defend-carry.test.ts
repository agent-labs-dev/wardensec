import { expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import {
  ACCOUNT,
  CONTEXT,
  ENV,
  HeadWorld,
  INSTALL,
  POOL,
  REGION,
  startingValues,
} from "../../gate/__fixtures__/head-world.js";
import type { GateResponse } from "../../gate/api.js";
import { invokeGate } from "../../gate/handler.js";
import { readDeploymentReview } from "../../install/deployment-review.js";
import { FIXTURE_ROOT_1 } from "../../release/__fixtures__/root-1.js";
import { DAY, MIN } from "../../testing/authority-ledger.js";
import { defendTestLicense } from "../../testing/license-keys.js";
import { carryOf, DEFAULT_CHOICES } from "./onboarding.js";

vi.mock("../../authority/kernel/data/license-keys.json", async () =>
  (await import("../../testing/license-keys.js")).testLicenseKeyModule(),
);

it.each(["eks", "ecs"] as const)(
  "carries the resident scope through Defend preparation and activation on %s",
  async (hosting) => {
    const w = new HeadWorld();
    w.roles.push({ name: "Wardensec-Installer", id: "AROAEXAMPLEEXAMPLE02" });
    const eks = hosting === "eks";
    const scope = { accounts: [ACCOUNT], clusters: eks ? [ENV.CLUSTER_ARN] : [] };
    const result = carryOf(
      { ...DEFAULT_CHOICES, defend: "now", license: defendTestLicense(ACCOUNT, w.L.t - DAY) },
      {
        hubAccountId: ACCOUNT,
        install: {
          params: [],
          hub: {
            account_id: ACCOUNT,
            home_region: REGION,
            cluster_arn: eks ? ENV.CLUSTER_ARN : null,
            install_id: INSTALL,
          },
        },
        generation: 1,
        nowMs: w.L.t,
        emailHmac: () => "a".repeat(64),
        newKeeperId: () => w.k.keeper,
      },
    );
    if (!result.ok || !result.carry.defend) throw new Error("Missing Defend choice");
    expect(result.carry.defend).toMatchObject({ scope });

    w.stageDefendFoundation();
    w.stack("hub", startingValues("hub", { Hosting: hosting, DefendEnabled: "no", ConsoleEnabled: "true" }), {
      AuthorityBucketName: ENV.AUTHORITY_BUCKET,
      StateBucketName: `wardensec-state-${ACCOUNT}-${INSTALL}`,
      SignedCodeBucketName: `wardensec-signed-${ACCOUNT}-${INSTALL}`,
      CodeSigningProfileName: "WardenProfile",
      CodeSigningProfileVersionArn: `arn:aws:signer:${REGION}:${ACCOUNT}:/signing-profiles/WardenProfile/abcdefghij`,
      CodeSigningConfigArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:code-signing-config:csc-00000000000000001`,
    });
    w.stack("gate", startingValues("gate", { Hosting: hosting, GateBootstrap: "no" }));
    w.stack("edge", startingValues("edge"), { UserPoolId: POOL });
    if (eks)
      w.stack(
        "cluster",
        startingValues("cluster", { DefendEnabled: "no", ClusterSecurityGroupId: "sg-0123456789abcdef0" }),
      );
    else w.stack("runtime", startingValues("runtime"), { NatEgressCidrs: "203.0.113.11/32" });
    w.genesis({ defend: true, hub: eks, over: { defend: result.carry.defend } });
    const draft = async (stage: "prepare" | "activate", archives = {}) => {
      const answer = (await invokeGate(
        { op: "defend.plan", archives },
        CONTEXT,
        { ...ENV, HOSTING: hosting, CLUSTER_ARN: eks ? ENV.CLUSTER_ARN : "" },
        {
          async transport(request) {
            const response = await w.transport(request);
            if (!request.host.startsWith("eks.") || request.path !== "/clusters/prod-eks") return response;
            const value = JSON.parse(response.body.toString());
            value.cluster.resourcesVpcConfig.endpointPrivateAccess = true;
            return { ...response, body: Buffer.from(JSON.stringify(value)) };
          },
          allowTestRoots: true,
          builtInRoot: FIXTURE_ROOT_1,
          now: () => w.L.t,
          sleep: () => Promise.resolve(),
        },
      )) as GateResponse;
      if (!answer.ok || answer.op !== "defend.plan" || answer.plan.state !== "draft")
        throw new Error(JSON.stringify(answer));
      const fields = JSON.parse(answer.plan.fields) as Record<string, Json>;
      expect(fields).toMatchObject({ scope, defend_deployment: { stage } });
      const review = readDeploymentReview(Buffer.from(answer.plan.review), w.rel.sha);
      if (!review) throw new Error("Missing deployment review");
      return { fields, intents: review.intents };
    };

    const first = await draft("prepare");
    const plan = first.intents[0];
    if (plan?.target.name !== "wardensec-defend") throw new Error("Missing preparation");
    const signed = w.L.put("defend.enable", w.k.keeper, first.fields, { key: w.k });
    w.syncLedger();
    w.L.wait(3 * DAY + 10 * MIN);
    w.stack(
      "defend",
      { ...plan.parameters },
      {
        DefendVpcId: "vpc-00000000000000001",
        DefendEip: "203.0.113.1",
        DefendStsVpce: "vpce-00000000000000001",
        DefendS3Vpce: "vpce-00000000000000003",
        DefendStsVpceDns: "vpce-00000000000000001.sts.eu-west-1.vpce.amazonaws.com",
        VerifierSecurityGroupId: "sg-00000000000000001",
      },
    );
    for (const [name, live] of w.stacks) {
      if (name !== "wardensec-boundaries") live.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
      live.template = Buffer.from(w.rel.contents.get(`${name}.yaml`) ?? []).toString();
    }
    w.recordDeployment(signed.body_sha256, canon(plan));
    const active = await draft("activate", {
      verifier: { digest: "b".repeat(64), version: "verifier-version" },
      writer: { digest: "c".repeat(64), version: "writer-version" },
    });
    expect(active.intents.some((intent) => intent.target.name === "wardensec-cluster")).toBe(eks);
  },
);
