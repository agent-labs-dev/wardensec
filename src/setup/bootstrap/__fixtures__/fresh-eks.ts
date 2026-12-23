import { existsSync, readFileSync } from "node:fs";
import { vi } from "vitest";
import { parseAllDocuments } from "yaml";
import { z } from "zod";
import { buildCatalogue } from "../../../../tools/acts/index.js";
import { type CfnObject, normalise, parseTemplate } from "../../../../tools/cfn.js";
import { shippedTemplate } from "../../../../tools/release/shipped.js";
import {
  ACCOUNT,
  CLUSTER_VERSION,
  ENV,
  HeadWorld,
  headRelease,
  INSTALL,
  REGION,
  templateParams,
} from "../../../gate/__fixtures__/head-world.js";
import { BUILT_IN, Bucket, indexText, stock } from "../../../gate/__fixtures__/stocked.js";
import { verifyStocked } from "../../../gate/release-load.js";
import { WindowWorld } from "../../../install/__fixtures__/deploy-window.js";
import { type KubeObject, refOf } from "../../../install/kube/address.js";
import { consoleTargetPrefix } from "../../../model/console-target.js";
import { exitCodeForStopClass, STOP_CLASSES } from "../../../model/exit.js";
import { stockKey } from "../../../release/stock.js";
import { BootstrapEstate } from "../../../testing/__fixtures__/fake-estate.js";
import { memoryIo } from "../../__fixtures__/acts.js";
import { bootstrapEstate } from "../../__fixtures__/bootstrap-estate.js";
import { approveJourney } from "../../__fixtures__/eks-journey-approval.js";
import { prepareNetwork } from "../../__fixtures__/eks-journey-network.js";
import { dirWithImage, fakeEcr } from "../../__fixtures__/registry-image.js";
import { walkA03 } from "../../a03.js";
import {
  accessReceipts,
  createEksAccess,
  eksAccessSha256,
  localEksAccessManifest,
  seedIdentities,
} from "../../eks-access.js";
import { readApplierReservation } from "../../lambda-quota.js";
import type { StockInput } from "../../stock.js";
import { runA02 } from "../index.js";

/** The admin and installer ports model different roles. Carry the stacks and release objects created
 * by A02 and A03 to the real gate handler's AWS transport for the rest of this installation. */
export async function freshEksBootstrap(
  created: number,
  live?: {
    admin: Parameters<typeof createEksAccess>[3];
    verify: (manifest: string, receipts: ReturnType<typeof accessReceipts>) => Promise<void>;
  },
) {
  const base = headRelease();
  const files: Record<string, Uint8Array> = {};
  for (const name of Object.keys(base.m.files)) {
    if (base.contents.has(name)) continue;
    const path = `infra/cloudformation/${name}`;
    files[name] = name.endsWith(".yaml")
      ? existsSync(path)
        ? readFileSync(path)
        : Buffer.from("Resources: {}\n")
      : Buffer.from(name);
  }
  for (const name of [
    "wardensec-base.yaml",
    "wardensec-boundaries.yaml",
    "wardensec-base-deploy.yaml",
    "wardensec-release.yaml",
  ])
    files[name] = shippedTemplate(readFileSync(`infra/cloudformation/${name}`));
  files["acts.json"] = Buffer.from(JSON.stringify(buildCatalogue({ release: base.m.release })));
  const imageDir = dirWithImage();
  for (const name of ["image-index.json", "image-linux-amd64.oci.tar", "image-linux-arm64.oci.tar"]) {
    const bytes = imageDir.release.read(name);
    if (!bytes) throw new Error("Missing image fixture file");
    files[name] = bytes;
  }
  const rel = headRelease({
    minLauncher: 3,
    image: { ...base.m.image, ...imageDir.release.verified.text.image },
    gateZip: Buffer.from("fixture gate code"),
    files,
  });
  const distribution = new Bucket();
  stock(distribution, rel as Parameters<typeof stock>[1], [
    indexText({ serial: 1, releases: [rel as Parameters<typeof stock>[1]] }),
  ]);
  const verified = await verifyStocked(distribution, rel.sha, BUILT_IN, true);
  if (!verified.ok) throw new Error(verified.detail);
  const read = (name: string) => rel.contents.get(name) ?? null;
  const prefix = consoleTargetPrefix("aws", REGION, ACCOUNT, INSTALL);
  const network = live ? await prepareNetwork(rel.sha, created) : undefined;
  const manifest = localEksAccessManifest(
    { verified: verified.release, read },
    INSTALL,
    CLUSTER_VERSION,
    ACCOUNT,
    REGION,
    undefined,
    prefix,
    undefined,
    network ? [network.groups.NodeSecurityGroupId, network.groups.ConsoleSecurityGroupId] : undefined,
  );
  if (!manifest) throw new Error("fresh manifest unavailable");
  const arn = ENV.CLUSTER_ARN;
  const sha = eksAccessSha256(manifest);
  const receipts = accessReceipts("/journal", arn, sha, memoryIo());
  const cluster = new Map<string, KubeObject>();
  const key = (ref: ReturnType<typeof refOf>) => [ref.kind, ref.namespace, ref.name].join("/");
  const createdObjects = await createEksAccess(
    manifest,
    sha,
    receipts,
    live?.admin ?? {
      get: async (ref) => cluster.get(key(ref)) ?? null,
      createAccessObject: (object) => {
        const stored = {
          ...object,
          ...(object.kind === "ValidatingAdmissionPolicy"
            ? { status: { observedGeneration: 1, typeChecking: {} } }
            : {}),
          metadata: {
            generation: 1,
            ...(object.metadata as object),
            uid: `object-${cluster.size}`,
            resourceVersion: "1",
          },
        };
        cluster.set(key(refOf(object)), stored);
        return Promise.resolve(stored);
      },
    },
  );
  if (createdObjects || (!live && cluster.size !== parseAllDocuments(manifest).length))
    throw new Error(createdObjects ?? "incomplete bootstrap");
  await live?.verify(manifest, receipts);
  const pins = seedIdentities(manifest, receipts);
  if (!pins) throw new Error("missing creation receipts");
  const account = bootstrapEstate();
  account.home(REGION);
  if (account.stacks.size || account.objects.size) throw new Error("fixture must start empty");
  const admin = `arn:aws:iam::${ACCOUNT}:role/Admin`;
  const applierReservation = await readApplierReservation(account.aws);
  if (applierReservation === null) throw new Error("missing administrator quota for the approved plan");
  const sigs: StockInput["sigs"][number][] = [],
    roots: StockInput["roots"][number][] = [],
    indexes: StockInput["indexes"][number][] = [];
  const lines = await distribution.get(stockKey(rel.sha));
  if (!lines) throw new Error("missing signed release");
  for (const line of Buffer.from(lines).toString().trim().split("\n")) {
    const parts = line.split(" ");
    const bytes = await distribution.get(`sha256/${parts.at(-1)?.slice(7)}`);
    if (!bytes) throw new Error("missing release input");
    if (parts[0] === "sig")
      sigs.push({ file: parts[1] as StockInput["sigs"][number]["file"], kid: String(parts[2]), bytes });
    if (parts[0] === "root" || parts[0] === "index")
      (parts[0] === "root" ? roots : indexes).push({ serial: Number(parts[1]), bytes });
  }
  const dir = {
    release: { verified: verified.release, read },
    bytes: { text: rel.text, json: rel.json, sigs, roots, indexes },
  };
  const config = {
    release: verified.release,
    read,
    account: ACCOUNT,
    principalArn: admin,
    applierReservation,
    drawInstallId: () => INSTALL,
    base: {
      ConsoleHostname: "console.wardensec.example.com",
      SigningHostname: "sign.wardensec.example.com",
      SbomSourceAccount: ACCOUNT,
      ApprovedEksNetwork: JSON.stringify({
        vpcId: "vpc-0123456789abcdef0",
        securityGroupId: "sg-0123456789abcdef0",
        subnets: ["subnet-0aaaaaaaaaaaaaaa1", "subnet-0aaaaaaaaaaaaaaa2"],
        routes: ["rtb-0123456789abcdef0"],
      }),
      InstallerTrust: "iam-role",
      InstallerPrincipals: admin,
      NodeRoleArn: "",
    },
    gate: {
      ClusterName: "prod-eks",
      VpcId: "vpc-0123456789abcdef0",
      ClusterSecurityGroupId: "sg-0123456789abcdef0",
      PrivateSubnetIds: "subnet-0aaaaaaaaaaaaaaa1,subnet-0aaaaaaaaaaaaaaa2",
      S3PrefixListId: "pl-6ea54007",
      OwnerEmail: ENV.OWNER_EMAIL,
      BootstrapObjectUIDs: pins,
    },
  };
  const approval = network ? approveJourney(dir, config, network, sha, prefix) : undefined;
  const bootstrap = () =>
    runA02(
      {
        aws: account.aws,
        region: REGION,
        window: new WindowWorld(ACCOUNT).port(),
        confirm: async () => approval?.allows("A02") ?? true,
        sleep: () => Promise.resolve(),
      },
      config,
    );
  const takeBootstrap = async () => {
    const boot = await bootstrap();
    if (boot.state !== "done") throw new Error(JSON.stringify(boot));
    return boot.releaseBucket;
  };
  let bucket = "";
  if (approval) {
    const foundation = await approval.run(async (act) => {
      if (act.id !== "A02") throw new Error(`Unexpected foundation step ${act.id}`);
      bucket = await takeBootstrap();
      return { code: 0 };
    });
    if (foundation.result.state !== "resume" || foundation.result.after !== "A02")
      throw new Error(JSON.stringify(foundation));
  } else bucket = await takeBootstrap();
  const registry = fakeEcr();
  const stockRelease = () =>
    walkA03({
      aws: {
        call: (service, action, input, schema, opts) => {
          const fixture = service === "ecr" ? registry.aws : account.installer;
          return fixture.call(service, action, input, schema, opts);
        },
      },
      account: ACCOUNT,
      installId: INSTALL,
      bucket,
      dir,
      ask: async () => (!approval || approval.allows("A03") ? "A03" : ""),
      say: () => undefined,
    });
  const takeStock = async () => {
    const loaded = await stockRelease();
    if (!loaded?.ok) throw new Error(JSON.stringify(loaded));
  };
  if (approval) {
    let remaining = 60_000;
    const stocked = await approval.run(
      async (act) => {
        if (act.id !== "A03") throw new Error(`Unexpected stocking step ${act.id}`);
        await takeStock();
        remaining = 0;
        return { code: 0 };
      },
      () => remaining,
    );
    if (
      stocked.result.state !== "stopped" ||
      stocked.result.code !== exitCodeForStopClass(STOP_CLASSES.GO_SESSION_ENDED) ||
      !stocked.lines.some((line) => line.startsWith("GO_SESSION_ENDED:"))
    )
      throw new Error(JSON.stringify(stocked));
  } else await takeStock();
  const after = new BootstrapEstate(created, new HeadWorld(rel));
  const transport = after.world.transport;
  vi.spyOn(after.world, "transport").mockImplementation(async (req) => {
    if (req.host !== `api.ecr.${REGION}.amazonaws.com`) return transport(req);
    const operation = req.headers["x-amz-target"]?.split(".").at(-1);
    const handler = registry.handlers[`ecr:${operation}`];
    if (!handler) throw new Error("Unexpected gate ECR operation");
    const result = await handler(JSON.parse(req.body.toString()));
    return { status: 200, headers: {}, body: Buffer.from(JSON.stringify(result)) };
  });
  const installedBase = account.stacks.get("wardensec-base");
  if (!installedBase) throw new Error("Missing administrator base");
  const sbomKeyId = installedBase.outputs.SbomKeyArn?.split("/")[1];
  if (!sbomKeyId) throw new Error("Missing reserved key");
  after.world.keptKeys.set(sbomKeyId, {
    state: "Disabled",
    created: new Date(created).toISOString(),
    grants: 0,
    tags: { "wardensec:install": INSTALL },
  });
  const pool = installedBase.outputs.EdgeUserPoolId,
    client = installedBase.outputs.EdgeClientId;
  if (!pool || !client) throw new Error("Missing administrator sign-in identities");
  const resources = parseTemplate(readFileSync("infra/cloudformation/wardensec-base.yaml", "utf8")).Resources as Record<
    string,
    CfnObject
  >;
  const native = (id: string) =>
    normalise(resources[id]?.Properties as CfnObject, {
      refs: { ...installedBase.parameters, InstallId: INSTALL, UserPool: pool },
      pseudo: { "AWS::Region": REGION },
      getAtts: {},
      conditions: {},
    }) as Record<string, unknown>;
  const {
    MfaConfiguration,
    EnabledMfas,
    WebAuthnFactorConfiguration,
    WebAuthnUserVerification,
    UserPoolName,
    ...properties
  } = native("UserPool");
  const { GenerateSecret: _createOnly, ...clientProperties } = native("UserPoolClient");
  const observed = await account.aws.call(
    "cognito-idp",
    "DescribeUserPool",
    { UserPoolId: pool },
    z.object({
      UserPool: z.object({ DeletionProtection: z.literal("ACTIVE") }),
    }),
  );
  after.world.signInSettings = {
    pool: {
      ...properties,
      DeletionProtection: observed.UserPool.DeletionProtection,
      Id: pool,
      Arn: installedBase.outputs.EdgeUserPoolArn,
      Name: UserPoolName,
      MfaConfiguration,
    },
    client: { ...clientProperties, UserPoolId: pool, ClientId: client },
    mfa: {
      MfaConfiguration,
      SoftwareTokenMfaConfiguration: {
        Enabled: Array.isArray(EnabledMfas) && EnabledMfas.includes("SOFTWARE_TOKEN_MFA"),
      },
      WebAuthnConfiguration: {
        UserVerification: WebAuthnUserVerification,
        FactorConfiguration: WebAuthnFactorConfiguration,
      },
    },
  };
  for (const stack of ["base", "gate"] as const) {
    const entry = account.stacks.get(`wardensec-${stack}`);
    if (!entry) throw new Error("missing A02 stack");
    after.world.stack(
      stack,
      {
        ...Object.fromEntries([...templateParams(stack)].filter((pair): pair is [string, string] => pair[1] !== null)),
        ...entry.parameters,
      },
      entry.outputs,
      new Date(created).toISOString(),
    );
  }
  after.world.release.objects.splice(0);
  for (const [name, obj] of account.objects) after.world.putBytes(after.world.release, name, Buffer.from(obj.bytes));
  return { estate: after, prefix, manifest, approval };
}
