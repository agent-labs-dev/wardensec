import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { ClientFactory } from "../aws/clients.js";
import { albPolicyClient } from "../awslite/svc/alb-policy.js";
import { apiGatewayEndpointsClient } from "../awslite/svc/apigateway-endpoints.js";
import { appSyncClient } from "../awslite/svc/appsync.js";
import { cloudFrontInventoryClient } from "../awslite/svc/cloudfront-inventory.js";
import { classicElbClient } from "../awslite/svc/elb-classic.js";
import { stsClient } from "../awslite/svc/sts.js";
import { UsageError, WardenError } from "../model/errors.js";
import { ExitCode } from "../model/exit.js";
import { Region } from "../model/primitives.js";
import { ownStdout } from "../obs/stdio-guard.js";
import { renderPostQuantumReport } from "../render/post-quantum.js";
import { ulid } from "../run/lifecycle.js";
import { collectAlbPostQuantum } from "../run/pq-alb.js";
import { albPolicyReadsFrom, inventoryReadOptions } from "../run/pq-alb-reads.js";
import { addApiEndpointSurfaces, apiEndpointReadsFrom } from "../run/pq-api-endpoints.js";
import { addCloudFrontSurfaces, cloudFrontReadsFrom } from "../run/pq-cloudfront.js";
import { addLoadBalancerSurfaces, classicElbReadsFrom } from "../run/pq-load-balancers.js";
import { LOCAL_COMMANDS } from "./local-read.js";
import type { CommandHandler } from "./types.js";
import { POST_QUANTUM_WORDS } from "./words.js";

export const postQuantumCommand: CommandHandler = async (ctx) => {
  const { command } = ctx;
  if (command.name !== "post-quantum") throw new Error("Expected post-quantum command");
  if (ctx.localRead) {
    const { reader, binding } = ctx.localRead;
    if (binding.command !== command.name || command.regions.length !== 1 || command.regions[0] !== binding.scope.region)
      throw new UsageError(POST_QUANTUM_WORDS.usage);
    ctx.localRead.report(await LOCAL_COMMANDS[command.name](reader, binding));
    return { kind: "exit", code: 0 };
  }
  const exists = await lstat(command.out).then(
    () => true,
    (error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return false;
      throw error;
    },
  );
  if (exists) throw new UsageError(POST_QUANTUM_WORDS.outputExists);
  const region = Region.parse(command.regions[0]);
  const clients = new ClientFactory({ runId: ulid(Date.now()), env: ctx.env ?? process.env, log: ctx.log });
  const report = await (async () => {
    try {
      const binding = clients.lite({ region });
      try {
        await binding.ready();
      } catch (cause) {
        throw new WardenError("AWS_CREDENTIALS_MISSING", ExitCode.FAILED, POST_QUANTUM_WORDS.missingSession, { cause });
      }
      const options = (target: string) => ({
        ...binding.options(target),
        ...(target.startsWith("cn-") ? { dnsSuffix: "amazonaws.com.cn" } : {}),
      });
      const { account, date } = await stsClient(options(region)).getCallerIdentity();
      const inventory = (target: string) => inventoryReadOptions(options(target));
      const ready = () => binding.ready();
      const input = {
        account,
        timestamp: date.toISOString(),
        regions: command.regions,
        client: (target: string) => albPolicyReadsFrom(albPolicyClient(inventory(target)), ready),
      };
      const alb = await collectAlbPostQuantum(input);
      const nlb = await collectAlbPostQuantum({ ...input, kind: "network" });
      const loadBalancers = await addLoadBalancerSurfaces(alb, nlb, (target) =>
        classicElbReadsFrom(classicElbClient(inventory(target)), ready),
      );
      const cloudFront = await addCloudFrontSurfaces(
        loadBalancers,
        cloudFrontReadsFrom(cloudFrontInventoryClient(inventory(region)), ready),
      );
      return await addApiEndpointSurfaces(cloudFront, (target) =>
        apiEndpointReadsFrom(apiGatewayEndpointsClient(inventory(target)), appSyncClient(inventory(target)), ready),
      );
    } finally {
      clients.destroy();
    }
  })();
  const payload = command.json ? `${JSON.stringify(report, null, 2)}\n` : renderPostQuantumReport(report);
  const file = await open(
    command.out,
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
    0o600,
  );
  try {
    await file.writeFile(payload);
  } finally {
    await file.close();
  }
  (ctx.stdout ?? ownStdout)(`${POST_QUANTUM_WORDS.written}\n`);
  return { kind: "exit", code: 0 };
};
