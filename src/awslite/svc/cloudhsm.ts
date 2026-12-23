import { jsonClient } from "../json.js";
import type { Page } from "../protocol.js";
import { list, opt, str, struct } from "../shape.js";
import { checkToken, type ServiceOptions, serviceEndpoint } from "./service.js";

// AWS CloudHSM v2 (JSON 1.1, target BaldrApiService, host cloudhsmv2.<region>, signed as `cloudhsm`): DescribeClusters,
// the one read of the cloudhsm collector (collectors/aws/cloudhsm.ts).

const TARGET = "BaldrApiService";
const WORD = /^[A-Za-z0-9_.:-]{1,128}$/;
const TOKEN = 2048;
const PAGE = 25;

export interface CloudHsmCluster {
  readonly clusterId: string | null;
  readonly state: string | null;
  readonly hsmType: string | null;
  readonly mode: string | null;
  readonly networkType: string | null;
  readonly sourceBackupId: string | null;
  readonly backupRetention: { readonly type: string | null; readonly value: string | null } | null;
  readonly hsmStates: readonly (string | null)[];
}

export interface CloudHsmClient {
  describeClusters(token: string | null): Promise<Page<CloudHsmCluster>>;
}

export function cloudHsmClient(opts: ServiceOptions): CloudHsmClient {
  const endpoint = serviceEndpoint("cloudhsmv2", opts);
  const client = jsonClient({
    endpoint: { ...endpoint, signingName: "cloudhsm" },
    credentials: opts.credentials,
    transport: opts.transport,
    now: opts.now,
    deadlineMs: opts.deadlineMs,
    version: "1.1",
    targetPrefix: TARGET,
  });
  return {
    async describeClusters(token) {
      const r = await client.call(
        "DescribeClusters",
        { MaxResults: PAGE, NextToken: checkToken(token, TOKEN) },
        struct({
          Clusters: opt(
            list(
              struct({
                ClusterId: opt(str({ pattern: WORD })),
                State: opt(str({ pattern: WORD })),
                HsmType: opt(str({ pattern: WORD })),
                Mode: opt(str({ pattern: WORD })),
                NetworkType: opt(str({ pattern: WORD })),
                SourceBackupId: opt(str({ pattern: WORD })),
                BackupRetentionPolicy: opt(
                  struct({ Type: opt(str({ pattern: WORD })), Value: opt(str({ pattern: WORD })) }),
                ),
                Hsms: opt(list(struct({ State: opt(str({ pattern: WORD })) }), { maxItems: 100 })),
              }),
              { maxItems: 100 },
            ),
          ),
          NextToken: opt(str({ maxLength: TOKEN })),
        }),
      );
      return {
        items: (r.value.Clusters ?? []).map((c) => ({
          clusterId: c.ClusterId,
          state: c.State,
          hsmType: c.HsmType,
          mode: c.Mode,
          networkType: c.NetworkType,
          sourceBackupId: c.SourceBackupId,
          backupRetention:
            c.BackupRetentionPolicy === null
              ? null
              : { type: c.BackupRetentionPolicy.Type, value: c.BackupRetentionPolicy.Value },
          hsmStates: (c.Hsms ?? []).map((h) => h.State),
        })),
        next: r.value.NextToken,
      };
    },
  };
}
