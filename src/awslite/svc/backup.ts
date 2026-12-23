import { type Page, ProtocolInputError } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import { bool, list, opt, req, str, struct } from "../shape.js";
import { ARN, checkPattern, checkToken, clientOptions, type ServiceOptions } from "./service.js";

// AWS Backup (REST-JSON, host backup.<region>, signed as `backup`): the two reads of the resource-policy collector's
// backup vaults (collectors/aws/resource-policies.ts): which vaults exist and whether each is locked, and a vault's
// access policy text.

const VAULT_NAME = /^(?:[A-Za-z0-9_-]{2,50}|aws\/efs\/automatic-backup-vault)$/;
const PAGE_SIZE = "1000";
const TOKEN = 4096;
// A vault access policy is up to 20 KiB.
const MAX_POLICY = 20_480;

export interface BackupVault {
  readonly backupVaultName: string;
  readonly backupVaultArn: string;
  readonly locked: boolean | null;
}

export interface BackupClient {
  listBackupVaults(token: string | null): Promise<Page<BackupVault>>;
  // The vault's access policy text, or null when the answer carries none.
  getBackupVaultAccessPolicy(vaultName: string): Promise<string | null>;
}

export function backupClient(opts: ServiceOptions): BackupClient {
  const client = restJsonClient(clientOptions("backup", opts));
  return {
    async listBackupVaults(token) {
      const t = checkToken(token, TOKEN);
      const r = await client.call(
        "ListBackupVaults",
        {
          method: "GET",
          path: "/backup-vaults/",
          query:
            t === undefined
              ? [["maxResults", PAGE_SIZE]]
              : [
                  ["maxResults", PAGE_SIZE],
                  ["nextToken", t],
                ],
        },
        struct({
          BackupVaultList: opt(
            list(
              struct({
                BackupVaultName: req(str({ pattern: VAULT_NAME })),
                BackupVaultArn: req(str({ pattern: ARN })),
                Locked: opt(bool()),
              }),
              { maxItems: 1000 },
            ),
          ),
          NextToken: opt(str({ maxLength: TOKEN })),
        }),
        { maxResponseBytes: 4 * 1024 * 1024 },
      );
      return {
        items: (r.value.BackupVaultList ?? []).map((v) => ({
          backupVaultName: v.BackupVaultName,
          backupVaultArn: v.BackupVaultArn,
          locked: v.Locked,
        })),
        next: r.value.NextToken,
      };
    },

    async getBackupVaultAccessPolicy(vaultName) {
      if (typeof vaultName !== "string") throw new ProtocolInputError("vault name is malformed");
      const path = restPath("/backup-vaults/{BackupVaultName}/access-policy", {
        BackupVaultName: checkPattern(vaultName, VAULT_NAME, "vault name"),
      });
      const r = await client.call(
        "GetBackupVaultAccessPolicy",
        { method: "GET", path },
        struct({ Policy: opt(str({ maxLength: MAX_POLICY })) }),
        { maxResponseBytes: 256 * 1024 },
      );
      return r.value.Policy === null || r.value.Policy === "" ? null : r.value.Policy;
    },
  };
}
