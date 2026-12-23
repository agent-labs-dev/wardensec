import { ListParentsCommand, type OrganizationsClient, type Parent } from "@aws-sdk/client-organizations";
import { z } from "zod";
import type { AccountId } from "../../model/primitives.js";
import { fullyRead } from "../../model/receipt.js";
import type { ReceiptBuilder } from "../receipt.js";
import { absorb, paginate } from "./paginate.js";
import type { ScopeContext } from "./types.js";

const ParentsPage = z.looseObject({
  Parents: z.array(z.looseObject({ Id: z.string(), Type: z.enum(["ORGANIZATIONAL_UNIT", "ROOT"]) })),
  NextToken: z.string().optional(),
});

export interface OrgPath {
  inventoryComplete: boolean;
  units: string[];
  root?: string;
}

export async function orgPaths(
  accounts: readonly AccountId[],
  client: OrganizationsClient,
  ctx: ScopeContext,
  receipt: ReceiptBuilder,
): Promise<Map<AccountId, OrgPath>> {
  const inventoryComplete = fullyRead(receipt.finish());
  const result = new Map<AccountId, OrgPath>(accounts.map((account) => [account, { units: [], inventoryComplete }]));
  const cache = new Map<string, Parent | undefined>();
  const api = "organizations:ListParents";
  for (const [account, path] of result) {
    let child: string = account;
    for (;;) {
      if (!cache.has(child)) {
        const parents: Parent[] = [];
        const outcome = await paginate(
          ctx,
          receipt,
          {
            api,
            bucket: `organizations/${ctx.account}`,
            request: {},
            send: async (NextToken) =>
              ParentsPage.parse(await client.send(new ListParentsCommand({ ChildId: child, NextToken }))),
            rejectRepeatedTokens: true,
            nextToken: (page) => page.NextToken,
            items: (page) => page.Parents?.length ?? 0,
          },
          ({ out }) => {
            parents.push(...(out.Parents ?? []));
          },
        );
        absorb(receipt, outcome, { action: api });
        if (!outcome.exhausted) return result;
        cache.set(child, parents.length === 1 ? parents[0] : undefined);
      }
      const parent = cache.get(child);
      if (!parent?.Id) break;
      if (parent.Type === "ROOT") {
        if (/^r-[0-9a-z]{4,32}$/.test(parent.Id)) path.root = parent.Id;
        break;
      }
      if (parent.Type !== "ORGANIZATIONAL_UNIT" || !/^ou-[0-9a-z]{4,32}-[0-9a-z]{8,32}$/.test(parent.Id)) break;
      if (path.units.includes(parent.Id)) {
        path.units = [];
        break;
      }
      path.units.push(parent.Id);
      child = parent.Id;
    }
  }
  return result;
}
