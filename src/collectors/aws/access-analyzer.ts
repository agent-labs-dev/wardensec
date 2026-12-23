import {
  type AccessAnalyzerClient,
  ListAnalyzersCommand,
  type ListAnalyzersCommandOutput,
  Status,
  Type,
} from "@aws-sdk/client-accessanalyzer";
import { ReceiptBuilder } from "../receipt.js";
import { absorb, paginate, rawPage } from "./paginate.js";
import type { PageSink, ScopeContext } from "./types.js";

const types: ReadonlySet<string> = new Set(Object.values(Type));
const statuses: ReadonlySet<string> = new Set(Object.values(Status));

export const ANALYZER_API = "accessanalyzer:ListAnalyzers";

export async function collectAccessAnalyzers(ctx: ScopeContext, client: AccessAnalyzerClient, sink: PageSink) {
  const receipt = new ReceiptBuilder("accessanalyzer", { account: ctx.account, region: ctx.region }, ctx.clock);
  const spec = {
    api: ANALYZER_API,
    bucket: `accessanalyzer/${ctx.account}/${ctx.region}`,
    request: {},
    maxPages: 32,
    send: (nextToken: string | undefined) => client.send(new ListAnalyzersCommand({ nextToken, maxResults: 100 })),
    nextToken: (out: ListAnalyzersCommandOutput) => out.nextToken,
    items: (out: ListAnalyzersCommandOutput) => out.analyzers?.length ?? 0,
    body: (out: ListAnalyzersCommandOutput) => ({
      active_external: (out.analyzers ?? []).filter(
        (analyzer) => analyzer.status === "ACTIVE" && (analyzer.type === "ACCOUNT" || analyzer.type === "ORGANIZATION"),
      ).length,
      external: (out.analyzers ?? []).filter((a) => a.type === "ACCOUNT" || a.type === "ORGANIZATION").length,
      unused: (out.analyzers ?? []).filter((a) => a.type?.endsWith("_UNUSED_ACCESS")).length,
      internal: (out.analyzers ?? []).filter((a) => a.type?.endsWith("_INTERNAL_ACCESS")).length,
      complete: !out.nextToken,
      classified: (out.analyzers ?? []).every(
        (analyzer) => types.has(analyzer.type ?? "") && statuses.has(analyzer.status ?? ""),
      ),
    }),
  } as const;
  const result = await paginate(ctx, receipt, spec, (page) => sink(rawPage("accessanalyzer", ctx, spec, page)));
  absorb(receipt, result, { primary: true, action: "access-analyzer:ListAnalyzers" });
  return receipt.finish();
}
