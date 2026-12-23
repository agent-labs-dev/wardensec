import { collectPages, type PageBounds } from "../awslite/protocol.js";
import type { TaggingClient } from "../awslite/svc/tagging.js";

export async function installTagArns(tags: TaggingClient, install: string, bounds: PageBounds): Promise<string[]> {
  const arns = new Set<string>();
  // GetResources ANDs filters in one request. Each shipped tag needs its own complete listing.
  for (const key of ["wardensec:install-id", "wardensec:install"]) {
    const rows = await collectPages((t) => tags.getResources([{ key, values: [install] }], t), bounds);
    for (const { arn } of rows) arns.add(arn);
  }
  return [...arns];
}
