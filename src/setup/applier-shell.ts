import { z } from "zod";

/** One page of DescribeChangeSet, as far as the proof reads it. */
export const ApplierShellChangeSet = z.object({
  ChangeSetId: z.string().optional(),
  ChangeSetName: z.string().optional(),
  StackId: z.string().optional(),
  Parameters: z
    .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
    .nullable()
    .optional(),
});
/** One page of ListChangeSets for one stack. */
export const ApplierShellChangeSets = z.object({
  Summaries: z.array(z.object({ ChangeSetId: z.string().optional(), StackId: z.string().optional() })).optional(),
});
type Page = z.infer<typeof ApplierShellChangeSet>;
type Listed = NonNullable<z.infer<typeof ApplierShellChangeSets>["Summaries"]>;

const APPLIER_CREATE = /^wd-applier-create-[0-9a-f]{32}$/;
const INSTALL = /^[a-z2-7]{8}$/;

/**
 * The install an empty REVIEW_IN_PROGRESS wardensec-applier belongs to, from every page of its change sets (`listed`)
 * and of each one (`described`, by id), as the door that runs the proof read them. CloudFormation keeps no parameter or
 * tag on such a record; A02's create change set, named for the release, carries the InstallId. Each change set must be
 * one of those and all must name one install, or this proves nothing (null).
 */
export function applierShellInstall(
  stackId: string,
  listed: Listed,
  described: ReadonlyMap<string, readonly Page[]>,
): string | null {
  const installs = new Set<string>();
  for (const summary of listed) {
    const pages = summary.ChangeSetId === undefined ? undefined : described.get(summary.ChangeSetId);
    if (summary.StackId !== stackId || pages === undefined || pages.length === 0) return null;
    for (const page of pages) {
      const named = (page.Parameters ?? []).filter(({ ParameterKey }) => ParameterKey === "InstallId");
      if (
        page.ChangeSetId !== summary.ChangeSetId ||
        page.StackId !== stackId ||
        !APPLIER_CREATE.test(page.ChangeSetName ?? "") ||
        named.length !== 1
      )
        return null;
      installs.add(named[0]?.ParameterValue ?? "");
    }
  }
  const [only = ""] = installs;
  return installs.size === 1 && INSTALL.test(only) ? only : null;
}
