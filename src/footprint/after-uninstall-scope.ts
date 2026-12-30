import { stackSetOf } from "./expected.js";
import { type FootprintRow, type InstallInventory, isAwsPlace } from "./record.js";

// Where the after-uninstall search looks: this account, in the Regions the inventory names. Stacks other
// administrators own in other accounts are theirs to remove, so they are named as not searched, never counted as gone.

const HUB = "stack:wardensec-hub";
/** wardensec-org, the member StackSets' stacks and the member administrator's own: never this account's to delete. */
const THEIR_STACK = /^wardensec-(org|member(-[a-z0-9-]{1,64})?)$/;
const ACCOUNT = /^[0-9]{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;

/** Whether a row belongs to a stack another account's administrator removes. */
export function elsewhereOwned(r: Pick<FootprintRow, "origin" | "place">, account: string): boolean {
  if (!isAwsPlace(r.place) || r.place.account === account || !r.origin.startsWith("stack:")) return false;
  const name = r.origin.slice("stack:".length);
  return THEIR_STACK.test(stackSetOf(name) ?? name);
}

export interface SearchScope {
  readonly account: string;
  readonly regions: readonly string[];
  readonly elsewhere: readonly { readonly account: string; readonly region: string }[];
}

/** The search's scope from the inventory; null when the inventory names no hub to search from. */
export function searchScope(inv: InstallInventory): SearchScope | null {
  const hub = inv.rows.find((r) => r.origin === HUB && isAwsPlace(r.place))?.place;
  if (hub === undefined || !isAwsPlace(hub) || !ACCOUNT.test(hub.account) || !REGION.test(hub.region)) return null;
  const regions = new Set([hub.region]);
  const elsewhere = new Map<string, { account: string; region: string }>();
  for (const { place, origin } of [...inv.rows, ...inv.drift.unexpected]) {
    if (!isAwsPlace(place) || !ACCOUNT.test(place.account)) continue;
    const region = REGION.test(place.region) ? place.region : hub.region;
    if (place.account === hub.account) regions.add(region);
    else if (elsewhereOwned({ place, origin }, hub.account))
      elsewhere.set(`${place.account}/${region}`, { account: place.account, region });
  }
  return {
    account: hub.account,
    regions: [...regions].sort(),
    elsewhere: [...elsewhere.values()].sort((a, b) =>
      `${a.account}/${a.region}`.localeCompare(`${b.account}/${b.region}`),
    ),
  };
}

const SHOWN = 10;

/** What the count above it covers, and each place it does not, with the search to run there. */
export function searchScopeLines(inv: InstallInventory): string[] {
  const s = searchScope(inv);
  if (s === null) return ["The count covers only resources that carry this install's tag where the search looked."];
  return [
    `The count covers only resources that carry this install's tag in account ${s.account}, ${s.regions.length === 1 ? "Region" : "Regions"} ${s.regions.join(", ")}.`,
    ...(s.elsewhere.length === 0
      ? []
      : [
          "Not searched: accounts where another administrator removes Warden's stacks. After they do, search each one signed in to it:",
        ]),
    ...s.elsewhere
      .slice(0, SHOWN)
      .map(
        ({ account, region }) =>
          `  ${account}: aws resourcegroupstaggingapi get-resources --region ${region} --tag-filters Key=wardensec:install,Values=${inv.install_id}`,
      ),
    ...(s.elsewhere.length <= SHOWN ? [] : [`  Showing the first ${SHOWN} of ${s.elsewhere.length}.`]),
  ];
}
