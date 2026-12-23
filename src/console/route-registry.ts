export type RailKey = "now" | "posture" | "cases" | "defend" | "runs" | "settings";

export type NavKey =
  | RailKey
  | "needs"
  | "pending"
  | "harden"
  | "footprint"
  | "agents"
  | "overview"
  | "chat"
  | "findings"
  | "health"
  | "coverage"
  | "clusters"
  | "config"
  | "decisions"
  | "ledger"
  | "install"
  | "passkeys"
  | "rules"
  | "vulns"
  | "assurance"
  | "recover"
  | "genesis"
  | "keepers"
  | "runbooks"
  | "defend_orders"
  | "defend_listener_policy"
  | "defend_test"
  | "vulns_search"
  | "findings_csv";

export interface RouteMeta {
  readonly key: NavKey;
  readonly path: string;
  readonly name: string;
  readonly railOwner: RailKey;
  readonly shortcutKey?: string;
  readonly parentPath?: string;
  readonly inCommandMenu?: boolean;
  readonly backLabel?: string;
}

export const LISTENER_POLICY_ROUTE = {
  key: "defend_listener_policy",
  path: "/defend/listener-policy",
  name: "Change a listener TLS policy",
  railOwner: "defend",
  parentPath: "/defend",
} as const satisfies RouteMeta;

/**
 * Single registry of console page routes, canonical names, rail ownership, keyboard shortcuts, and way-back labels.
 * Page titles, breadcrumbs, rail active state, keyboard sheet, command menu, and error links read from this table.
 */
export const ROUTE_REGISTRY: readonly RouteMeta[] = Object.freeze([
  { key: "now", path: "/", name: "Home", railOwner: "now", shortcutKey: "h", inCommandMenu: true },
  {
    key: "needs",
    path: "/needs",
    name: "Needs you",
    railOwner: "now",
    shortcutKey: "n",
    parentPath: "/",
    inCommandMenu: true,
  },
  { key: "posture", path: "/posture", name: "Risks", railOwner: "posture", shortcutKey: "p", inCommandMenu: true },
  {
    key: "findings",
    path: "/findings",
    name: "Findings",
    railOwner: "posture",
    shortcutKey: "f",
    parentPath: "/posture",
    inCommandMenu: true,
  },
  {
    key: "vulns",
    path: "/vulnerabilities",
    name: "Vulnerabilities",
    railOwner: "posture",
    shortcutKey: "v",
    parentPath: "/posture",
    inCommandMenu: true,
  },
  {
    key: "overview",
    path: "/overview",
    name: "Overview",
    railOwner: "posture",
    shortcutKey: "o",
    parentPath: "/posture",
    inCommandMenu: true,
  },
  {
    key: "harden",
    path: "/harden",
    name: "Harden",
    railOwner: "posture",
    parentPath: "/posture",
    inCommandMenu: false,
  },
  { key: "cases", path: "/cases", name: "Cases", railOwner: "cases", shortcutKey: "c", inCommandMenu: true },
  { key: "chat", path: "/chat", name: "Chat", railOwner: "cases", parentPath: "/cases", inCommandMenu: false },
  { key: "defend", path: "/defend", name: "Defend", railOwner: "defend", shortcutKey: "d", inCommandMenu: true },
  {
    key: "defend_orders",
    path: "/defend/orders",
    name: "Standing orders",
    railOwner: "defend",
    parentPath: "/defend",
    inCommandMenu: false,
  },
  LISTENER_POLICY_ROUTE,
  { key: "runs", path: "/runs", name: "Runs", railOwner: "runs", shortcutKey: "r", inCommandMenu: true },
  {
    key: "ledger",
    path: "/ledger",
    name: "Ledger",
    railOwner: "runs",
    shortcutKey: "l",
    parentPath: "/runs",
    inCommandMenu: true,
    backLabel: "Back to the ledger",
  },
  {
    key: "pending",
    path: "/pending",
    name: "Pending",
    railOwner: "runs",
    parentPath: "/needs",
    inCommandMenu: true,
  },
  {
    key: "settings",
    path: "/settings",
    name: "Settings",
    railOwner: "settings",
    shortcutKey: "s",
    inCommandMenu: true,
  },
  {
    key: "install",
    path: "/install",
    name: "Install",
    railOwner: "settings",
    shortcutKey: "i",
    parentPath: "/settings",
    inCommandMenu: true,
  },
  {
    key: "rules",
    path: "/rules",
    name: "Rules",
    railOwner: "settings",
    parentPath: "/settings",
    inCommandMenu: true,
  },
  {
    key: "agents",
    path: "/agents",
    name: "Agents",
    railOwner: "settings",
    parentPath: "/settings",
    inCommandMenu: false,
  },
  {
    key: "passkeys",
    path: "/passkeys",
    name: "Passkeys",
    railOwner: "settings",
    parentPath: "/settings",
    inCommandMenu: false,
  },
  {
    key: "assurance",
    path: "/assurance",
    name: "How this install is set up",
    railOwner: "settings",
    parentPath: "/install",
    inCommandMenu: false,
  },
  {
    key: "footprint",
    path: "/footprint",
    name: "Footprint",
    railOwner: "settings",
    parentPath: "/install",
    inCommandMenu: false,
  },
  {
    key: "recover",
    path: "/recover",
    name: "Recover approval access",
    railOwner: "settings",
    parentPath: "/settings",
    inCommandMenu: false,
  },
  {
    key: "genesis",
    path: "/genesis",
    name: "Set up Warden",
    railOwner: "settings",
    parentPath: "/install",
    inCommandMenu: false,
    backLabel: "Back to your first signature",
  },
  {
    key: "keepers",
    path: "/keepers",
    name: "Approvers",
    railOwner: "settings",
    parentPath: "/settings",
    inCommandMenu: false,
  },
  {
    key: "runbooks",
    path: "/runbooks",
    name: "Runbooks",
    railOwner: "settings",
    parentPath: "/install",
    inCommandMenu: false,
  },
  {
    key: "defend_test",
    path: "/defend/test-run",
    name: "Practice run",
    railOwner: "defend",
    parentPath: "/defend",
    inCommandMenu: false,
  },
  {
    key: "vulns_search",
    path: "/vulnerabilities/search",
    name: "Vulnerability search",
    railOwner: "posture",
    parentPath: "/vulnerabilities",
    inCommandMenu: false,
  },
  {
    key: "findings_csv",
    path: "/findings.csv",
    name: "Findings CSV",
    railOwner: "posture",
    parentPath: "/findings",
    inCommandMenu: false,
  },
]);

const BY_KEY = new Map<NavKey, RouteMeta>(ROUTE_REGISTRY.map((r) => [r.key, r]));
const BY_PATH = new Map<string, RouteMeta>(ROUTE_REGISTRY.map((r) => [r.path, r]));

export function routeMetaByKey(key: NavKey): RouteMeta | undefined {
  return BY_KEY.get(key);
}

export function routeMetaByPath(path: string): RouteMeta | undefined {
  const bare = path.split(/[?#]/, 1)[0] ?? "/";
  return BY_PATH.get(bare);
}

const PREFIX_OWNERS: readonly (readonly [RegExp, NavKey])[] = [
  [/^\/f\//, "findings"],
  [/^\/c\//, "cases"],
  [/^\/runs(?:\/|$)/, "runs"],
  [/^\/rules(?:\/|$)/, "rules"],
  [/^\/settings(?:\/|$)/, "settings"],
  [/^\/install(?:\/|$)/, "install"],
  [/^\/vulnerabilities(?:\/|$)/, "vulns"],
  [/^\/defend\/orders(?:\/|$)/, "defend_orders"],
  [/^\/defend(?:\/|$)/, "defend"],
  [/^\/ledger(?:\/|$)/, "ledger"],
  [/^\/runbooks(?:\/|$)/, "runbooks"],
  [/^\/posture(?:\/|$)/, "posture"],
  [/^\/(?:genesis|onboarding)(?:\/|$)/, "genesis"],
  [/^\/passkeys(?:\/|$)/, "passkeys"],
  [/^\/keepers(?:\/|$)/, "keepers"],
  [/^\/needs(?:\/|$)/, "needs"],
  [/^\/pending(?:\/|$)/, "pending"],
  [/^\/harden(?:\/|$)/, "harden"],
  [/^\/agents(?:\/|$)/, "agents"],
  [/^\/chat(?:\/|$)/, "chat"],
  [/^\/assurance(?:\/|$)/, "assurance"],
  [/^\/recover(?:\/|$)/, "recover"],
  [/^\/footprint(?:\/|$)/, "footprint"],
  [/^\/overview(?:\/|$)/, "overview"],
  [/^\/findings(?:\/|$)/, "findings"],
  [/^\/cases(?:\/|$)/, "cases"],
];

/** Resolve any console path to its canonical NavKey so every page and error view lights a rail item. */
export function activeNavForPath(path: string): NavKey {
  const bare = path.split(/[?#]/, 1)[0] ?? "/";
  const exact = BY_PATH.get(bare);
  if (exact !== undefined) return exact.key;
  for (const [re, key] of PREFIX_OWNERS) {
    if (re.test(bare)) return key;
  }
  return "now";
}

export const REGISTRY_RAIL_OWNER: Readonly<Partial<Record<NavKey, RailKey>>> = Object.freeze({
  ...Object.fromEntries(ROUTE_REGISTRY.filter((r) => r.key !== r.railOwner).map((r) => [r.key, r.railOwner])),
  health: "settings",
  coverage: "settings",
  clusters: "settings",
  config: "settings",
  decisions: "runs",
});

/** Canonical way-back target and label for error and refusal pages, derived from ROUTE_REGISTRY. */
export function backTargetFor(href: string): { readonly href: string; readonly label: string } {
  const bare = href.split(/[?#]/, 1)[0] ?? "/";
  if (bare.startsWith("/f/") || /^\/findings\/[1-9A-HJ-NP-Za-km-z]{10}(?:\/|$)/.test(bare)) {
    return { href, label: "Back to the finding" };
  }
  if (bare.startsWith("/c/")) return { href, label: "Back to the case" };
  if (bare.startsWith("/onboarding")) return { href, label: "Back to setup" };
  if (bare.startsWith("/release")) return { href, label: "Back to Install" };
  const exact = BY_PATH.get(bare);
  if (exact !== undefined) {
    return { href, label: exact.backLabel ?? `Back to ${exact.name}` };
  }
  const key = activeNavForPath(bare);
  const meta = BY_KEY.get(key);
  if (meta !== undefined && bare !== "/") {
    return { href, label: meta.backLabel ?? `Back to ${meta.name}` };
  }
  return { href: "/", label: "Back to Home" };
}

/** Routes that have a `g <key>` keyboard shortcut, in display order. */
export const KEYBOARD_GO_ROUTES: readonly (RouteMeta & { readonly shortcutKey: string })[] = Object.freeze(
  ROUTE_REGISTRY.filter((r): r is RouteMeta & { readonly shortcutKey: string } => r.shortcutKey !== undefined),
);

/** Map of `g` shortcut key -> canonical path, shared by the keyboard listener and shortcut sheet. */
export const KEYBOARD_GO_MAP: Readonly<Record<string, string>> = Object.freeze(
  Object.fromEntries(KEYBOARD_GO_ROUTES.map((r) => [r.shortcutKey, r.path])),
);

/** Routes offered in the Cmd/Ctrl+K command menu, generated from the single route registry. */
export const COMMAND_MENU_ROUTES: readonly { readonly label: string; readonly href: string; readonly hint?: string }[] =
  Object.freeze(
    ROUTE_REGISTRY.filter((r) => r.inCommandMenu === true).map((r) => ({
      label: r.name,
      href: r.path,
      ...(r.shortcutKey === undefined ? {} : { hint: `g ${r.shortcutKey}` }),
    })),
  );

/** Rows displayed in the `?` keyboard shortcuts dialog, generated from KEYBOARD_GO_ROUTES. */
export const KEYBOARD_SHEET_ROWS: readonly (readonly [string, string])[] = Object.freeze([
  ["j / k", "move the cursor down and up the list"],
  ["Enter", "open the finding under the cursor"],
  ["→ / ←", "open and close the detail panel"],
  ["/", "focus the findings search"],
  [
    `g then ${KEYBOARD_GO_ROUTES.map((r) => r.shortcutKey).join(" / ")}`,
    `go to ${KEYBOARD_GO_ROUTES.map((r) => r.name).join(", ")}`,
  ],
  ["Cmd/Ctrl+K", "open the command menu"],
  ["Esc", "close the open dialog, command menu, or detail panel"],
  ["?", "open or close this keyboard sheet"],
]);

/** Plain trust statement closing the keyboard sheet, using the same words as the console review flow. */
export const KEYBOARD_TRUST_NOTE =
  "No shortcut records a decision. A decision is drafted on its page and signed with a passkey on the separate signer page.";
