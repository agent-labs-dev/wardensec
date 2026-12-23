import { AUTHORITY_ROUTES } from "../authority/routes.js";
import { ASSURANCE_ROUTES } from "../pages/assurance.js";
import { GENESIS_ROUTES, GENESIS_WRITE_ROUTES } from "../pages/genesis.js";
import { HARDEN_ROUTES } from "../pages/harden.js";
import { INSTALL_ROUTES } from "../pages/install.js";
import { LEDGER_ROUTES } from "../pages/ledger.js";
import { LICENSE_ROUTES } from "../pages/license.js";
import { NEEDS_ROUTES } from "../pages/needs.js";
import { PENDING_ROUTES } from "../pages/pending.js";
import { PLAN_ROUTES } from "../pages/plan.js";
import { RECOVER_ROUTES } from "../pages/recover.js";
import { RUNBOOK_ROUTES } from "../pages/runbook.js";
import { SETTINGS_ROUTES } from "../pages/settings/index.js";
import { ADVISORY_ROUTES } from "../pages/vuln-advisory.js";
import { INVENTORY_ROUTES } from "../pages/vuln-inventory.js";
import { RESOURCE_ROUTES } from "../pages/vuln-resource.js";
import { VULN_ROUTES } from "../pages/vulns.js";
import type { Route } from "../types.js";
import { CASE_ROUTES } from "./cases.js";
import { CHAT_ROUTES } from "./chat.js";
import { DECIDE_ROUTES } from "./decide.js";
import { DEFEND_ROUTES } from "./defend.js";
import { PRACTICE_ROUTES } from "./defend-practice.js";
import { LIVE_ROUTES } from "./live.js";
import { NOW_ROUTES } from "./now.js";
import { PASSKEY_ROUTES } from "./passkeys.js";
import { FINDING_WRITE_ROUTES, READ_ROUTES } from "./read.js";
import { RULE_ROUTES } from "./rules.js";
import { notRecordedRoutes, SESSION_ROUTES } from "./session.js";

// The console's routes, one module per phase.
export const ROUTES: readonly Route[] = [
  ...GENESIS_WRITE_ROUTES,
  ...AUTHORITY_ROUTES,
  ...DECIDE_ROUTES,
  ...DEFEND_ROUTES,
  ...PRACTICE_ROUTES,
  ...PASSKEY_ROUTES,
  ...NOW_ROUTES,
  ...HARDEN_ROUTES,
  // the Vulnerabilities page and its long-tail downloads.
  ...VULN_ROUTES,
  // the advisory and resource pages, and "Where do we run...?" with the search that leads to them.
  ...ADVISORY_ROUTES,
  ...RESOURCE_ROUTES,
  ...INVENTORY_ROUTES,
  ...RUNBOOK_ROUTES,
  // /install, its Checks, and the redirects from /setup, /health, /release, /footprint and /uninstall.
  ...INSTALL_ROUTES,
  ...SETTINGS_ROUTES,
  // the rule wizard.
  ...RULE_ROUTES,
  ...READ_ROUTES,
  ...LIVE_ROUTES,
  ...CASE_ROUTES,
  ...PLAN_ROUTES,
  ...CHAT_ROUTES,
  ...LICENSE_ROUTES,
  ...ASSURANCE_ROUTES,
  ...NEEDS_ROUTES,
  ...PENDING_ROUTES,
  ...LEDGER_ROUTES,
  ...GENESIS_ROUTES,
  ...RECOVER_ROUTES,
  ...SESSION_ROUTES,
  ...notRecordedRoutes([
    ...GENESIS_WRITE_ROUTES,
    ...AUTHORITY_ROUTES,
    ...DECIDE_ROUTES,
    ...DEFEND_ROUTES,
    ...PRACTICE_ROUTES,
    ...PASSKEY_ROUTES,
    ...FINDING_WRITE_ROUTES,
    ...PLAN_ROUTES.filter((r) => r.method === "POST"),
    ...SESSION_ROUTES,
  ]),
];
