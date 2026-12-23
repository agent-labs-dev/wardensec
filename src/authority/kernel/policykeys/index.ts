// The policy area index. One line per area: a design that adds rows adds them to its area file, and a new
// area is a new file and one line here. kernel/policykeys.ts assembles POLICY_KEY_TABLE from this.
//
// This file imports only sibling kernel files.

import { ASSETS_ROWS } from "./assets.js";
import { ASSURANCE_ROWS } from "./assurance.js";
import { DEFEND_ROWS } from "./defend.js";
import { DETECTION_ROWS } from "./detection.js";
import { EXPORT_ROWS } from "./export.js";
import { INTEL_ROWS } from "./intel.js";
import { NOTIFY_ROWS } from "./notify.js";
import { OBSERVE_ROWS } from "./observe.js";
import type { PolicyRowSpec } from "./row.js";
import { WATCH_ROWS } from "./watch.js";

export const POLICY_AREAS = Object.freeze({
  detection: DETECTION_ROWS,
  notify: NOTIFY_ROWS,
  intel: INTEL_ROWS,
  assets: ASSETS_ROWS,
  defend: DEFEND_ROWS,
  observe: OBSERVE_ROWS,
  export: EXPORT_ROWS,
  assurance: ASSURANCE_ROWS,
  watch: WATCH_ROWS,
} as const satisfies Readonly<Record<string, readonly PolicyRowSpec[]>>);

export type PolicyArea = keyof typeof POLICY_AREAS;
