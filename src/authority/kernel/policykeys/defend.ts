// The defend area. Defend's settings, orders and enablement are their own kinds (`defend.*`, kernel/kinds/), not
// policy rows; a Defend policy key has its row here.
//
// This file imports only sibling kernel files.

import type { PolicyRowSpec } from "./row.js";

export const DEFEND_ROWS: readonly PolicyRowSpec[] = [];
