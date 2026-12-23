/** Run profiles as named in Runs and mail. */
export const SCAN_KIND_WORDS = Object.freeze({ full: "Full scan", change: "Change check" });

export const SIGNED_INVESTIGATION_CODE = "SIGNED_INVESTIGATIONS";
export const AI_CHECKS_UNAVAILABLE_CODE = "AI_CHECKS_NOT_AVAILABLE";

export const INSTALLED_AI_UNAVAILABLE =
  "Fixed rules run by default. Signed investigation lanes require the model choice rule. Check ledger rules on Install.";
export const INSTALLED_MODEL_CHOICE =
  "Fixed rules run by default. Approvers can choose a Bedrock model for each investigation lane in Settings → Agents. A signed choice gets one billed tool-response probe. Model findings are advisory.";
export const LEGACY_MODEL_PARAMETER =
  "Shared model grants are retired. Choose a Bedrock model for each lane in Settings → Agents after installation.";

export const INSTALLED_AI_GRANT_RECORDED = "An AI checks grant is recorded. It has no effect on this scanner.";

export const INSTALLED_AI_RECORD_STATUS = "Recorded in the ledger. No effect on this scanner.";

export const SIGNED_LANE_SPEND_UNAVAILABLE =
  "Signed limits apply to model calls. A total for model spend is unavailable. Fixed provider charges are billed separately";
