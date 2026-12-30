import { displayCause } from "../read-context.js";
import { type FailureCopy, failureCopy } from "./failure-copy.js";

export type { FailureCopy } from "./failure-copy.js";
export type ReadCause = "denied" | "throttled" | "timed out" | "unreadable" | "missing" | "unavailable";
type FailureCause = ReadCause | "write refused" | "write denied" | "write conflict" | "incomplete";
export const recovery: Record<FailureCause, readonly [string, string]> = {
  denied: ["The console role lacks permission.", "Ask an administrator to check its read permissions."],
  throttled: ["The source throttled the request.", "Wait a minute before retrying."],
  "timed out": ["The read timed out.", "Retry when the source responds."],
  unreadable: ["The stored data failed validation.", "Check the record against the installed release."],
  missing: ["No matching record was found.", "Check whether its producer has completed."],
  unavailable: [
    failureCopy`The request failed without a specific reason.`,
    failureCopy`Retry after checking the console log.`,
  ],
  "write denied": ["The console role lacks permission.", "Ask an administrator to check its write permissions."],
  "write conflict": ["A request already exists at this key.", "Check the saved requests before submitting again."],
  "write refused": ["The request could not be written.", "Check the saved requests before submitting again."],
  incomplete: ["The result is incomplete.", "Retry after checking the source record."],
};

export const destinations = {
  renewal: "Open Findings to continue with the remaining exceptions.",
  closeStatus: "Check Parameters.",
  liveRecord: "Reload Cases.",
  software: "Reload Vulnerabilities.",
  ledgerSchedule: "Check the console role’s read access to the signed record.",
  cronSchedule: "Check scan-schedule read permissions for the console role.",
  requests: "Check access to the request records.",
  board: "Check Runs and retry.",
  parameterRead: "Check the console role’s CloudFormation access before retrying.",
  holds: "Check the active actions in Defend.",
  topics: "Check sns:GetTopicAttributes access on the console role.",
  nodes: "Check Kubernetes read access for the console.",
  notices: "Check the notification sender’s delivery records.",
  scanner: "Check the scanner log for the inventory request.",
  logGroup: "Check the log group on the trail in CloudTrail.",
  installGate: "Check the install window in Parameters to confirm setup access has ended.",
  deployment: "Check the stack events before relying on containment.",
  uninstall: "Check the uninstall report and retry.",
  agent: "Open the case record to review the evidence.",
  action: "Check the action request in the state bucket.",
  schedule: "Check the scan interval in Settings.",
  manifest: "Check the console role's read access to scan records.",
  runList: "Check the console role’s access to the run history.",
  channel: "Check the channel in Alerts.",
  ledgerLog: "Check the console log for the request for the signed record.",
  invitation: "Check the invitation in People.",
  sensor: "Check the network sensor setting in Settings.",
  regions: "Check access to the account’s Region list.",
  organization: "Check the account’s organization permissions.",
  cases: "Check the latest case record in the state bucket.",
  billing: "Check the billing data in the latest run.",
  license: "Check the license status in Install.",
  ledger: "Check the signed record in the authority bucket.",
  eventRecord: "Check the event read in Health.",
  advisory: "Check the scanner log for the advisory request.",
  accounts: "Check organization access on the management account.",
  inventory: "Check the resource inventory in Install.",
  address: "Check the confirmation address in Alerts.",
  stacks: "Check CloudFormation access to the named stacks.",
  alarm:
    "Check cloudwatch:DescribeAlarms access on the console role. If access is allowed, check for throttling in CloudWatch.",
  setup: "Check the setup record in Parameters.",
  regional: "Check regional forwarding in Health.",
  template: "Check the template against the installed release.",
  wait: "Check the recovery settings on the signing host.",
  inputs: "Check the input records in the latest run.",
  release: "Check the running release in Version.",
  policy: "Check the last signed policy.",
  locations: "Check the software inventory on the latest run.",
  signature: "Check the original signature in the signed record.",

  reader: "Check the live-event reader in Health.",
  event: "Check the event reader in Health.",
  sourceScan: "Check the source scan in Runs.",
  forwarding: "Check the regional forwarding stacks.",
  scope: "Check the signed scope in Settings.",
  coverage: "Check the run’s account and Region coverage.",
  readerStatus: "Retry the live-event reader in Health.",
  window:
    "Check the console role’s cloudformation:DescribeStacks permission on the install stack, then reload Parameters to verify setup access.",
};
export type ReadDestination = keyof typeof destinations;
// Only the observed outcome supplies the explanation. A source can give a
// more useful recovery, but never append a second one to the default.
function failureMessage(
  subject: string,
  cause: FailureCause,
  next?: ReadDestination,
  layout: "sentence" | "inline" = "sentence",
): FailureCopy {
  const [reason, action] = recovery[cause];
  const why = layout === "inline" ? reason.replace(/\.$/, " ·") : reason;
  return failureCopy`${subject} ${why} ${next === undefined || ((next === "ledgerSchedule" || next === "cronSchedule") && cause !== "denied") ? action : destinations[next]}`;
}

// The same source can appear on different pages. The outcome follows the
// request, including for words computed lazily in a page component.
function sourceFailure(source: keyof typeof DISPLAY_READ_WORDS, subject: string, next: ReadDestination) {
  return failureMessage(subject, displayCause(source) ?? "incomplete", next);
}

// Public renderers choose a named operation. Only this module composes
// the subject, observed cause and matching destination. A caller cannot
// supply a new explanation or redirect an unrelated failure.
export const readFailures = {
  runList: (cause: ReadCause, at: string, previous: string) =>
    failureMessage(
      `The run list read failed at ${at}. ${cause === "denied" ? "The source denied the read. " : ""}The scan status is unknown.${previous}`,
      cause,
    ),
  renewals: (cause: ReadCause, seq: number, done: number, total: number) =>
    failureMessage(
      `Recorded at position #${seq} (${done} of ${total} renewed). The newest state of the signed record is unconfirmed.`,
      cause,
      "renewal",
      "inline",
    ),
  chatVerification: (cause: ReadCause) => failureMessage("Chat could not verify the answer's sources.", cause, "agent"),
  missingRuns: (cause: ReadCause) =>
    failureMessage("Unrecorded runs could not be checked. The run list could not be read.", cause, "runList", "inline"),
  bootstrapClose: (cause: ReadCause) =>
    failureMessage(
      "Warden could not read that close's state on this page, so it does not guess.",
      cause,
      "closeStatus",
    ),
  caseStatus: () =>
    sourceFailure("live.snapshot", "The console could not read Warden's record of cases just now.", "liveRecord"),
  eventStatus: () => sourceFailure("laneHealth", "Live events could not be verified.", "reader"),
  matchedInventory: (part: string, since: string) =>
    sourceFailure(
      "vulns",
      `Warden could not read ${part} since ${since}, so this is not a clean result. Warden tries again each time you open or refresh a page.`,
      "software",
    ),

  readerDelay: (cause: FailureCause, subject: string | number) =>
    failureMessage(`${subject} unavailable.`, cause, "reader"),
  ledgerSchedule: (cause: FailureCause) =>
    failureMessage("unknown (the schedule of the signed record could not be read).", cause, "ledgerSchedule"),
  cronSchedule: (cause: FailureCause) =>
    failureMessage("unknown (the scan schedule could not be read).", cause, "cronSchedule"),
  unavailableSchedule: (cause: FailureCause) =>
    failureMessage("unknown (the schedule could not be read).", cause, "schedule"),
  interval: (cause: FailureCause) =>
    failureMessage("unknown (the scan interval could not be read).", cause, "schedule"),
  scheduleStart: (cause: FailureCause) =>
    failureMessage(
      "The console could not read the scan schedule, so it cannot say when the next scan starts.",
      cause,
      "schedule",
    ),
  scanStart: (cause: FailureCause) =>
    failureMessage(
      "This console could not read how often Warden scans, so it cannot say when the next scan starts.",
      cause,
      "schedule",
    ),
  ledgerHead: (cause: FailureCause) =>
    failureMessage("The newest of the run records could not be read.", cause, "ledgerLog"),
  scanManifest: (cause: FailureCause) => failureMessage("The run summary could not be read.", cause, "manifest"),
  scanListing: (cause: FailureCause) => failureMessage("The scan history could not be listed.", cause, "runList"),
  channel: (cause: FailureCause) =>
    failureMessage(
      "The console could not read the signed record, so it does not know whether that channel is in effect. Nothing was recorded.",
      cause,
      "channel",
    ),
  health: (cause: FailureCause, detail: string) => failureMessage(detail, cause),
  nextRun: (cause: FailureCause) =>
    failureMessage(
      "This console could not read how often Warden scans, so it cannot say when the next run is due.",
      cause,
      "schedule",
    ),
  topic: (name: string | number) => sourceFailure("installTopics", `${name} could not be read.`, "topics"),
  readerAt: (cause: FailureCause, at: string | number) => failureMessage(`Read failed at ${at}.`, cause, "event"),
  duringDefendRollout: (label: string) =>
    failureCopy`${label} read was refused. Retry as setup progresses. If the refusal continues, ask an administrator to check the console role's read permissions.`,
  named: (cause: FailureCause, label: string | number) => failureMessage(`${label} read failed.`, cause),
  badge: (
    cause: FailureCause,
    at: string | number,
    detail: string | number,
    label: string | number,
    next: ReadDestination | undefined,
  ) => failureMessage(`Read failed at ${at}${detail} (${label}).`, cause, next),
  scanCadence: (cause: FailureCause) => failureMessage("the schedule could not be read.", cause, "schedule"),
  chat: (cause: FailureCause) =>
    failureMessage("The console could not confirm the answer. Nothing was drafted.", cause, "agent"),
  organization: (cause: FailureCause) =>
    failureMessage("The account's organization role could not be read.", cause, "organization"),
  services: (cause: FailureCause) => failureMessage("Services not read.", cause, "coverage"),
  evidence: (cause: FailureCause) => failureMessage("The evidence could not be read.", cause, "sourceScan"),
  findingNote: (cause: FailureCause, detail: string) => failureMessage(detail, cause),
  findingSource: (cause: FailureCause, detail: string) => failureMessage(detail, cause, "sourceScan"),
  grouping: (cause: FailureCause) =>
    failureMessage("Not grouped by case: the console could not read the agent's cases just now.", cause, "cases"),
  billing: (cause: FailureCause) => failureMessage(" The bill could not be read in full.", cause, "billing", "inline"),
  ledger: (cause: FailureCause) =>
    failureMessage("The console could not read the signed record, so it cannot say what it holds.", cause),
  license: (cause: FailureCause) => failureMessage("License not read.", cause, "license"),
  ledgerPartial: (cause: FailureCause) =>
    failureMessage("The console could not read the whole signed record.", cause, "ledger"),
  needs: (cause: FailureCause) =>
    failureMessage(
      "The console could not read the signed record, so it cannot say what waits for you there.",
      cause,
      "ledgerLog",
    ),
  decision: (cause: FailureCause) =>
    failureMessage(
      "The console could not read this decision's own body, so it cannot offer its buttons here.",
      cause,
      "ledger",
    ),
  standDown: (cause: FailureCause) =>
    failureMessage(
      "The console could not read this stand-down's own body, so it cannot offer its button here.",
      cause,
      "ledger",
    ),
  manifest: (cause: FailureCause) => failureMessage("The run summary could not be read.", cause, "manifest"),
  uninstall: (cause: FailureCause) =>
    failureMessage("Every step ran, but the search for anything left could not be read.", cause, "uninstall"),
  listener: (cause: FailureCause) =>
    failureMessage(cause === "write refused" ? "" : "The request could not be written.", cause),
  defendWrite: (cause: FailureCause) =>
    failureMessage("This console cannot read the signed record, so nothing was written.", cause),
  stateChange: (cause: FailureCause) =>
    failureMessage("The state bucket could not be read. Nothing was changed.", cause),
  defendRead: (cause: FailureCause) => failureMessage("This console cannot read the signed record.", cause),
  actionReadback: (cause: FailureCause) =>
    failureMessage("The recorded action could not be read back. Nothing more was written.", cause, "action"),
  stateWrite: (cause: FailureCause) =>
    failureMessage("The state bucket could not be read. Nothing was written.", cause),
  stateRequest: (cause: FailureCause) =>
    failureMessage("The state read did not complete. Nothing was written.", cause, "action"),
  describeStacks: (cause: FailureCause, detail: string) => failureMessage(detail, cause, "parameterRead"),
  parameters: (cause: FailureCause) =>
    failureMessage("Parameter stacks read failed. Parameter changes stay paused.", cause, "parameterRead"),
  unconfirmedStacks: (
    cause: FailureCause,
    stacks: string | number,
    verb: string | number,
    consequence: string | number,
  ) =>
    failureMessage(
      `The install inventory was not read, so ${stacks} ${verb} not confirmed and ${consequence} paused.`,
      cause,
      "inventory",
    ),
  findings: (cause: FailureCause) =>
    failureMessage("The latest finding records could not be read.", cause, "sourceScan"),
  runRequests: (cause: FailureCause, reason: string | number) =>
    failureMessage(`Run requests could not be read (${reason}).`, cause, "requests"),
  ruleWrite: (cause: FailureCause) =>
    failureMessage("This console cannot read the signed record, so no rule can be written now.", cause),
  advisory: (cause: FailureCause) => failureMessage("Advisory list status could not be read.", cause, "advisory"),
  notices: () => sourceFailure("caseNotices", "Warden could not read its record of case alerts.", "notices"),
  caseNotices: () => sourceFailure("caseNotices", "Case alert records could not be read.", "notices"),
  noticeProof: (cause: FailureCause, count: string | number, verb: string | number, pronoun: string | number) =>
    failureMessage(`${count} ${verb} for the run record that proves ${pronoun}.`, cause, "sourceScan"),
  caseRecord: (cause: FailureCause) => failureMessage("The case record could not be read.", cause, "cases"),
  caseUpdate: (cause: FailureCause) =>
    failureMessage(
      "The case record could not be read to check for later changes. The guidance is from the scan.",
      cause,
      "cases",
    ),
  accounts: (cause: FailureCause) =>
    failureMessage(
      "The organization's list of accounts, so Warden does not know whether other accounts exist.",
      cause,
      "accounts",
      "inline",
    ),
  resources: (cause: FailureCause, places: string | number) =>
    failureMessage(
      `Warden could not list its own resources in ${places}, so it could not check them for changes there.`,
      cause,
      "inventory",
    ),
  address: (cause: FailureCause) =>
    failureMessage(
      "The verifier mails the four words to your confirmation address. Whether that address can receive them could not be read just now.",
      cause,
      "address",
    ),
  deployment: (cause: FailureCause, status: string | number, readAt: string | number, previous: string | number) =>
    failureMessage(`Status unread (${status} at ${readAt}${previous}).`, cause, "deployment"),
  changes: (cause: FailureCause) => failureMessage("Cannot read the signed record: changes wait.", cause, "ledgerLog"),
  name: () => failureCopy`This scan did not read the name.`,
  roles: (cause: FailureCause, stacks: string | number) =>
    failureMessage(`Roles could not be read in full from ${stacks}.`, cause, "stacks"),
  inventory: () => sourceFailure("footprint", "Inventory not read. The inventory read failed.", "scanner"),
  selfVulns: () => sourceFailure("selfVulns", "No advisory check result available for this release.", "advisory"),
  alarm: (cause: FailureCause, at: string | number) =>
    failureMessage(`CloudWatch alarms could not be read at ${at}.`, cause, "alarm"),
  alarmTable: () =>
    sourceFailure("installAlarms", "This console could not read the install's alarms from CloudWatch.", "alarm"),
  subscriptions: () => sourceFailure("installTopics", "The SNS subscription read failed.", "topics"),
  daemonSets: () =>
    sourceFailure("installDaemonSets", "The console could not read DaemonSet health on Warden’s nodes.", "nodes"),
  stacks: () =>
    sourceFailure("installStackObservation", "The install service’s CloudFormation read is unavailable.", "stacks"),
  writerUnavailable: (cause: FailureCause) =>
    failureMessage(
      "This console cannot read the signed record or reach the record writer, so nothing was drafted or recorded.",
      cause,
      "ledgerLog",
    ),
  invitation: (cause: FailureCause) =>
    failureMessage(
      "The console could not read the invitation this enrolment answers, so nothing was drafted.",
      cause,
      "invitation",
    ),
  sensor: (cause: FailureCause) =>
    failureMessage("The current network sensor could not be read for this change.", cause, "sensor"),
  regions: (cause: FailureCause) =>
    failureMessage("Warden could not read the enabled Regions for this change.", cause, "regions"),
  recordType: (cause: FailureCause) => failureMessage("Record type could not be read.", cause, "ledger"),
  liveStatus: (cause: FailureCause, title: string | number, at: string | number) =>
    failureMessage(`${title}: Read failed at ${at}.`, cause, "readerStatus"),
  homeReader: (cause: FailureCause, regions: string) =>
    failureMessage(`Could not read forwarding status in ${regions}.`, cause, "reader"),
  forwarding: (cause: FailureCause, regions: string | number) =>
    failureMessage(`Could not read forwarding status in ${regions}.`, cause, "forwarding"),
  scope: (cause: FailureCause) => failureMessage("The watched Region list is unconfirmed.", cause, "scope"),
  partialRegions: (cause: FailureCause, unread: string | number, total: string | number) =>
    failureMessage(
      `${unread} of ${total} Regions could not be read for event forwarding.`,
      cause,
      "regional",
      "inline",
    ),
  regionsUnread: (cause: FailureCause) =>
    failureMessage("Regional event forwarding could not be read.", cause, "regional", "inline"),
  board: () => sourceFailure("store.dashboard", "Could not load the latest findings.", "board"),
  order: (cause: FailureCause) =>
    failureMessage("This template could not be read, so it cannot be signed.", cause, "template"),
  passkeys: (cause: FailureCause) =>
    failureMessage(
      "The signed record could not be read just now, so the console does not know which passkeys you hold.",
      cause,
      "ledgerLog",
    ),
  recoveryWait: (cause: FailureCause) =>
    failureMessage("The recorded wait for a recovery claim could not be read.", cause, "wait"),
  drift: (cause: FailureCause, places: string | number) =>
    failureMessage(`Drift not checked in ${places} where Warden could not list its own resources.`, cause, "inventory"),
  lag: (cause: FailureCause, source: string | number, at: string | number, reason: string | number) =>
    failureMessage(`${source} read failed at ${at} (${reason}). Live alert delay is unknown.`, cause),
  preview: (cause: FailureCause, count: string | number, unit: string | number) =>
    failureMessage(`${count} ${unit} could not be read.`, cause, "coverage"),
  inputs: (cause: FailureCause, inputs: string | number) =>
    failureMessage(`Not evaluated. Unavailable inputs: ${inputs}.`, cause, "inputs"),
  unavailableInput: (cause: FailureCause) =>
    failureMessage("Not evaluated — required input unavailable.", cause, "inputs"),
  skippedChecks: (cause: FailureCause, count: string | number, total: string | number, unit: string | number) =>
    failureMessage(`${count} of ${total} ${unit} not run: required input unavailable.`, cause, "inputs"),
  unreadInputs: (cause: FailureCause) => failureMessage("Could not read anything this run.", cause, "inputs"),
  notEvaluated: (cause: FailureCause) =>
    failureMessage("Not evaluated: none of its checks ran — required input unavailable.", cause, "inputs"),
  unreadPlaces: (cause: FailureCause, count: string | number, total: string | number) =>
    failureMessage(`Could not read ${count} of ${total} places.`, cause, "inputs"),
  partialPlaces: (cause: FailureCause, count: string | number, total: string | number, part: string | number) =>
    failureMessage(
      `Could not read ${count} of ${total} places and read only in part in ${part} more.`,
      cause,
      "inputs",
    ),
  places: (cause: FailureCause, count: string | number, unit: string | number) =>
    failureMessage(`${count} ${unit} not read.`, cause, "inputs"),
  gridInput: (cause: FailureCause) => failureMessage("Input not read.", cause, "inputs"),
  release: (cause: FailureCause) => failureMessage("The run's release could not be read.", cause, "release", "inline"),
  runScope: (cause: FailureCause) => failureMessage("Watched scope could not be read.", cause, "policy"),
  regionAudit: () =>
    sourceFailure("regionalAudit", "The records of live-event forwarding by Region could not be read.", "regional"),
  changeReads: (cause: FailureCause, unread: string | number, tried: string | number) =>
    failureMessage(`${unread} of ${tried} reads did not complete.`, cause, "sourceScan"),
  runPolicy: (cause: FailureCause) =>
    failureMessage(
      "Whether this full scan used the scope approved at installation or the signed watching scope could not be read.",
      cause,
      "policy",
    ),
  signer: (cause: FailureCause) =>
    failureMessage("Signed value; signer and signing time unavailable.", cause, "signature"),
  licenseDetails: (cause: FailureCause) =>
    failureMessage("The console could not read the license this time. Warden keeps watching.", cause, "license"),
  holds: () => sourceFailure("defendHolds", "Defend did not confirm which actions are in effect.", "holds"),
  recon: (cause: FailureCause) =>
    failureMessage("The signed value could not be read, so none is shown.", cause, "policy"),
  accountScope: (cause: FailureCause, probe: string | number, scanner: string | number) =>
    failureMessage(
      `${probe} The signed scope could not be read, so this page cannot say which accounts or Regions scans (${scanner}) cover.`,
      cause,
      "policy",
    ),
  signedScope: (cause: FailureCause) => failureMessage("Signed scope unavailable.", cause, "policy"),
  accountCount: (cause: FailureCause, count: string | number, accounts: string | number, reached: string | number) =>
    failureMessage(
      `Warden watched ${count} ${accounts}: the ${reached} it could reach. The organization's list of accounts was not read, so others the signed scope covers may exist and are not watched yet.`,
      cause,
      "accounts",
      "inline",
    ),
  trail: () => sourceFailure("gateJournal", "The current trail log group is unconfirmed.", "logGroup"),
  window: (cause: FailureCause) => failureMessage("Install window state could not be read.", cause, "installGate"),
  deploymentState: () => sourceFailure("defendDeployment", "Defend deployment state could not be read.", "deployment"),
  locations: (cause: FailureCause, at: string | number) =>
    failureMessage(`The product's locations could not be loaded at ${at}.`, cause, "locations"),
  fetch: () => sourceFailure("advisoryStatus", "The fetch status read failed.", "advisory"),
  settings: (cause: FailureCause) => failureMessage("Cannot read the signed record: changes wait.", cause),
} as const satisfies Record<string, (...args: never[]) => FailureCopy>;

/** Every console display read's human label, registered once for display-reads, read-model, and tests. */
export const DISPLAY_READ_WORDS = Object.freeze({
  advisoryStatus: "Advisory fetch status",
  assurance: "Setup assurance",
  bootstrapCloseRefusal: "Bootstrap close refusal",
  caseNotices: "Case alert delivery",
  containTimelines: "Containment history",
  defendCreateFailure: "Defend creation failure",
  defendDeployment: "Defend deployment",
  deploymentEvidence: "Deployment evidence",
  estateChange: "Changes across accounts",
  footprint: "Install inventory",
  gateAdoption: "Release adoption",
  gateAdoptions: "Release adoption history",
  gateConfirm: "Confirmation history",
  gateDoors: "Sign-in readback",
  gateDrift: "Install parameter drift",
  gateJournal: "Install history",
  gateMemberFences: "Member containment readback",
  gateSteps: "Install steps",
  health: "Health result",
  healthDetail: "Health evaluation details",
  hubParameterStack: "Parameter stacks",
  installAlarms: "Install alarms",
  installDaemonSets: "Cluster daemon sets",
  installStackObservation: "Install stack status",
  installTopics: "Alert subscriptions",
  laneHealth: "Live event reader status",
  laneLastCycle: "Latest live event cycle",
  laneReceipts: "Live event receipts",
  license: "License status",
  observedDefend: "Defend readback",
  regionalAudit: "Regional forwarding audit",
  rulePacks: "Rule packs",
  rulePackUpdates: "Rule pack updates",
  selfVulns: "Scanner vulnerabilities",
  signInCallbacks: "Sign-in callback addresses",
  vulns: "Vulnerability report",
  vulnsState: "Vulnerability match",
  whoCanChange: "Install change permissions",
  "kube.activeJobs": "Running scans",
  "kube.cronJob": "Scan schedule",
  "live.snapshot": "Live case record",
  "live.version": "Live case version",
  "live.versionedSnapshot": "Live case record",
  "state.getDashboardAccountReads": "Account read summary",
  "state.getDashboardHistory": "Run history",
  "state.getDashboardReadManagement": "Read management summary",
  "state.getDied": "Stopped run record",
  "state.getEvidence": "Stored evidence record",
  "state.getFindings": "Stored finding details",
  "state.getLedgerHead": "Newest entry of the run record",
  "state.getManifest": "Stored scan receipt",
  "state.getPost": "Run delivery receipt",
  "state.getRuleSummary": "Stored rule results",
  "state.getRunFailure": "Saved run failure",
  "state.getRunRequest": "Manual scan request",
  "state.getRunRequestRecord": "Manual scan request status",
  "state.getRunStart": "Recorded scan start",
  "state.getSnapshot": "Stored scan snapshot",
  "state.getUnrecorded": "Unrecorded scan status",
  "state.listRecentRuns": "Recent run list",
  "state.listRunRequests": "Manual scan request list",
  "state.listRuns": "Run list",
  "state.listRunsPartial": "Run list",
  "state.listRunsSince": "Recent runs list",
  "state.recoverBoard": "Scan results",
  "store.dashboard": "Scan results",
  "store.earlierChangeBoards": "Earlier change check results",
  "store.enrolments": "Passkey enrolments",
  "store.hourly": "Change check history",
  "store.latestManifest": "Latest scan receipt",
  "store.operators": "Approver signing records",
  "store.runInput": "Saved run results",
  ledger: "Signed record",
  defendHolds: "Defend holds",
  quickLooks: "Quick-look records",
  "authority.lastUsed": "Passkey last-used record",
  "authority.paramsManifest": "Install parameter definitions",
  "authority.quietBasis": "Signed scope evidence",
  "authority.releaseTrust": "Release trust keys",
  "authority.stocked": "Available releases",
  "uninstall.defendLive": "Current Defend holds",
  "uninstall.independentTargets": "Independent retire targets",
  "uninstall.progress": "Uninstall progress",
  "vulnerability.advisory": "Advisory details",
  "vulnerability.products": "Software inventory",
  "vulnerability.resource": "Resource vulnerability details",
  "vulnerability.where": "Product locations",
});

export const LAST_SCAN_UNKNOWN = "Last scan unknown";

const whole = (shown: string): number => Number(shown.replaceAll(",", ""));

/** What a scan with no gap read, as a reader takes it: all of it, or how many parts are missing. */
export function readParts(made: string, tried: string): string {
  const missing = whole(tried) - whole(made);
  if (missing <= 0) return "Read completely";
  return `${missing.toLocaleString("en-US")} ${missing === 1 ? "part" : "parts"} could not be read (read failed). Check the run`;
}

// The missing parts in "414 of 415 reads", as a sentence; nothing when every planned read was made, since a scan can make
// them all and still have a gap in what it planned.
function missingParts(ratio: string): string {
  const m = /^([\d,]+) of ([\d,]+) reads$/.exec(ratio);
  return m === null || whole(m[1] ?? "") >= whole(m[2] ?? "") ? "" : `${readParts(m[1] ?? "", m[2] ?? "")}. `;
}

export const COVERAGE_FACT_WORDS = Object.freeze({
  reads: (made: string, tried: string): string => `${made} of ${tried} reads`,
  noReads: "0 reads",
  chipWithGaps: (ratio: string, gaps: number, firstGap: string | null): string =>
    `Coverage is incomplete. ${missingParts(ratio)}${firstGap === null ? "" : `First gap: ${firstGap}${gaps > 1 ? `, and ${gaps - 1} more` : ""}.`}`.trim(),
  chipMissedAccounts: (ratio: string, missed: string, total: number, reasons: string): string =>
    `Coverage: ${ratio} · ${missed} of ${total.toLocaleString("en-US")} ${total === 1 ? "account" : "accounts"} ${missed === "1" ? "was" : "were"} not read in this run${reasons === "" ? "" : ` — ${reasons}`}. Coverage is incomplete. Open Runs.`,
  chipPartly: (ratio: string): string => `Coverage is incomplete. ${missingParts(ratio)}`.trim(),
  unread: (cause: string) =>
    failureCopy`Coverage could not be read (${cause}). Coverage is incomplete. Check the run record.`,
});

export const LIVE_LAG_WORDS = Object.freeze({
  label: "Live alerts",
  targetMinutes: 5,
  late: (minutes: number, asOf: string): string =>
    `Live alerts: ${minutes} min late (as of ${asOf}; target under 5 min). Attacks happening now may be reported late.`,
  lateShort: (minutes: number, asOf: string): string => `Live alerts: ${minutes} min late (as of ${asOf})`,
  current: (asOf: string): string => `Live alerts: current (as of ${asOf}).`,
  stale: (asOf: string): string => `Live alerts: stream stale (as of ${asOf}).`,
  absent: "Live alerts: no recent event receipt.",
  failed: (source: string, asOf: string, cause: ReadCause): string => readFailures.lag(cause, source, asOf, cause),
  newestSame: (at: string): string => `Last AWS event ${at}`,
  newestForwarded: (at: string): string => `Last event forwarded ${at}`,
  newestProcessed: (at: string): string => `Last event processed ${at}`,
  newestSplit: (forwardedAt: string, processedAt: string): string =>
    `Last event forwarded ${forwardedAt} · last event processed ${processedAt}`,
});

export const CHANGE_CHECK_ROW_WORDS = Object.freeze({
  source: "Change check",
  addedAt: (source: string, at: string): string => `${source} · ${at}`,
  raisedAt: (from: string, to: string, at: string): string => `Raised from ${from} to ${to} at ${at}`,
  readFailedHeading: "Change check read failed",
});

export const EARLIER_BOARD_WORDS = Object.freeze({
  regionLabel: "Earlier scan results",
  summary: (at: string, open: number, bySeverity: string): string =>
    `As of ${at}: ${open.toLocaleString("en-US")} open ${open === 1 ? "finding" : "findings"} (${bySeverity}).`,
  bounded: (shown: number, total: number, at: string): string =>
    `Showing the worst ${shown.toLocaleString("en-US")} of ${total.toLocaleString("en-US")} open findings as of ${at}.`,
  columns: ["Severity", "Finding", "Where", "State"] as const,
});

// Short labels share a recovery paragraph in Help. A subject must be identified before
// that paragraph may stand in for a longer explanation inside a table cell.
const RECOVERIES: readonly [RegExp, string, string][] = [
  [
    /approver was removed/i,
    "cooldown",
    "This change did not pass the waiting period after an approver’s removal. Check the date in Settings before trying again.",
  ],
  [
    /alarm|cloudwatch/i,
    "alarms",
    "Alarm status is unconfirmed. Check cloudwatch:DescribeAlarms on the console role and reload Health.",
  ],
  [
    /cloudformation|stack|parameter/i,
    "stacks",
    "The stack read did not confirm the installation and its current status. Check the stack events and reload Parameters.",
  ],
  [
    /subscription|pager|sns|notice/i,
    "alerts",
    "The topic or delivery record did not establish who receives alerts. Check subscriptions in Alerts and retry.",
  ],
  [
    /ledger|signature|signed|approv/i,
    "ledger",
    "The signed record is unconfirmed. Check the console log for the request for the signed record before approving a change.",
  ],
  [
    /account read|organization(?:'|&#39;)s list of accounts|organization role|candidate accounts|watched scope|hub consent/i,
    "accounts",
    "Account scope is unconfirmed. Check the role and the account list in Coverage and reload.",
  ],
  [
    /case|earlier evidence|watch preview/i,
    "cases",
    "The case record did not supply the requested evidence. Check Cases and retry the read.",
  ],
  [
    /allowance|schedule|change checks?|quick.look|post record|manifest|marker|cluster|what it found|not watching|until it reads again|cannot tell its own health/i,
    "runs",
    "The run status is unconfirmed. Check the schedule and latest complete record in Runs.",
  ],
  [
    /plan|defend|actions?\b|contain records?|daily limit|recovery claim|template|its activity/i,
    "defend",
    "The response record did not confirm the current state. Check the signed decision and the latest action in Defend.",
  ],
  [
    /forwarding|live.events?|reader (?:cycle )?receipts|regional audit/i,
    "forwarding",
    "Live coverage is unconfirmed. Check the reader and regional receipts on Install.",
  ],
  [
    /signer|pending rule|rule sets?|network sensor|install journal|after setup|deploy|permission|perimeter|confirmation address/i,
    "settings",
    "The setting is unconfirmed. Check its signed value and latest readback in Settings.",
  ],
  [
    /rule summary|replay results|matches graded|required input|unavailable inputs|signal needed/i,
    "rules",
    "The check did not establish a result. Check the rule for missing evidence.",
  ],
  [
    /advisory|software|vulnerability|resource could not|inventory|comparison unavailable/i,
    "inventory",
    "The inventory did not establish the result. Check software coverage and the advisory list on the latest run.",
  ],
  [
    /state bucket|saved record|cited read|post record|delivery record|report could not/i,
    "record",
    "The saved record is unconfirmed. Check access to the saved run records and retry.",
  ],
  [
    /record questions|demo answer/i,
    "questions",
    "The record did not supply an answer. Open the case or run directly to check its evidence.",
  ],
  [
    /whether anything used|creator has done|identity is new|history is unavailable|sign-ins/i,
    "history",
    "The identity history is unconfirmed. Check the recorded activity and access in Settings.",
  ],
  [
    /scan|run|finding|inventory|coverage/i,
    "scans",
    "The scan did not supply a complete answer. Check the latest run for missing reads and reload this page.",
  ],
  [
    /agent|model|bedrock/i,
    "models",
    "Model availability is unconfirmed. Check model access and the most recent scan before relying on a summary.",
  ],
  [/AI spend/i, "costs", "The usage record is unconfirmed. Check the Agents record and reload."],
];

export function readAdvice(message: string): readonly [string, string] {
  for (const [pattern, source, reason] of RECOVERIES) if (pattern.test(message)) return [source, reason];
  return [
    "status",
    "The available evidence did not establish this status. Reload this page and check Health for a failed read if it persists.",
  ];
}
