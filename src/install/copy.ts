import { KUBERNETES_FALLBACK } from "../launch/network.js";
import { INSTALLED_MODEL_CHOICE } from "../model/scanner-words.js";
import { ROOT_TRUST_HINT, releaseCommand } from "../release/command.js";
import type { BundleRemedy } from "./bundle.js";
import type { CheckStatus, RowId } from "./checks/types.js";

// Every word the setup page says, as functions of the values they name.

// ---- formatting ----

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const pad = (n: number) => String(n).padStart(2, "0");

export function utcTime(d: Date): string {
  return `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())} UTC`;
}

export function utcDay(d: Date): string {
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]}`;
}

export function utcDayTime(d: Date): string {
  return `${utcDay(d)} ${utcTime(d)}`;
}

export function utcDate(d: Date): string {
  return `${utcDay(d)} ${d.getUTCFullYear()}`;
}

// Abbreviated as the plan's sentences do ("7abc...").
export function abbreviate(value: string, chars = 4): string {
  return `${value.slice(0, chars)}...`;
}

// As the plan abbreviates it ("ns-3...").
export function firstLabel(host: string): string {
  return `${host.split(".")[0] ?? host}...`;
}

export function durationWords(ms: number): string {
  const minutes = Math.max(0, Math.round(ms / 60_000));
  const h = Math.floor(minutes / 60);
  const m = minutes % 60;
  return h > 0 ? `${h} h ${m} min` : `${m} min`;
}

export function plural(n: number, one: string, many: string): string {
  return `${n} ${n === 1 ? one : many}`;
}

// ---- rows ----

export interface RowCopy {
  title: string;
  purpose: string;
  // How "Could not check <thing>" names the row.
  thing: string;
}

export const ROWS: Readonly<Record<RowId, RowCopy>> = {
  R1: {
    title: "Your address is live",
    purpose: "Proves the internet reaches Warden's console endpoint exactly as designed: sign-in first, nothing else.",
    thing: "your address",
  },
  R3: {
    title: "What Warden may read, write, dial and receive",
    purpose:
      "Shows everything this release may do, so every widening is visible before it is approved. These lines are the release's declaration of itself; Warden read none of them from your environment.",
    thing: "what Warden may do",
  },
  R4: {
    title: "Operator roles",
    purpose: "The four human and CI roles the hub names.",
    thing: "the operator roles",
  },
  R5: {
    title: "Private network endpoints",
    purpose: "Keeps the scanner's AWS calls inside the VPC.",
    thing: "the network endpoints",
  },
  R6: {
    title: "The hub",
    purpose:
      "Warden's bucket, ledger, secrets, roles and watchers, the console's role, and hub-global in the global region.",
    thing: "the hub",
  },
  R7: {
    title: "Accounts to read",
    purpose: "A read-only watched account role in every account Warden watches.",
    thing: "the accounts to read",
  },
  R8: {
    title: "Organization policies",
    purpose:
      "The organization policies, the install policy and Wardensec-NoData protect Warden's roles and data in every account.",
    thing: "the organization policies",
  },
  R9: {
    title: "Cluster readiness",
    purpose:
      "The cluster can run Warden safely, and its load balancer controller cannot edit Warden's console endpoint.",
    thing: "the cluster",
  },
  R10: {
    title: "Slack and AI checks",
    // Optional, said here too: console-only is a supported end state, so skipping this row leaves nothing unfinished.
    purpose:
      "Optional. Slack is a channel an approver may add in the console by a signed change; the console reads every run either way.",
    thing: "Slack",
  },
  R11: {
    title: "Connect and deploy",
    purpose:
      "Renders Warden's Kubernetes files from the console endpoint stack and gets the console and signer serving.",
    thing: "the deploy",
  },
  R12: {
    title: "People and passkeys",
    purpose: "An operator who can sign decisions, with a passkey in git. More people are optional.",
    thing: "people and passkeys",
  },
  R13: {
    title: "First scan and digest",
    purpose: "Proves the installed system end to end.",
    thing: "the first run",
  },
};

export const STATUS_LABELS: Readonly<Record<CheckStatus, string>> = {
  done: "Done",
  waiting: "Waiting",
  needs_you: "Needs you",
  problem: "Problem",
  not_needed: "Not needed",
  waived: "Waived",
  unavailable: "Unavailable",
};

export const FIX_LABELS: Readonly<Record<CheckStatus, string>> = {
  done: "Optional:",
  waiting: "Meanwhile:",
  needs_you: "Do:",
  problem: "Fix:",
  not_needed: "Note:",
  waived: "Accepted:",
  unavailable: "Note:",
};

// Headings exactly as the install guide writes them; anchors are GitHub's slugs (copy.test.ts holds both).
export const INSTALL_SECTIONS = {
  hubAccount: "Step 3 — Choose the hub account, and enable the organization policy types",
  cluster: "Step 5 — Cluster prerequisites",
  roles: "Step 6 — The operator roles",
  endpoints: "Step 8 — VPC endpoints: create or reuse",
  hub: "Step 9 — The hub stack",
  spokes: "Step 11 — The spoke StackSet",
  org: "Step 12 — The organization SCP, RCP and delegation",
  values: "Step 15 — Fill the values file and render",
  deploy: "Step 17 — Deploy the manifests",
} as const;

export function installStep(heading: string): string {
  return `INSTALL ${heading.split(" — ")[0] ?? heading}`;
}

// ---- the page ----

export const PAGE = {
  title: "Warden setup",
  header: (consoleHostname: string, account: string, done: number, total: number) =>
    `Warden setup · ${consoleHostname} · account ${account} · ${done} of ${total} done`,
  // Not "everything below is read live": R3 renders this release's declaration, read from no account.
  signedIn: (email: string, region: string) =>
    `Signed in as ${email}. Every row below is read live from ${region}, except where a row says a line is this release's own declaration.`,
  refreshing: (seconds: number) =>
    seconds < 60
      ? `Rows marked Waiting are checked again every ${seconds} seconds.`
      : `Rows marked Waiting are checked again every ${durationWords(seconds * 1000)}. A row that is close to an answer asks for a shorter interval.`,
  checkedAt: (d: Date) => `Checked ${utcTime(d)}`,
  needsFirst: (titles: readonly string[]) => `Needs first: ${titles.join("; ")}.`,
  openDays: (days: number) =>
    `Setup has been open ${plural(days, "day", "days")}. It closes when you finish, and after 14 days this page shows only Finish.`,
  linkRefused: "The link for this step was withheld: its address is not one this page may send you to.",
  noEstate: (onlyFinish: boolean) =>
    onlyFinish
      ? "Your clusters, the monthly bill and anything half-done are not shown while this page shows only Finish. Nothing about them has changed; they were not read."
      : "Your clusters, the monthly bill and anything half-done could not be assembled this time, so they are not shown. That is a failure to read them, not a finding about them. Reload to try again.",
} as const;

// ---- the estate screen ----

// installer-v3 screen 1.

export function money(cents: number): string {
  return `$${(cents / 100).toFixed(2)}`;
}

export const ESTATE = {
  heading: "What Warden found in your environment",
  intro: (account: string, region: string) =>
    `Read just now from account ${account} in ${region}, with the only credential Warden has here: a role that can describe things and read nothing. Nothing on this screen was created, changed or deleted, and nothing on it is remembered — reload and it is read again.`,

  clustersHeading: "Your clusters",
  clustersCount: (n: number, region: string) => `${plural(n, "cluster", "clusters")} in ${region}`,
  clusterHome: "Warden runs inside this cluster",
  clusterWatched: "discovered through AWS · no in-cluster reader",
  clustersHomeMissing: (name: string, region: string) =>
    `This install names the cluster ${name}, and ${name} was not among the clusters in ${region}. Either it is in another region or the name is wrong; the cluster rows below will say the same thing.`,
  clustersInsideChecks: (n: number, checks: readonly string[]) =>
    `For the ${plural(n, "cluster", "clusters")} watched from AWS only, these checks do not run: ${checks.join("; ")}.`,
  clustersCoverage: (regions: readonly string[], account: string) =>
    `Warden looked in ${regions.join(", ")}, in account ${account}, and nowhere else. The setup page holds no credential in any other region or account, so a cluster outside them is not counted here and is not claimed to be absent.`,
  clustersOtherAccounts: (n: number) =>
    n === 0
      ? "Your organization has no other accounts, so there is nothing else to look in."
      : `Your organization has ${plural(n, "other account", "other accounts")}. None of them was read: the setup page cannot assume a role anywhere. They are counted once the watched account roles exist.`,

  costHeading: "Usage charges in this account",
  costPlan:
    "The setup plan shows the fixed monthly price for your installation. After the first full scan, Install › Footprint prices the resources found.",
  costMeasured: "measured here",
  costFromTemplates: "counted from this release's templates",
  costNoFigure: "no figure",
  costArithmetic: (unitCents: number, count: number, unit: string) => `${money(unitCents)} ${unit} × ${count}`,
  costTotal: (cents: number) => `${money(cents)} a month, for the lines above that carry a figure`,
  costOmitted: (n: number) =>
    n === 0
      ? "Every line above carries a figure."
      : `${plural(n, "line", "lines")} above ${n === 1 ? "carries" : "carry"} no figure and ${n === 1 ? "is" : "are"} not in that total. Each says why. A total that quietly dropped them would be the most useful-looking lie on this page.`,
  costUnreadable: (failures: readonly { what: string; code: string }[]) =>
    `Warden could not read ${failures.map((f) => `${f.what} (${f.code})`).join(", ")}. Those lines carry no figure.`,
  // Name the read, name the code, claim nothing.
  couldNotRead: (failures: readonly { what: string; code: string }[]) =>
    `Warden could not read ${failures.map((f) => `${f.what} (${f.code})`).join(", ")}, so it is not shown and it is not assumed to be absent.`,

  authorityHeading: "Who you will need",
  authorityCount: (counts: { total: number; yours: number; notYours: number }) => {
    const unknown = counts.total - counts.yours - counts.notYours;
    const found =
      counts.notYours > 0
        ? `at least ${counts.notYours} of them ${counts.notYours === 1 ? "is" : "are"} not yours`
        : unknown === 0
          ? "every one of them is yours"
          : `none of them is known to be not yours, and for ${unknown} of them Warden cannot tell from here`;
    return `${counts.total} authorities, and ${found}. They are named now rather than discovered at hour six.`;
  },
  authorityYours: "this one is yours",
  authorityNotYours: "not yours",
  authorityUnknown: "Warden cannot tell from here",
  authorityFor: (rows: readonly string[]) => `needed by ${rows.join(", ")}`,

  residueHeading: "Already half-done",
  residueNone:
    "Nothing Warden can see is half-done: none of the stacks it knows by name is in a failed state, and no VPC service has two endpoints where it should have one.",
  residueState: (state: string) => `is ${state}. This name cannot be reused until it is deleted.`,
  residueLeaves: (leaves: readonly string[]) =>
    leaves.length === 0
      ? "Deleting it leaves nothing behind."
      : `Deleting it leaves behind: ${leaves.join("; ")}. Those keep billing.`,
  // Read, not assumed: only Interface endpoints, Warden's services, State "available", so "billed" was checked.
  residueDuplicate: (keeps: string) =>
    `The available ones are all billed, and nothing will ever notice. The command keeps ${keeps}, the oldest of them, and deletes the rest. Warden cannot see what else in your environment is pinned to one of these ids: check before you run it.`,
  residueNotDuplicate:
    "There is no command here: these are not two available interface endpoints Warden installed. More than one endpoint for one service is often normal — a gateway endpoint is one per route-table group — and one that is failed or pending is not a second billed copy. Which of these you want is a question about your VPC.",
  residueWardenWillNot:
    "Warden will not run these commands. It holds no credential that can delete anything in your account, and it is not going to be given one.",
  residueLooked: (names: readonly string[]) =>
    `Warden described these stacks by name: ${names.join(", ")}. It cannot list every stack in your account — its role is scoped to stack/wardensec*/* on purpose — so residue under another name is not visible here. This command finds it:`,

  signInHeading: "The first sign-in, and what it trusts",
  signInWhere: (account: string) =>
    `Your one-time sign-in code is in Secrets Manager, and reading it needs an AWS session in account ${account} presenting MFA. That is one step more than it looks like it should be. It was kept on purpose, and here is the whole reasoning so you can disagree with it.`,
  signInTrusts:
    "What that step trusts: an AWS principal of this account, with MFA. Not an inbox, not a link, not a browser session, and not this page — the setup page is denied secretsmanager:GetSecretValue outright and could not read your code if it were asked to.",
  signInRefusedOutput:
    "A stack Output would be the shortest route. CloudFormation Outputs are plain text: anyone who can call DescribeStacks on this account would read the code, without MFA, for as long as the stack exists.",
  signInRefusedEmail:
    "An e-mail from Cognito would be shorter. Warden cannot confirm that the message arrived, and a code nobody received is an install that stops with nothing to read.",
  signInRefusedParameter:
    "A password you type at launch would be shortest of all. AWS's own guidance is not to pass a secret as a stack parameter, and NoEcho does not promise the value is hidden everywhere it travels.",
  signInWatched: (stack: string) =>
    `So it stays where it is, and Warden watches it instead: every read of that secret raises an alert from ${stack}, and the row named "Your sign-in" below names who read it and when — including anyone who read it before you did.`,
  signInFallback: (stack: string) =>
    `If the code is lost or has expired: run \`warden door reissue <e-mail>\` with the address ${stack} was made for, which resends the first operator's temporary password. A second person is invited from the console once you are set up.`,
} as const;

export function linkLabel(url: string, consoleHostname: string): string {
  const host = new URL(url).hostname;
  if (host === consoleHostname) return "Open in Warden";
  if (host === "signin.aws.amazon.com") return "Switch role in AWS";
  if (host.endsWith("console.aws.amazon.com")) return "Open in AWS";
  if (host === "github.com") return "Open on GitHub";
  return "Open the sign-in page";
}

export const RESPONSES = {
  unauthenticated:
    "Your sign-in could not be confirmed, so this page shows nothing. Open the console address again to sign in.",
  listedHeaders:
    "The load balancer sends this page's headers as lists, so the sign-in could not be read. Turn off lambda.multi_value_headers.enabled on the install target group.",
  keysUnavailable: "The load balancer's sign-in keys could not be fetched just now. Reload in a minute.",
  notListed: (stack: string) =>
    `You are signed in, but not as someone this setup page admits. Ask whoever launched ${stack} to add your e-mail to SetupOperators.`,
  notFound: "There is no such setup page. The checklist is at /install.",
  methodNotAllowed: "The setup page only answers GET. It never accepts a form.",
  misconfigured: (names: readonly string[]) =>
    `The setup page cannot start: ${names.join(", ")} ${names.length === 1 ? "is" : "are"} missing or malformed. Update the console endpoint stack to this release's template.`,
  stackMissing: (stack: string) =>
    `The console endpoint stack ${stack} was not found, so there is nothing to check. Launch it again from wardensec-address's Continue link.`,
  stackUnreadable: (stack: string, service: string, action: string, code: string) =>
    `Could not read the console endpoint stack ${stack}: ${service}:${action} answered ${code}. Reload in a minute; if it keeps failing, update the stack to this release's template.`,
  failed:
    "The setup page stopped while building this answer. Reload; if it keeps failing, the responder's log names the step.",
} as const;

// ---- any row ----

export const CHECK = {
  unavailableOnEcs: (row: string) => `The ${row} check is not available on ECS.`,
  // A number, not "5": the responder and the setup CLI get different deadlines.
  timedOut: (thing: string, seconds: number) => `Could not check ${thing} in ${seconds} s; reload.`,
  timedOutFix: "The check timed out. Reload this page; the other rows are unaffected.",
  denied: (thing: string, service: string, action: string, code: string) =>
    `Could not check ${thing}: this page's role may not call ${service}:${action} (${code}).`,
  deniedFix: (role: string, service: string, action: string) =>
    `Allow ${service}:${action} for ${role}. Updating the console endpoint stack to this release's template restores the role's read list.`,
  failed: (thing: string, service: string, action: string, code: string) =>
    `Could not check ${thing}: ${service}:${action} answered ${code}.`,
  failedFix:
    "Reload this page. If the same answer comes back, the responder's log names the step and the AWS error code.",
  unexpected: (thing: string) => `Could not check ${thing}: the check stopped on an answer it did not expect.`,
  // Distinct from a row that broke, so the operator can tell them apart.
  fileMissing: (thing: string, reason: string) => `Could not check ${thing}: ${reason}.`,
  withheld: "(withheld: it looks like a secret)",
  noFix: "Reload this page.",
} as const;

// ---- R1 ----

export const R1 = {
  done: (consoleHostname: string, signingHostname: string) =>
    `${consoleHostname} and ${signingHostname} answer the internet only with a sign-in.`,
  dnsLabel: "Public DNS",
  dnsDone: "1.1.1.1 and 8.8.8.8 answer with this zone's 4 name servers",
  dnsDoneOne: (ok: string, other: string, rcode: string) =>
    `${ok} answers with this zone's 4 name servers; ${other} did not answer (${rcode})`,
  // Parent zone in this account: no zone or delegation of ours, so an NS lookup would be a meaningless NXDOMAIN.
  dnsHereDone: (hostname: string) => `1.1.1.1 and 8.8.8.8 answer for ${hostname}, served from this account's Route 53`,
  // A resolver this row cannot reach says nothing about the name, so the one that answered settles it.
  dnsHereDoneOne: (hostname: string, ok: string, other: string, rcode: string) =>
    `${ok} answers for ${hostname}, served from this account's Route 53; ${other} did not answer (${rcode})`,
  // One rcode per resolver: they disagree, and NXDOMAIN at one and SERVFAIL at the other are different faults.
  dnsHereMissing: (hostname: string, answers: readonly { resolver: string; rcode: string }[]) =>
    `Neither public resolver returned an address for ${hostname} (${answers.map((a) => `${a.rcode} at ${a.resolver}`).join(", ")}).`,
  dnsHerePartial: (host: string, ok: string, other: string, rcode: string) =>
    `${ok} answered for ${host}. ${other} returned ${rcode}.`,
  dnsHereMissingFix: (zone: string) =>
    `The address stack writes these records into the Route 53 zone that serves ${zone}. Check that stack finished, and that the zone it names is still the one public DNS uses for ${zone}.`,
  certificateLabel: "Certificate",
  certificateDone: (consoleHostname: string, signingHostname: string, until: Date) =>
    `Issued for ${consoleHostname} and ${signingHostname}, valid until ${utcDate(until)}`,
  signInLabel: "Sign-in",
  signInDone: (cognitoDomain: string) => `A visitor without a session is sent to ${cognitoDomain}`,
  otherHostsLabel: "Other host names",
  otherHostsDone: "404",
  rulesLabel: "Listener rules",
  rulesDone: (n: number) => `${plural(n, "forwarding rule signs", "forwarding rules sign")} in with Cognito first`,
  firewallLabel: "Web firewall",
  firewallDone: "On the load balancer and the user pool",
  pinDrift: (output: string, stack: string) =>
    `${stack}'s ${output} output no longer matches the value this page checks sign-ins against: the stack changed after this page was deployed.`,
  pinDriftFix: (stack: string) =>
    `Update ${stack} with its current template so the setup page is redeployed with the stack's values.`,
  hostnamesFix: (stack: string) => `Relaunch ${stack} with the addresses its address stack computed.`,
  // The reason comes from the bundle: where the list was looked for is what the operator needs.
  pslBroken: (reason: string) =>
    `The pinned Public Suffix List did not load, so the addresses could not be checked: ${reason}.`,
  pslBrokenFix: "Update the console endpoint stack to a release whose zip carries public-suffix-list.dat.",
  nsMismatch: (p: { publicNameServer: string; zone: string; zoneNameServer: string; provider: string }) =>
    `Public DNS answers ${firstLabel(p.publicNameServer)} for ${p.zone}, but this zone's name servers are ${firstLabel(p.zoneNameServer)} The NS records at ${p.provider} point at an older zone. Replace them with the four values below.`,
  nsMismatchFix: (provider: string, zone: string) =>
    `At ${provider}, make the NS records for ${zone} exactly these four values, then reload in two minutes.`,
  nsMissing: (zone: string, first: string, second: string) =>
    `Neither public resolver returned name servers for ${zone} (${first} at 1.1.1.1, ${second} at 8.8.8.8).`,
  nsMissingFix: (provider: string, zone: string) =>
    `At ${provider}, add four NS records for ${zone} with these values, then reload in two minutes.`,
  nsPropagating: (zone: string, current: string, stale: string) =>
    `${current} already answers with this zone's name servers for ${zone}; ${stale} still holds an older answer.`,
  nsPropagatingFix: "Nothing to do: a resolver drops an old answer when its cache time runs out.",
  zoneNoNameServers: (zone: string) =>
    `Route 53 reports no name servers for ${zone}, so it is not a public hosted zone the internet can ask.`,
  zoneNoNameServersFix: "Relaunch the address stack; it creates the public zone this console endpoint needs.",
  listenerMissing: (stack: string) =>
    `The load balancer has no HTTPS listener on port 443: something outside ${stack} removed it.`,
  driftFix: (stack: string) =>
    `Open ${stack}, choose Stack actions → Detect drift, then update the stack to put the console endpoint back.`,
  certificateMissing: "The HTTPS listener carries no certificate.",
  certificatePending: (consoleHostname: string, status: string) =>
    `The certificate for ${consoleHostname} is ${status}. ACM issues it once its validation records resolve.`,
  certificatePendingFix: "Nothing to do while the four NS records are in place; ACM checks again every few minutes.",
  certificateStatus: (consoleHostname: string, status: string) =>
    `The certificate for ${consoleHostname} is ${status}, so browsers refuse the console.`,
  certificateNames: (names: string, consoleHostname: string, signingHostname: string) =>
    `The load balancer's certificate covers ${names}, not exactly ${consoleHostname} and ${signingHostname}.`,
  certificateExpiring: (until: Date, zone: string) =>
    `The certificate expires on ${utcDate(until)}. ACM renews it only while its validation records stay in ${zone}.`,
  certificateExpiringFix: (zone: string) =>
    `In Route 53, check that the CNAME records starting with an underscore are still in ${zone}; ACM renews once it sees them.`,
  defaultAction: (type: string) =>
    `The HTTPS listener's default action is ${type}, not a fixed 404, so unknown host names reach something.`,
  ruleUnauthenticated: (priority: string) =>
    `Listener rule ${priority} forwards requests without signing them in with this user pool first.`,
  firewallMissing: (what: string) => `No web firewall is attached to the ${what}.`,
  clientMismatch: (p: { seen: string; ours: string; stack: string }) =>
    `The sign-in redirect names client id ${abbreviate(p.seen)}, not this stack's ${abbreviate(p.ours)}: a rule was changed outside the stack. See the alert e-mail and run CloudFormation drift detection on ${p.stack}.`,
  notSignIn: (url: string, status: number, cognitoDomain: string) =>
    `${url} answered ${status} instead of sending a visitor without a session to ${cognitoDomain}.`,
  unknownHost: (status: number) =>
    `The load balancer answered ${status} for an unknown host name instead of 404, so a rule outside the stack matches every host.`,
  signedOut: (status: number) => `The signed-out page answered ${status} instead of 200.`,
  unreachable: (url: string, code: string) => `${url} could not be reached from here (${code}).`,
  dnsUnreadable:
    "Public DNS cannot be read from where this row runs: 1.1.1.1 and 8.8.8.8 do not resolve aws.amazon.com from here, so nothing was learned about the address.",
  probeUnreadable: (code: string) =>
    `The console could not be probed from where this row runs (${code}), and neither could https://aws.amazon.com/, so nothing was learned about the console endpoint.`,
  unreadableFix:
    "Run this check from a machine that reaches public DNS and HTTPS, or allow them from this one; the row is read again on the next run.",
  unreachableFix:
    "Check that the alias records for both addresses still point at the load balancer, and that its security group admits 443.",
} as const;

// ---- R3 ----

const R3_REVIEW_COMMAND = `${releaseCommand("setup", "show", ["--step", "A04"])}`;

export const R3 = {
  done: (sha: string) =>
    `Every stack that widens what Warden may do was launched with this release's manifest (${abbreviate(sha, 12)}).`,
  manifestLabel: "Manifest",
  declaredLabel: "Where these lines come from",
  declared:
    "This release's own declaration of what it may do, carried in the code that serves this page. Warden read none of it from your environment. Where the declaration names its example environment, the line says what the thing is for instead of printing that name.",
  readsLabel: "Reads",
  reads: (roles: number, identities: number) =>
    `${plural(roles, "AWS role", "AWS roles")}; ${plural(identities, "Kubernetes identity", "Kubernetes identities")}`,
  writesLabel: "Writes, declared",
  stateBucket: (key: string) => `Warden's state bucket, under ${key}`,
  // The example's binding in a shape this row does not know.
  exampleBinding: "a name this release's example environment carries, not read here",
  dialsLabel: "Dials, declared",
  dials: (p: { scanner: number; sink: readonly string[]; console: readonly string[]; responder: readonly string[] }) =>
    `scanner proxy: ${plural(p.scanner, "host", "hosts")}; sink: ${p.sink.join(", ") || "nothing"}; console: ${p.console.join(", ") || "nothing"}; this page: ${p.responder.join(", ") || "nothing"}`,
  // The install's own addresses, AWS endpoints in the build region, and two public resolvers.
  dialAwsApis: "AWS APIs",
  dialPublicDns: "public DNS resolvers",
  dialAlbKeys: "the load balancer's public keys",
  dialOwnAddresses: "this install's own addresses",
  receivesLabel: "Receives, declared",
  consoleAddress: "the console address",
  signingAddress: "the signing address",
  installAddress: "an address of this install",
  secretsLabel: "Secrets, declared",
  planLabel: "Plans",
  // The act cards' words are in the manifest, so the hash covers what you were told. A stranding blocker would refuse
  // a failed first install's rollback; the release ships none, and the line says the number.
  plan: (p: { templates: number; blockers: number; stranding: number }) =>
    `${plural(p.templates, "stack is planned", "stacks are planned")} in words; ${plural(p.blockers, "thing refuses its own delete", "things refuse their own delete")}, ${p.stranding} of them before setup is finished`,
  planNone: "This release carries no step plans, so the pages below state what a stack does in their own words only.",
  none: "Nothing",
  reviewedLabel: (stack: string) => `${stack} reviewed`,
  // The acts submitting the compared templates (tools/acts.ts ACT_SPECS).
  edgeAct: "A10 (the console endpoint)",
  hubAct: "A06 (the hub)",
  notCarriedValue: "No ReviewedCapabilities parameter yet",
  changed: (stack: string, reviewed: string, sha: string) =>
    `This release's capability manifest changed (${abbreviate(reviewed, 8)} -> ${abbreviate(sha, 8)}), so ${stack} has no record that you reviewed it.`,
  reviewCommand: R3_REVIEW_COMMAND,
  neverReviewed: (stack: string, sha: string) =>
    `${stack} runs with no ReviewedCapabilities, so nobody recorded reviewing this release's manifest (${abbreviate(sha)}).`,
  // The act fills ReviewedCapabilities itself; the sentence holds the command.
  reviewFix: (act: string, stack: string) =>
    `Read it with \`${R3_REVIEW_COMMAND}\`; running ${act} again records that you reviewed it (it fills ${stack}'s ReviewedCapabilities from this release).`,
  // Only where the plan repeats R3 on a Defend act (src/setup/verify.ts).
  defendWaits: "Defend's own stacks are unaffected; this step waits only on that record.",
  notCarried: (stack: string) =>
    `${stack} runs a template without ReviewedCapabilities; it gains the parameter when it is updated to this release.`,
  notCarriedFix: "Update it from The hub row; its link carries this release's template.",
  manifestBroken: (reason: string) => `This release's capability manifest could not be read: ${reason}.`,
  manifestBrokenFix:
    "Publish the release again from its tag, then update the console endpoint stack with the new ResponderCodeVersion.",
} as const;

// For src/install/bundle.ts, with a file that would not load.
export const RESPONDER_BUNDLE_REMEDY: BundleRemedy = {
  capabilities: R3.manifestBrokenFix,
  psl: R1.pslBrokenFix,
};

// ---- R4 ----

export const R4 = {
  done: "The three human roles and the CI role exist, the human roles admit only MFA or this account's Identity Center, and the CI role trusts one branch.",
  doneWithoutCi:
    "The three human roles exist and admit only MFA or this account's Identity Center; no CI role was asked for.",
  mfaRequired: "MFA required",
  identityCenterOnly: "This account's Identity Center only",
  trustsBranch: (sub: string) => `Trusts ${sub} only`,
  noneYet: "None of the operator roles exist yet.",
  missing: (roles: readonly string[]) => `${roles.join(", ")} ${roles.length === 1 ? "does" : "do"} not exist.`,
  followStep: (step: string) => `Create or fix the roles as ${step} shows, then reload.`,
  reservedPrefix: (role: string) =>
    `${role} starts with Wardensec-, which the organization policy reserves for Warden's own roles.`,
  noHumanTrust: (role: string) => `${role} allows no one to assume it. Configure access for its intended operators.`,
  unguarded: (role: string) =>
    `${role} can be assumed by more than your people: its trust policy has no aws:MultiFactorAuthPresent condition and does not limit aws:PrincipalArn to this account's Identity Center roles.`,
  branchPattern: (role: string, sub: string, suggested: string) =>
    `${role} trusts ${sub} . A write collaborator who pushes a branch could assume it. Update its trust to ${suggested} (INSTALL Step 6).`,
  noSubject: (role: string) =>
    `${role} trusts GitHub without pinning a repository and branch, so any workflow could assume it.`,
  unreadableTrust: (role: string) => `${role}'s trust policy could not be read as a policy document.`,
} as const;

// ---- R5 ----

export const R5 = {
  done: (n: number, vpc: string) => `${plural(n, "endpoint", "endpoints")} in ${vpc} carry the scanner's AWS calls.`,
  interfaceLabel: "Interface endpoints",
  gatewayLabel: "S3 gateway",
  stsLabel: "STS policy",
  stsDone: "Admits web-identity calls into the environment's roles",
  ingressLabel: "Who reaches them",
  ingressDone: (n: number) =>
    `Every CIDR of the VPC (${n}), on 443. A CIDR associated with the VPC later is not admitted until you run act A06 again.`,
  ingressUnread: (code: string) =>
    `Not judged: the VPC's CIDRs could not be read (${code}). A CIDR associated with the VPC after act A06 last ran is not admitted until you run act A06 again.`,
  ingressShort: (cidrs: readonly string[], vpc: string) =>
    `${vpc}'s ${cidrs.join(", ")} ${cidrs.length === 1 ? "is" : "are"} not in the hub's EndpointIngressCidr, so the endpoints' group drops the callers private DNS sends there from ${cidrs.length === 1 ? "it" : "them"}.`,
  ingressFix:
    "Run act A06 again: it reads every CIDR associated with the VPC and gives each its own rule in the hub's endpoint group.",
  none: (vpc: string) => `${vpc} has none of the endpoints the scanner's calls need.`,
  beforeHub: (vpc: string) =>
    `The hub has yet to be created. Setup checks the existing endpoint path in ${vpc} before approval.`,
  beforeHubFix: () => "Run setup to check whether Warden can reuse the existing endpoints, or choose Fargate hosting.",
  missing: (services: readonly string[], vpc: string) => `${vpc} has no available endpoint for ${services.join(", ")}.`,
  pending: (services: readonly string[]) => `The endpoints for ${services.join(", ")} are still being created.`,
  pendingFix: "Nothing to do: endpoints become available within a few minutes.",
  privateDns: (services: readonly string[]) =>
    `Private DNS is off on the ${services.join(", ")} ${services.length === 1 ? "endpoint" : "endpoints"}, so calls leave the VPC.`,
  stsPolicy:
    "The STS endpoint's policy pins only the caller (aws:PrincipalOrgID or aws:PrincipalAccount). Web-identity calls are unsigned, so every pod-role refresh in this VPC would fail. Add the web-identity statement shown below.",
  stsPolicyFix: (step: string) =>
    `Add this statement to the STS endpoint's policy (${step}); a policy change does not interrupt connections.`,
  stsOrgUnread:
    "This session could not read the organization id, so the statement names this account. To admit your organization's roles instead, read the id with aws organizations describe-organization --query Organization.Id --output text and set it as aws:ResourceOrgID.",
  followStep: (step: string) => `Verify the existing endpoint path as ${step} shows, then reload.`,
  s3PolicyCreated: (id: string) =>
    `${id}, the S3 gateway endpoint the hub created, no longer carries the hub's policy: the environment pin plus the AWS-owned regional buckets that image pulls, package updates and the AWS agents read.`,
  s3PolicyCreatedFix: (step: string) =>
    `Re-apply the hub stack, or set the policy below on the endpoint (${step}). It governs all S3 traffic of the route tables the endpoint is attached to.`,
  s3ReusedUnpinned: (id: string) =>
    `${id}, reused as it was: its policy is not the pinned form. This row judged it now; nothing re-judges it later, and a change to it sends a notice`,
  s3PolicyReusedFix: (step: string) =>
    `Warden does not change an endpoint it reused. To pin it, set the policy below (${step}). It governs all S3 traffic of the route tables the endpoint is attached to, so check every workload on them first.`,
  s3CreatedUnknown: (ids: readonly string[], vpc: string) =>
    `${vpc} has the S3 gateway ${ids.length === 1 ? "endpoint" : "endpoints"} ${ids.join(", ")}, and none of them is identified as the one the hub created: the hub's VpceIds output names none and none is on a route table its RouteTableIds names. No S3 gateway policy is judged.`,
  s3CreatedUnknownFix: (step: string) =>
    `Re-apply the hub stack so it creates or names its S3 gateway endpoint (${step}), then reload. Do not set the hub's policy on another endpoint: it would govern every workload on that endpoint's route tables.`,
  s3None:
    "None: setup proved no route table carries only Warden's interfaces, and no S3 gateway endpoint routed Warden's node subnets, so Warden's S3 traffic keeps the VPC's existing path. The hub step's step summary says why",
} as const;

// ---- R6 ----

export const R6 = {
  done: "The hub and hub-global run this release's templates with the console on.",
  hubLabel: "wardensec-hub",
  hubDone: (status: string, updated: Date) => `${status}, last changed ${utcDay(updated)}`,
  consoleLabel: "Console",
  consoleEcs: "ConsoleEnabled=true. The Pod Identity check applies only to EKS.",
  consoleDone: "ConsoleEnabled=true; the console's Pod Identity association exists",
  pagerLabel: "Pager",
  pagerDone: (n: number, pending: number) =>
    `${plural(n, "confirmed subscription", "confirmed subscriptions")}${pending ? `, ${pending} awaiting confirmation` : ""}`,
  globalLabel: "wardensec-hub-global",
  globalDone: (status: string, region: string) => `${status} in ${region}, watching this zone`,
  noHub: (role: string) => `There is no wardensec-hub stack. Switch role to ${role} and launch it.`,
  stepLabel: "The step in full",
  stepValue: "Every parameter, where each value comes from, and what the stack creates",
  // In the words of somebody who has not read the template.
  blankHelp: {
    ClusterAuditLogGroup: (cluster: string) =>
      `ClusterAuditLogGroup: /aws/eks/${cluster}/cluster, the log group EKS writes the cluster's audit log to once audit logging is on for the cluster. Leave it empty only to accept that nothing watches the cluster's audit log`,
    DeployRoleArn:
      "DeployRoleArn: the base stack's DeployRoleArn output, the ARN of role/Wardensec-Deploy. It is the one identity that may change the state bucket's lock or policy",
    InstallerRoleArn: "InstallerRoleArn: the base stack's InstallerRoleArn output, the ARN of role/Wardensec-Installer",
    TrailLogGroupName:
      "TrailLogGroupName: the CloudWatch log group your CloudTrail already writes to, so the dead-man and the ledger read the same trail",
    ManagementAccount: "Set true only when this stack runs in the AWS Organizations management account.",
    WardensecSourceAddressPrefix:
      "WardensecSourceAddressPrefix: the address prefix Warden's DNS lookups reach the Route 53 Resolver from, as a glob with its trailing dot, which is what the two DNS alarms match on. It is not the NAT address: that one is NatEgressCidrs. INSTALL Step 5e gives the reads, and says when to set DnsAlarmsPage to false because no prefix can tell Warden from the rest of the cluster",
    OrgId:
      "OrgId: your organization's id (o- and 10 to 32 letters or digits), read from the Organizations console. Leave it empty only if this account is in no organization: empty pins the hub's endpoints to this account and shuts an organization's other accounts out at them",
    StateRetentionDays:
      "StateRetentionDays: 30 if you are evaluating, 400 to age with the ledger. It is Object Lock in COMPLIANCE mode and it is one-way: nobody, including AWS Support, can shorten it, so a bucket made at 400 cannot be deleted for 400 days",
  } as Readonly<Record<string, string | ((cluster: string) => string)>>,
  noHubFix: (step: string, filled: number, blanks: readonly string[]) =>
    `Launch wardensec-hub as ${step} shows; the link switches role, opens the template and fills in ${plural(filled, "box", "boxes")} this page has already read. ${
      blanks.length === 0
        ? "Nothing is left blank."
        : `${plural(blanks.length, "box is", "boxes are")} yours to answer, and one more carries a one-way default: what each is, below.`
    }`,
  inProgress: (stack: string, status: string) => `${stack} is ${status}.`,
  inProgressFix: "Nothing to do: hub updates usually take 5 to 15 minutes.",
  oldTemplate: (day: string, parameter: string, role: string) =>
    `wardensec-hub runs a template from ${day} with no ${parameter} parameter. This release's template is newer. Switch role to ${role} and create the change set; it will list the console role and bucket statements and every hub change since ${day}.`,
  changeSetFix: (role: string) =>
    `Switch role to ${role}, create a change set with this release's template and "use previous value" for the rest, and read it before you execute it.`,
  lastUpdateDenied: (who: string, role: string) =>
    `The last update of wardensec-hub was attempted by ${who} and failed with AccessDenied on s3:PutBucketPolicy. Switch role to ${role} first.`,
  lastUpdateFailed: (status: string, reason: string) => `wardensec-hub is ${status}. The last failure was: ${reason}`,
  consoleOff: (role: string) =>
    `wardensec-hub runs with ConsoleEnabled=false. Switch role to ${role} and update it with ConsoleEnabled=true.`,
  noAssociation: (cluster: string) =>
    `wardensec-hub has ConsoleEnabled=true, but ${cluster} has no Pod Identity association for wardensec-console, so the console cannot read Warden's record.`,
  noAssociationFix: "Run drift detection on wardensec-hub and update it to put the association back.",
  pagerUnconfirmed: (topic: string) =>
    `The pager topic ${topic} has no confirmed subscription, so nobody receives Warden's alerts.`,
  pagerUnconfirmedFix:
    "Paste links from AWS subscription emails into `warden alerts confirm`. To add an address, open Settings › Alerts.",
  noPagerTopic: "wardensec-hub has no PagerTopicArn output, so the pager could not be checked.",
  edgeAlertsLabel: "Front-door alerts",
  edgeAlertsShared: (topic: string) => `Sent to ${topic}, the same topic the hub pages`,
  edgeAlertsOwn: (topic: string, confirmed: number) =>
    `Sent to this stack's own topic ${topic}, with ${plural(confirmed, "confirmed subscriber", "confirmed subscribers")}`,
  edgeAlertsElsewhere: (own: string, pager: string) =>
    `The console endpoint's change alerts go to ${own}, a topic this stack made when no pager existed yet, not to the hub's ${pager}. A change to your console endpoint rules would not reach the people the hub pages.`,
  // Not "as your admin user": the org guard denies cloudwatch:PutMetricAlarm on wardensec-* to all but deploy roles.
  edgeAlertsFix: (role: string, stack: string, topic: string) =>
    `Switch role to ${role} and update ${stack}, setting PagerTopicArn to ${topic}. Nothing else about the console endpoint changes, and the stack's own topic goes away. Your own admin session is denied this update once the organization policy is attached: it moves the five front-door alarms onto that topic.`,
  noGlobal: (region: string) =>
    `There is no wardensec-hub-global stack in ${region}, so DNS and account changes page nobody.`,
  globalOld: (region: string) =>
    `wardensec-hub-global in ${region} runs a template without EdgeZoneIds, so this zone's DNS changes page nobody.`,
  globalZone: (zoneId: string, region: string) =>
    `wardensec-hub-global in ${region} does not list ${zoneId} in EdgeZoneIds, so this zone's DNS changes page nobody.`,
  globalFix: (role: string, zoneId: string) =>
    `Switch role to ${role} and update wardensec-hub-global with this release's template, adding ${zoneId} to EdgeZoneIds.`,
} as const;

// ---- R7 ----

export const R7 = {
  done: (n: number) => `${plural(n, "account has", "accounts have")} a current watched account role.`,
  instancesLabel: "Watched account instances",
  noStackSet: "There is no wardensec-spoke StackSet, so Warden reads this account only.",
  hubMissing: (account: string) =>
    `The hub account ${account} has no watched account instance. The hub's own scan and the CloudTrail volume read need one.`,
  outdatedExecutionRole: (account: string, status: string, reason: string) =>
    `${account}: the StackSet instance is ${status} with '${reason}'. Switch into that account and launch the execution-role link below.`,
  executionRoleFix: (id: string) =>
    `Switch into ${id} as its admin, open the link, and create the stack; then retry the StackSet operation.`,
  instanceStatus: (account: string, status: string, reason: string) =>
    `${account}: the StackSet instance is ${status}${reason === "" ? "" : ` with '${reason}'`}.`,
  running: (account: string) => `${account}: a StackSet operation is still running.`,
  runningFix: "Nothing to do: StackSet operations finish on their own.",
  followStep: (step: string) => `Fix the watched account StackSet as ${step} shows, then reload.`,
} as const;

// ---- R8 ----

export const R8 = {
  done: "Every target carries the organization policies wardensec-org attaches, and each matches this release.",
  typesLabel: "Policy types",
  typesDone: "Service and resource control policies enabled",
  attachedLabel: "Attached per target",
  managementLabel: "Management account",
  // Posture, not a finding.
  managementNote:
    "This account manages your organization. No service control policy can ever bind it; the boundary and the watchers are what protect it",
  // A single account is first-class.
  noOrganization:
    "This account is in no organization, so there are no organization policies to attach and no service control policy can bind it. That is a complete install: the hub's endpoint policies are pinned to this account instead, and this rule is skipped.",
  noOrganizationFix:
    "Nothing to do. If this account joins an organization later, run The hub again so its endpoints are pinned to the organization, then attach the guards.",
  typesDisabled: (types: readonly string[]) => `The organization root does not have ${types.join(" and ")} enabled.`,
  notAttached: (names: readonly string[], target: string) =>
    `${names.join(" and ")} ${names.length === 1 ? "is" : "are"} not attached to ${target}.`,
  differs: (name: string, target: string, live: string, release: string) =>
    `${name} on ${target} differs from this release (hash ${abbreviate(live)} vs ${abbreviate(release)}). It is an earlier release's document, or someone edited it outside the rendered ones; either way the guards this release relies on are not the ones attached.`,
  unreadable: (name: string, target: string) => `${name} on ${target} could not be read as a policy document.`,
  ousNotNamed: `The hub account carries its guards. The target OUs were not named to this check, so Wardensec-Guard-Member on them was not read; \`${releaseCommand("org", undefined, ["<hub-account-id>", "<ou-id>"], "<release>")}\` in the management account counts and checks them.`,
  targetsMalformed: "A target OU named to this check is not an OU id, so nothing about it was read.",
  followStep: (step: string) => `Enable, render and attach the documents as ${step} shows, then reload.`,
} as const;

// ---- R9 ----

export const R9 = {
  done: (cluster: string) =>
    `${cluster} is ready for Warden, and its load balancer controller is kept off Warden's console endpoint.`,
  versionLabel: "Kubernetes",
  podIdentityLabel: "Pod Identity agent",
  networkPolicyLabel: "NetworkPolicy",
  oidcLabel: "IAM OIDC provider",
  nodegroupLabel: "Dedicated node group",
  denyLabel: "Controller Deny",
  denyDone: (decision: string) =>
    `ModifyRule on Warden's rules: ${decision}; RegisterTargets on the console target group: allowed`,
  denyOpen: "ModifyRule on Warden's rules: allowed, so the Deny is not on the role yet",
  firstScanLabel: "DNS through kube-dns",
  firstScan: "Checked at the first scan",
  // Read at R9 where the cluster admits the reader.
  apisLabel: "External Secrets v1, TargetGroupBinding",
  apisServed: "Served by the cluster",
  apisNotRead: `Not read from this page, which holds no Kubernetes access: ${releaseCommand("setup")} reads them with your own session, and A11's plan names either one if it is missing`,
  apisUnread: (code: string) =>
    `Not read: the API server could not be asked (${code}); A11's plan names either one if it is missing`,
  apisNoEndpoint: "Not read: EKS reported no endpoint or certificate authority for the cluster",
  prerequisiteFix: "Install it as the command below shows, then choose Check again.",
  waiverLabel: "Waiver",
  noCluster: (cluster: string, region: string) =>
    `Cluster ${cluster} was not found in ${region}. Check the name at EKS → Clusters and the Region at the top right.`,
  noClusterFix: "Update the console endpoint stack with the cluster's exact name.",
  oldVersion: (cluster: string, version: string) =>
    `${cluster} runs Kubernetes ${version}; EKS no longer serves it, and this release supports ${KUBERNETES_FALLBACK.min} or later.`,
  upgradeFix: `Upgrade the cluster's control plane to ${KUBERNETES_FALLBACK.min} or later.`,
  noPodIdentity: (cluster: string) =>
    `${cluster} has no active EKS Pod Identity agent, so the scanner would get no AWS credentials.`,
  networkPolicyOff: (cluster: string) =>
    `The VPC CNI on ${cluster} does not enforce NetworkPolicy, so Warden's policies would bound nothing.`,
  addonFix: (cluster: string) => `In EKS → ${cluster} → Add-ons, install or edit the add-on as INSTALL Step 5 shows.`,
  cniUnmanaged: "Checked at the first scan: the VPC CNI is not a managed add-on",
  noOidc: (cluster: string) =>
    `${cluster} has no IAM OIDC provider, so the External Secrets readers cannot assume their roles.`,
  noOidcFix: "Add the cluster's OIDC issuer as an identity provider in IAM.",
  noNodegroup: (cluster: string, name: string) =>
    `${cluster} has no node group labeled node-group=${name}, so every Warden pod would stay Pending.`,
  nodegroupFix: (cluster: string) =>
    `Run step A05, cluster readiness: it creates the node group in a private subnet it works out from your route tables (EKS → ${cluster} → Compute).`,
  noTaint: (nodegroup: string, cluster: string, name: string) =>
    `Node group ${nodegroup} has the label but not the taint dedicated=${name}:NoSchedule. EKS → ${cluster} → Compute → ${nodegroup} → Edit → Kubernetes taints.`,
  noTaintFix: (name: string) => `Add the taint key dedicated, value ${name}, effect NoSchedule, then save.`,
  subnetsLabel: "Node subnets",
  noSubnets: (nodegroup: string) =>
    `EKS reports no subnets for node group ${nodegroup}, so Warden cannot tell whether its node leaves AWS through a NAT gateway or through its own public address.`,
  badSubnet: (nodegroup: string, subnet: string, why: string) =>
    `Node group ${nodegroup} runs in ${subnet}, and Warden's nodes may not: ${why}. A node outside a private subnet leaves AWS with its own address, which the hub's off-estate deny refuses — every read without an interface endpoint behind it comes back AccessDenied.`,
  natNotPinned: (nodegroup: string, nat: string, address: string) =>
    `Node group ${nodegroup} leaves AWS through ${nat} (${address}), which the hub's NatEgressCidrs does not pin. The hub's off-estate deny refuses everything that does not arrive from one of its endpoints or from an address it pins, so the scanner's reads are denied exactly as they would be from a public subnet.`,
  placementFix:
    "Run step A05, cluster readiness, on a release that has it: it refuses any subnet that is not private behind a NAT the hub pins, rather than creating a node group there. To move an existing group, delete it and let the step make one.",
  natPinned: "pinned by the hub",
  natNotPinnedYet: "no hub yet, so nothing pins it",
  s3ViaNat: "S3 through the NAT, with no gateway endpoint",
  noControllerRole: (stack: string) =>
    `${stack} names no ControllerRoleArn, so Warden cannot check that the load balancer controller is kept off its console endpoint.`,
  noControllerRoleFix: (stack: string) => `Update ${stack} with the controller role's ARN from IAM.`,
  denyMissing: (cluster: string, role: string) =>
    `The load balancer controller on ${cluster} may still edit Warden's console endpoint rules (ModifyRule: allowed). Ask your platform owner to add the statement below to ${role}, then choose Check again. Until then a compromised controller could replace the signing page.`,
  denyFix: (role: string) =>
    `Send the statement below to whoever manages ${role}'s policy. Use the link to check again once it is in place.`,
  waived: (role: string) =>
    `${role} may still edit Warden's console endpoint rules, and ControllerDenyWaiver records that you accepted it.`,
  waivedFix: "Remove the waiver once the platform owner has added the Deny; this row then turns green.",
  registerBlocked: (role: string) =>
    `${role} is denied RegisterTargets on the console target group, so the controller cannot register the console pod.`,
  registerBlockedFix:
    "Narrow the Deny to the resources and actions ControllerDenyStatement lists; RegisterTargets must stay allowed.",
  noRule: "The load balancer has no listener rule to test the Deny against.",
} as const;

// ---- R10 ----

// Slack is a witness channel added by a signed change. This page reads neither the channel set nor the delivery
// book, so the row says so and how to add one.
export const R10 = {
  summary:
    "Optional. Slack is a channel an approver adds in the console by a signed change, from a Slack incoming-webhook address. This page cannot read the signed channel set or its deliveries, so it says nothing about a Slack channel; the console reads every run either way.",
  channelLabel: "Slack channel",
  channelNotRead: "Not read here: the channel set and its deliveries are in the console",
  modelLabel: "AI checks",
  modelNote: INSTALLED_MODEL_CHOICE,
  addFix:
    "To add Slack: create an incoming webhook for the channel in Slack. In the console, Settings › Alerts, choose Stage a Slack address, paste it and sign; once it is in effect, choose Add the channel and sign. Send test then asks the next run to send a test message.",
} as const;

// ---- R11 ----

// The cause is the one the gate recorded at its last apply (gate/cluster.json, install/kube/controllers.ts).
const empty = (which: string) => `${which} target group: 0 of 0 targets.`;

export const R11 = {
  done: "The console has its healthy pods and the signing page its one healthy function behind the load balancer.",
  targetsLabel: (which: string) => `${which} target group`,
  targetsDone: (ips: readonly string[], want: number) =>
    `${ips.length} healthy of ${want} desired at ${ips.join(", ")}`,
  short: (which: string, n: number, want: number) =>
    `${which} target group has ${n} healthy of the ${want} the console runs at this size, and nothing registering.`,
  shortFix: "Look at the console Deployment: each ready pod registers its address.",
  sizeUnread: (size: string) =>
    `wardensec-cluster's FootprintSize output is "${size}", which names no size this release runs, so the console's pod count is unknown.`,
  sizeUnreadFix: "Update wardensec-cluster to this release's template.",
  sizeNotRead: (why: string) =>
    `wardensec-cluster was not read (${why}), so the console's pod count is unknown and R11 claims nothing yet.`,
  sizeNotReadFix: "Check again in a minute; if it keeps failing, let this session read wardensec-cluster.",
  emptyNotRead: (which: string, why: string) =>
    `${empty(which)} Whether the rendered overlay was applied, and whether the cluster controllers act on it, was not read: ${why}.`,
  notReadHere: `this page holds no read of the install service's cluster record, which ${releaseCommand("setup", "plan", [])} reads on the workstation`,
  notMeasured:
    "the install service's cluster record holds no measurement, so the install service has not applied the chart here",
  measuredUnread: (at: Date) =>
    `the cluster refused the install service's read of the controllers' status when it applied the chart (${utcDayTime(at)})`,
  emptyNotApplied: (which: string, at: Date, objects: readonly string[]) =>
    `${empty(which)} Nothing has applied the rendered overlay yet: when the install service last applied the chart (${utcDayTime(at)}) the cluster did not hold Warden's ${objects.join(" or ")}.`,
  emptyController: (which: string, sentence: string, at: Date) =>
    `${empty(which)} ${sentence} Measured when the install service applied the chart (${utcDayTime(at)}).`,
  controllerFix:
    "Look at the controller with the command below. Once it answers, run A11 again: the install service measures again after its apply.",
  emptySettled: (which: string, at: Date) =>
    `${empty(which)} Both cluster controllers answered when the install service applied the chart (${utcDayTime(at)}): ESO marked Warden's secrets Ready and the binding is reconciled. No console pod address is registered yet.`,
  emptyUnmeasured: (which: string, at: Date, controllers: readonly string[]) =>
    `${empty(which)} Whether ${controllers.join(" and ")} ${controllers.length === 1 ? "acts" : "act"} on Warden's objects was not measured: the install service's last apply of the chart (${utcDayTime(at)}) left them as they were, so their status is from an earlier apply. No console pod address is registered yet.`,
  unmeasuredFix:
    "Check that the controller runs with the command below: its status on an object the install service's apply leaves as it was says nothing of now.",
  settledFix: "Look at the console Deployment: the binding registers its pod's address once the pod is ready.",
  settledCommand: "kubectl -n wardensec get deployment wardensec-console",
  // Filled at Step 15 from charts/wardensec/values.yaml; nothing earlier says so, so the fix does.
  connectFix:
    "Fill in your values file — about an hour, and the step below walks it — then run Connect the console on GitHub with the ValuesForRender below and merge its pull request. Apply the rendered manifests the way you deploy: Argo, Flux, Helm or kubectl.",
  connectFixNoRepo:
    "Fill in your values file with your own environment's values first, then run the Connect the console workflow in your Warden repository with the ValuesForRender below, merge its pull request, and apply the rendered overlay the way you deploy.",
  mismatch: (which: string, count: number, reason: string, codes: string, app: string) =>
    `${which} target group: ${plural(count, "unhealthy target", "unhealthy targets")} (${reason}: ${codes}). Something other than the Warden ${app} answers on that IP. Check the TargetGroupBinding in the wardensec namespace.`,
  unhealthy: (which: string, count: number, reason: string) =>
    `${which} target group: ${plural(count, "unhealthy target", "unhealthy targets")} (${reason}).`,
  unhealthyFix:
    "Check the console pod in the wardensec namespace: health checks send GET / from the console endpoint subnets and expect an empty 421.",
  bindingFix: "Check the TargetGroupBinding in the wardensec namespace names this target group and its own Service.",
  foreign: (which: string, ip: string, vpc: string) =>
    `${which} target group has a target at ${ip}, outside ${vpc}'s addresses. Only Warden's own pod may be registered there.`,
  foreignFix: "Deregister the target and read the alert e-mail: it names who registered it.",
  registering: (which: string, n: number) =>
    `${which} target group: ${plural(n, "target is", "targets are")} registering or draining.`,
  registeringFix: "Nothing to do: a new target passes its health checks within about a minute.",
  rolling: (which: string, n: number, want: number) =>
    `${which} target group has ${n} healthy of ${want} desired while a pod rolls.`,
  imagesLabel: "Images",
  imagesDone: (release: string) => `The console, egress and live-events workloads run ${release}'s image.`,
  otherRelease: (running: string, release: string, ours: string) =>
    `The cluster runs image ${running}; this release, ${release}, is ${ours}. A11 applies this release's chart.`,
  otherReleaseFix: "Run A11: it applies this release's chart, then closes the bootstrap window.",
  otherAdopted: (running: string, release: string, ours: string, adopted: boolean | null) =>
    `The cluster runs image ${running}; this release, ${release}, is ${ours}${adopted === false ? " and is not adopted yet" : ""}.`,
  upgradeCommand: (release: string) => releaseCommand("upgrade", undefined, [], release),
  otherAdoptedFix: (adopted: boolean | null, release: string) =>
    adopted === false
      ? `Approvers adopt this release on your console’s Install › Version page. Then run ${releaseCommand("upgrade", undefined, [], release)} to move the scanner to it.`
      : `Run ${releaseCommand("upgrade", undefined, [], release)} to move the scanner to the adopted release through the install service.`,
  imagesUnread: (why: string) =>
    `The pods' images were not read (${why}), so whether the cluster runs this release is unknown.`,
  releaseUnread: (why: string) =>
    `Whether this release's chart runs is unknown: the install's state was not read (${why}).`,
  imagesUnreadFix: "Check again in a minute; if it keeps failing, let this session read the wardensec namespace.",
  // A11 is done only once its last pass, the narrow, is seen in the live images policy.
  policyLabel: "Images policy",
  policyDone: (release: string) => `The images policy admits ${release}'s image and no other.`,
  notNarrowed: (why: string) =>
    `A11 is not finished: ${why}. Its last pass narrows the images policy to this release's image once the pods are proved, and that has not taken effect.`,
  notNarrowedFix:
    "Run A11 again: it applies this release's objects again, proves the pods and narrows the images policy. Setup keeps the bootstrap window open until then.",
  narrowUnread: (why: string) =>
    `Whether A11 finished is unknown: ${why}. A11 is done only once the images policy admits this release's image alone, which its last pass writes.`,
  narrowUnreadFix:
    "Check again in a minute: setup reads the images policy through the install service. Setup keeps the bootstrap window open until it is read narrowed.",
  narrowClosed: (why: string) => `A11 cannot be marked done. The bootstrap window is closed and ${why}.`,
  narrowClosedFix:
    "Setup cannot narrow the images policy after the bootstrap window closes. Before the first signature, have the account administrator run warden uninstall and start again from A02.",
  narrowNotReadHere: "this session has no way to the install service",
  notNarrowedAdopted: (why: string) =>
    `The images policy is not narrowed to the adopted release: ${why}. The adoption's last pass narrows it once the pods are proved.`,
  // the console's snapshot was rendered before A06b moved the setup code, so a first signature would seal the old one.
  sealLabel: "Setup code the console seals",
  sealDone: "the hub's own",
  sealStale:
    "The console was set up before the setup code last changed (step A06b), so its first signature would seal the old code and lock the install. Re-run setup A11 before the first signature.",
  sealStaleFix: "Re-run setup A11: it renders the console again with the setup code the hub holds now.",
  sealCommand: `${releaseCommand("setup", "show", ["--step", "A11"])}`,
  noOutput: (stack: string, output: string) => `${stack} has no ${output} output, so the deploy cannot be checked.`,
  noOutputFix: (stack: string) => `Update ${stack} to this release's template.`,
  valuesInvalid: (issue: string) => `The console endpoint stack's ValuesForRender output does not validate: ${issue}`,
  // The signer is the live alias of wardensec-signer, registered by the edge stack.
  signerDone: "1 healthy target, the signer function's live alias",
  signerMissing: "Signer target group holds no function, so the signing page answers nothing.",
  signerForeign: (id: string) =>
    `Signer target group holds ${id}, which is not the signer function's live alias. Only the console endpoint stack's own function may be registered there.`,
  signerFix: (stack: string) =>
    `Update ${stack} to this release's template: it registers the signer function's live alias, and nothing else belongs there.`,
  signerUnhealthyFix:
    "Read the signer function's Errors in AWS/Lambda and its log group /aws/lambda/wardensec-signer: the health check sends GET / and expects an empty 421.",
} as const;

// ---- R12 ----

export const R12 = {
  canSign: (email: string, credentials: number) =>
    `${email} can sign decisions with ${plural(credentials, "passkey", "passkeys")}.`,
  cognitoLabel: (email: string) => email,
  cognitoDone: "Confirmed, with a second factor",
  signersLabel: "Operators who can sign",
  otherOperatorsLabel: "Other setup operators",
  otherOperatorsNone: "None; add people whenever you like",
  signingLabel: "Signing passkeys",
  signingByConsole: (consoleHostname: string) => `Checked by the console at https://${consoleHostname}/setup`,
  cannotSign:
    "You cannot sign decisions yet. Register this device on Passkeys, then merge the pull request the signing page gives you.",
  consoleChecks:
    "This page cannot read who can sign, so the console's Setup page checks signing passkeys and Finish does not wait for it. Register this device on Passkeys, then merge the pull request the signing page gives you.",
  passkeysFix:
    "Open Passkeys in the console, register this device on the signing page, and open the pull request it gives you.",
  noUser: (email: string) => `Cognito has no user ${email}, so that person cannot sign in.`,
  noUserFix:
    "In Cognito, create the user with Don't send an invitation, Generate a password and Mark e-mail as verified; relay the password out of band.",
  notConfirmed: (email: string) =>
    `${email} has not finished the first sign-in, so they cannot register a passkey yet.`,
  notConfirmedFix: "Finish the first sign-in (Your sign-in row); this row checks passkeys after that.",
  noFirstOperator: (stack: string) =>
    `${stack} carries no FirstOperatorEmail, so Warden does not know whose passkeys these would be. It will not pick an address out of SetupOperators to find out.`,
  noFirstOperatorFix: (stack: string) =>
    `Update ${stack} as your admin user with MFA and set FirstOperatorEmail to the address you sign in with.`,
} as const;

// ---- R13 ----

const exitedCommand = (pod: string, previous: boolean): string =>
  `kubectl -n wardensec logs ${pod}${previous ? " --previous" : ""}`;

export const R13 = {
  done: (at: Date) => `The run at ${utcDayTime(at)} finished.`,
  ranLabel: "Last run",
  errorsLabel: "Failed AWS calls by Warden's sessions",
  // The first scheduled scan of a fresh, unsigned install starts on the first available tick.
  noRun: (p: { since: Date; mark: Date; tick: Date; inMs: number; delayMin: number; cadence: string }) =>
    `No full scan has finished since ${utcDayTime(p.since)}. The scan job checks every five minutes, and the first check that finds no full scan started since ${utcDayTime(p.mark)} starts one: the next check is at ${utcTime(p.tick)} (in ${durationWords(p.inMs)}). The first scan of a fresh install can read as soon as the scanner and its read roles are ready. Later scheduled scans may wait up to ${p.delayMin} minutes before reading. The default schedule is ${p.cadence}.`,
  cadence: (intervalSeconds: number, anchor: string) =>
    intervalSeconds === 86_400
      ? `once a day at ${anchor} UTC`
      : intervalSeconds % 3600 === 0
        ? `every ${intervalSeconds / 3600} hours from ${anchor} UTC`
        : `every ${Math.round(intervalSeconds / 60)} minutes from ${anchor} UTC`,
  noRunFailed: (since: Date, pod: string, step: string, code: string | null) =>
    `No run has finished since ${utcDayTime(since)}. The last failed run (pod ${pod}) stopped at step ${step}${code === null ? "" : ` with ${code}`}.`,
  noRunFailedFix: (command: string) =>
    `An engineer can read that run's log with \`${command}\`; its run.step.failed line says why.`,
  runNowFix: "An engineer can start one now with the command below; this page and the console never create jobs.",
  // A wardensec-manual- pod is ungated (src/run/gate.ts MANUAL_POD_PREFIX).
  runNowCommand: "kubectl -n wardensec create job --from=cronjob/wardensec wardensec-manual-first-run",
  ranWithErrors: (at: Date, errors: number) =>
    `The run at ${utcTime(at)} finished, but Warden's AWS sessions recorded ${plural(errors, "failed call", "failed calls")} since then.`,
  errorsFix: "Open the digest's coverage line in the console: an unread scope names the permission it was denied.",
  recordsUnread: (at: Date) =>
    `The run at ${utcTime(at)} finished, but its telemetry object, counters file and integrity verdict were not read, so nothing is claimed about them.`,
  recordsMissing: (at: Date, gaps: readonly string[]) =>
    `The run at ${utcTime(at)} finished, and is not yet a first run: it lacks ${gaps.join(", ")}.`,
  // A pod that cannot start leaves no run: its last words instead.
  podExited: (
    workload: string,
    pod: string,
    exitCode: number | null,
    reason: string,
    fatal: string | null,
    message: string | null = null,
    logRead = true,
  ) =>
    `The ${workload} pod ${pod} ${exitCode === null ? `cannot start (${reason}${message === null ? "" : `: ${message}`})` : `exited ${exitCode} (${reason})`}${fatal !== null ? `: ${fatal}.` : exitCode === null ? "." : logRead ? ", and its log holds no fatal line." : ", and its log could not be read."} No scan will finish until it starts.`,
  podFix: "An engineer can read the pod's log with the command below; the fatal line names the code.",
  podCommand: (pod: string, previous = false) => exitedCommand(pod, previous),
  podDescribeCommand: (pod: string) => `kubectl -n wardensec describe pod ${pod}`,
  laneStalled: (why: string) =>
    `The always-on Deployment (wardensec-lane) has not become Ready within its progress deadline (${why}), so the install cannot finish.`,
  laneNotReady: "The always-on Deployment (wardensec-lane) is not Ready yet, so the install is not finished.",
  laneAbsent: "The always-on Deployment (wardensec-lane) is not in the namespace, so the install is not finished.",
  laneFix: "An engineer can see why with the command below.",
  laneCommand: "kubectl -n wardensec describe deployment wardensec-lane",
  scanFailed: "The newest scanner job failed and left no pod to read, so no scan finished.",
  scanFailedCommand: "kubectl -n wardensec get jobs -l app=wardensec",
  workloadsLabel: "Always-on and scanner pods",
  workloadsHealthy: "The always-on Deployment is Ready and no scanner, preview or always-on pod has exited non-zero.",
  workloadsUnread: (why: string) =>
    `not read: ${why}. Reading them needs list on pods, jobs and deployments, and get on pods/log, in wardensec.`,
} as const;

// ---- a refused read: whose refusal it was ----

// The policy type AWS names and its action (maybe a second permission asked on the caller's behalf). A SERVICE's
// refusal (how Organizations answers members) is never worded as a grant to add: none helps.
export const REFUSED = {
  service: (thing: string, service: string, action: string, code: string, named: string) =>
    `Could not check ${thing}: AWS answered ${service}:${action} with ${code}, saying no resource-based policy allows ${named}. The service is refusing this account whatever this session's role holds; there is no grant to add to the role.`,
  serviceFix: "Whoever owns the resource has to name this session in the resource's own policy. Reload once they have.",
  explicit: (thing: string, service: string, action: string, code: string, layer: string, named: string) =>
    `Could not check ${thing}: AWS answered ${service}:${action} with ${code}: an explicit deny in a ${layer} covers ${named}.`,
  explicitFix: (layer: string) =>
    `Find the ${layer} that denies it and exempt this read; a grant on the role cannot override a deny.`,
  grantElsewhere: (thing: string, service: string, action: string, code: string, named: string) =>
    `Could not check ${thing}: this session's role may not call ${named} (${code}, asked for as ${service}:${action}).`,
  grantElsewhereFix: (named: string) => `Allow ${named} for this session's role.`,
} as const;

// ---- R1: the web firewall, read per resource ----

export const R1_FIREWALL = {
  refused: (what: string, service: string, action: string, code: string, clause: string) =>
    `The web firewall of the ${what} could not be read: AWS answered ${service}:${action} with ${code}${clause}.`,
  failed: (what: string, service: string, action: string, code: string) =>
    `The web firewall of the ${what} could not be read: AWS answered ${service}:${action} with ${code}.`,
  // e.g. " by an explicit deny in a service control policy".
  explicitClause: (layer: string, named: string) => `, an explicit deny in a ${layer} covering ${named}`,
  noAllowClause: (layer: string, named: string) => `, because no ${layer} allows ${named}`,
  grantFix: (named: string) => `Allow ${named} for this session's role, then reload.`,
  reloadFix: "Reload. If the same answer comes back, the code above is what AWS said.",
} as const;

// ---- R8: a member account's session cannot read the organization's guards ----

export const R8_MEMBER = {
  label: "Organization",
  read: (org: string, management: string) => `This account is a member of ${org}, managed by account ${management}`,
  waiting: (account: string, management: string) =>
    `A15 waits on the organization's administrator in the management account (${management}). This account (${account}) is a member: Organizations refuses a member account the guards' own reads, and the organization's resource policy names only the hub's read-only role, so this session cannot read them.`,
  waitingFix: `The administrator checks the guards with \`${releaseCommand("org", undefined, ["<hub-account-id>", "<ou-id>"], "<release>")}\` in the management account, as Step 12 shows; this row cannot stand in for that check. ${ROOT_TRUST_HINT}`,
} as const;
