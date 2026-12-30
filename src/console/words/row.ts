import { NAME_MAX } from "../../defend/plan-words.js";
import { markerReason } from "../../fieldpolicy/finding-value.js";
import { aboutDecoy, DECOY } from "../../model/decoy-words.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import { isNotRechecked } from "../../render/dashboard-types.js";
import { checkKey, observationTitle } from "../../render/templates.js";
import { isWithheldText, nameable, projectAccount, projectScope, resourceNameText } from "../../rules/evidence-view.js";
import { passThroughOf } from "../../rules/pass-through.js";
import type { BoardFinding } from "../findings-query.js";
import { type Estate, estate, type Sentence } from "../model/cases.js";
import { kindWords, midSentence, resourceNameWords } from "./finding.js";
import { readFailures } from "./read-failures.js";

// One finding in one sentence, the same on every page, in a ticket and in a mail: who or what, then what is wrong.
// Draw it with sentenceHtml or sentenceText (model/cases.ts): names are the customer's own and stay separate parts.

type Thing = BoardFinding["resources"][number];
export type RowFinding = Pick<BoardFinding, "rule_id" | "title" | "resources" | "account"> &
  Partial<Pick<BoardFinding, "resources_total" | "region" | "cluster" | "cited">>;

/** GuardDuty's own record says where the row comes from. It is never the thing the row is about. */
export const isAlertRecord = (r: Thing): boolean => r.type === "AWS::GuardDuty::Finding";

/**
 * A setting of the account, of a Region or of a cluster. Its name is a label of Warden's own, such as "password-policy",
 * or a code nobody knows it by. What the finding is about is the place it is set in.
 */
const SETTING =
  /::(?:PasswordPolicy|AccountPublicAccessBlock|InstanceMetadataDefaults|SnapshotBlockPublicAccess|EbsEncryptionByDefault|Detector)$|^Wardensec::(?:AccessAnalyzer::Inventory|Config::Region|Software::Platform)$|^K8s::Metrics$/;
export const isSetting = (r: Thing): boolean => SETTING.test(r.type);
/** These hold in every Region, whichever one the scan read them from. */
const ACCOUNT_SETTING = /::(?:PasswordPolicy|AccountPublicAccessBlock)$/;

const KEY_WORDS = /^Access key ending in [A-Z0-9]{4}$/;
const ACCESS_ENTRY = /:access-entry\/[^/]+\/[^/]+\/\d{12}\/([^/]+)\/[^/]+$/;
const REGION = /^[a-z]{2}(?:-[a-z]+)+-\d$/;
/** The folders AWS puts before the names of its own roles. They are no part of the name AWS shows. */
const AWS_FOLDER =
  /^(?:service-role|aws-service-role\/[^/]+|aws-reserved\/sso\.amazonaws\.com(?:\/[a-z]{2}(?:-[a-z]+)+-\d)?)\//;

/** "An access key" and "an SNS topic", but "a user" and "a KMS key". */
const AN = /^(?:[aeio]|u(?!ser)|[AEFHILMNORSX][A-Z0-9])/;

const accountWords = (id: string): string => `Account ending ${id.slice(-4)}`;

/** The name a person knows the thing by, whole; null when Warden hides the name or never had one. */
export function nameOf(r: Thing): string | Estate | null {
  const name = r.name?.trim() ?? "";
  if (name === "" || markerReason(name) !== undefined || isWithheldText(name) || name.startsWith("[redacted "))
    return null;
  if (/^\d{12}$/.test(name)) return accountWords(name);
  if (REGION.test(name)) return `Region ${name}`;
  if (KEY_WORDS.test(name)) return name;
  if (resourceNameText(name, r.type) === undefined) return null;
  const principal = resourceNameWords(name);
  if (principal !== name) return estate(principal.replace(AWS_FOLDER, ""));
  if (!name.startsWith("arn:")) return estate(name);
  const tail = name.split(/[/:]/).filter((part) => part !== "");
  return estate(ACCESS_ENTRY.exec(name)?.[1] ?? tail.at(-1) ?? name);
}

const END = Math.floor((NAME_MAX - 3) / 2);
/** Names of one series differ at the end. One that is too long loses its middle and keeps both ends. */
function shown(name: string | Estate): string | Estate {
  if (typeof name === "string" || name.estate.length <= NAME_MAX) return name;
  return estate(`${name.estate.slice(0, END)}...${name.estate.slice(-END)}`);
}

/** What an alert is about, by the middle part of GuardDuty's type, when it names nothing this scan read. */
const ALERT_THINGS: Readonly<Record<string, string>> = {
  Container: "A container",
  EC2: "A server",
  ECS: "An ECS task",
  EKS: "A cluster",
  IAM: "An identity",
  IAMUser: "An identity",
  Kubernetes: "A cluster",
  Lambda: "A Lambda function",
  RDS: "A database",
  Runtime: "A server or container",
  S3: "A bucket",
};

/** One thing of one scan. Two things can have the same name, in two Regions or beside each other. */
export const thingKey = (r: Thing): string => `${r.handle}|${r.name ?? ""}`;

/** Whether a page shows this thing's name. A hidden one is not shown, and not confirmed by a search either. */
export const showsName = (r: Thing): boolean => nameOf(r) !== null;

/** Where a finding is that names no one thing. With several accounts, the account is part of the answer. */
function whereOf(f: RowFinding, accounts: number): Sentence {
  const { region, cluster } = projectScope(f);
  if (cluster) return isWithheldText(cluster) ? ["A cluster with a hidden name"] : ["Cluster ", estate(cluster)];
  if (region && region !== "global" && !f.resources.some((r) => ACCOUNT_SETTING.test(r.type))) {
    const thing = ALERT_THINGS[alertType(f)?.split(/[:/]/)[1] ?? ""];
    return [thing === undefined ? `Region ${region}` : `${thing} in ${region}`];
  }
  if (/\borgani[sz]ation/i.test(f.title)) return ["Your organization"];
  if (accounts < 2) return ["This account"];
  const { id, alias } = projectAccount(f);
  return alias === undefined ? [accountWords(id)] : ["Account ", estate(alias)];
}

/**
 * What a finding is about: the things of the first one's kind, each once. A check lists after them how it got there (a
 * user's groups, the policy behind a grant). Only when the kinds take turns is the finding about all of them.
 */
export function aboutOf(f: RowFinding): { things: Thing[]; total: number } {
  const seen = new Map<string, string>();
  const all = nameable(f, f.resources).filter((r) => {
    if (isAlertRecord(r) || isSetting(r)) return false;
    // The same thing can stand there under two types, such as a user and the user's line in the credential report.
    const twin = `${kindWords(r.type)[0]}|${r.name ?? ""}`;
    const other = showsName(r) ? seen.get(twin) : undefined;
    if (seen.has(thingKey(r)) || (other !== undefined && other !== r.type)) return false;
    seen.set(thingKey(r), r.type).set(twin, r.type);
    return true;
  });
  const isLead = (r: Thing): boolean => kindWords(r.type)[0] === kindWords(all[0]?.type ?? "")[0];
  const end = all.findIndex((r) => !isLead(r));
  if (end > 0 && !all.slice(end).some(isLead)) return { things: all.slice(0, end), total: end };
  return { things: all, total: all.length + Math.max(0, (f.resources_total ?? 0) - f.resources.length) };
}

const HIDDEN = "The name looks like a secret, so Warden hides it.";

/** Why a thing shows no name; null when it shows one. */
export function hiddenThingWords(r: Thing): string | null {
  if (nameOf(r) !== null) return null;
  return (r.name?.trim() ?? "") === "" ? readFailures.name() : HIDDEN;
}

/** The hover text on "with a hidden name"; null when a name shows or none is needed. */
export function hiddenNameWords(f: RowFinding): string | null {
  const why = aboutOf(f).things.map(hiddenThingWords);
  return why.includes(null) ? null : why.includes(HIDDEN) ? HIDDEN : (why[0] ?? null);
}

/** Who or what a finding is about. A hidden name is said as hidden, and a long list as a number and two names. */
export function rowWho(f: RowFinding, accounts = 1): Sentence {
  const { things, total } = aboutOf(f);
  const first = things[0];
  if (first === undefined)
    return aboutDecoy(f) ? [`${DECOY.charAt(0).toUpperCase()}${DECOY.slice(1)}`] : whereOf(f, accounts);
  const kind = kindWords(first.type);
  const [one, many] = things.every((r) => kindWords(r.type)[0] === kind[0]) ? kind : ["resource", "resources"];
  const names = new Map<string, string | Estate>();
  for (const r of things) {
    const name = nameOf(r);
    if (name !== null) names.set(typeof name === "string" ? name : name.estate, name);
  }
  const [a, b] = [...names.values()].map(shown);
  const others = (n: number): string => ` and ${n} ${n === 1 ? "other" : "others"}`;
  if (total === 1) return a === undefined ? [`${AN.test(one) ? "An" : "A"} ${one} with a hidden name`] : [a];
  if (a === undefined) return [`${total} ${many} with hidden names`];
  if (b === undefined) return [`${total} ${many}: `, a, others(total - 1)];
  return total === 2 ? [a, " and ", b] : [`${total} ${many}: `, a, ", ", b, others(total - 2)];
}

/**
 * What GuardDuty says, by the first word of its finding type: of one thing and, where the words differ, of several.
 * Warden has not confirmed it.
 */
const ALERTS: Readonly<Record<string, string | readonly [one: string, many: string]>> = {
  AttackSequence: "several steps together look like one attack",
  Backdoor: ["it talks to an address known for attacks", "they talk to an address known for attacks"],
  Behavior: ["it sends or receives in an unusual way", "they send or receive in an unusual way"],
  CredentialAccess: "someone tried to get passwords or keys",
  CryptoCurrency: ["it may be mining cryptocurrency", "they may be mining cryptocurrency"],
  DefenseEvasion: "someone tried to hide what they do",
  Discovery: "someone looked around in the account in an unusual way",
  Execution: "a suspicious program or command ran",
  Exfiltration: "data may have been taken out",
  Impact: "something was changed or misused in a harmful way",
  InitialAccess: "someone may have got in",
  Object: "a harmful file was found",
  PenTest: "a tool made for attacks was used",
  Persistence: "someone tried to keep a way in",
  Policy: "a setting breaks a security rule",
  PrivilegeEscalation: "someone tried to get more rights",
  Recon: ["someone probed it from outside", "someone probed them from outside"],
  Stealth: "a log or a password rule was made weaker",
  Trojan: ["it behaves as if a harmful program runs on it", "they behave as if a harmful program runs on them"],
  UnauthorizedAccess: ["someone used it in a way that looks stolen", "someone used them in a way that looks stolen"],
};

// GuardDuty's type stands at the end of the title. A board kept from an older release has a short code after it.
const ALERT_TYPE = / · ([A-Za-z]+:\S+)(?: \([1-9A-HJ-NP-Za-km-z]{8}\))?$/;

/** GuardDuty's own type for its alert, such as "Backdoor:EC2/Example"; null when the row holds none. */
export function alertType(f: Pick<BoardFinding, "rule_id" | "title">): string | null {
  return passThroughOf(f) === undefined ? null : (ALERT_TYPE.exec(f.title)?.[1] ?? null);
}

/** Titles with no plain words of their own, and one whose words are a heading, not a clause. */
const CLAUSES: Readonly<Record<string, string>> = {
  "V-010::IAM administrative access key and MFA policy assessment":
    "whether a user's access keys need a second factor could not be checked",
  "V-014b::Direct NodePort path not re-checked": "direct reachability of a Kubernetes NodePort is unknown",
  "V-019::Severe GuardDuty finding archived": "a severe GuardDuty finding is archived",
};

/** Warden's own words for a check; undefined for a title that stands in no table, such as one of the customer's rules. */
function labelOf(f: Pick<BoardFinding, "rule_id" | "title">): string | undefined {
  const title = observationTitle(f.rule_id, f.title);
  return CLAUSES[`${f.rule_id}::${title}`] ?? CHECK_COPY[checkKey(f.rule_id, title)]?.label;
}

/** What is wrong, as a clause: the check's plain words, or what GuardDuty says. */
export function rowWhat(f: Pick<BoardFinding, "rule_id" | "title">, many = false): string {
  if (passThroughOf(f) !== undefined) {
    const says = ALERTS[alertType(f)?.split(":")[0] ?? ""] ?? "that something is wrong here";
    return `GuardDuty says ${typeof says === "string" ? says : says[many ? 1 : 0]}`;
  }
  return labelOf(f) ?? midSentence(f.title);
}

/**
 * The same clause where no name may stand, such as "GuardDuty says a server may be mining cryptocurrency". It is made
 * only of words from the tables here. A title in no table can hold a name, so the answer is then null.
 */
export function namelessWhat(f: Pick<BoardFinding, "rule_id" | "title">): string | null {
  if (passThroughOf(f) === undefined) return labelOf(f) ?? null;
  const thing = ALERT_THINGS[alertType(f)?.split(/[:/]/)[1] ?? ""] ?? "Something";
  return rowWhat(f).replace(/\bit\b/, `${thing.charAt(0).toLowerCase()}${thing.slice(1)}`);
}

/** Why a finding matters. A check without a reason of its own has only its plain words there, which every page says. */
export function reasonOf(f: Pick<BoardFinding, "rule_id" | "title" | "why">): string {
  const why = f.why?.trim() ?? "";
  return why.toLowerCase() === `${rowWhat(f)}.`.toLowerCase() ? "" : why;
}

/** The one sentence of a finding, such as "press-kit: anyone on the internet can read this bucket." */
export function rowSentence(f: RowFinding, accounts = 1): Sentence {
  const who = rowWho(f, accounts);
  const what = rowWhat(f, aboutOf(f).total > 1);
  // "This account: this account does not ..." would say it twice.
  const same = who[0] === "This account" && what.startsWith("this account ");
  return [...who, same ? `${what.slice("this account".length)}.` : `: ${what}.`];
}

/** What a finding says on every page: its one sentence, or what Warden could not check on this scan. */
export function findingSays(f: BoardFinding, accounts = 1): Sentence {
  return isNotRechecked(f) ? gapSentence(f, accounts) : rowSentence(f, accounts);
}

/** How a gap sentence begins when Warden saw the problem before and could not look at it again. */
export const NOT_AGAIN = "Warden could not check this again. ";

/** The sentence of a check Warden could not make: what it does not know, never that all is well. */
export function gapSentence(f: RowFinding, accounts = 1): Sentence {
  const what = rowWhat(f);
  const unread = /^(.+) could not be checked$/.exec(what)?.[1];
  if (unread !== undefined) return [`Warden could not check ${unread}.`];
  if (what.endsWith(" is unknown")) return [`${what.charAt(0).toUpperCase()}${what.slice(1)}.`];
  return [NOT_AGAIN, ...rowSentence(f, accounts)];
}
