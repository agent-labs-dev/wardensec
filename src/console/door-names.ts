import type { FoldState } from "../authority/kernel/fold.js";
import { viewersWaiting } from "../authority/viewers-waiting.js";
import { type DoorRow, keeperDoor, OWNER_DOOR, personDoor } from "../gate/door.js";
import { edgeArnParts, hubAccountOf, STATE_BUCKET_PATTERN, type WardenConfig } from "../model/config.js";
import { escHtml } from "../render/escape.js";
import { DOOR_WORDS } from "./words/install.js";

const DEFAULT_SESSION_HOURS = 8;
const COGNITO_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface DoorNamesOptions {
  readonly rows?: readonly DoorRow[];
  readonly ownerEmail?: string | null;
}

function founderDisplay(state: FoldState | null): string {
  if (state === null) return DOOR_WORDS.owner;
  const founder =
    state.roster.keepers.find((k) => k.confirmed_seq === 0 && k.accept === null) ?? state.roster.keepers[0];
  return founder?.display ?? DOOR_WORDS.owner;
}

/**
 * Display names for door users: `wd-<keeper_id>` from the roster, `wd-p_<hmac>` from the people list, and the initial
 * owner keyed by its internal pool username, invited e-mail, or Cognito UUID without seeding an absent row.
 */
export function doorNames(state: FoldState | null, options: DoorNamesOptions = {}): Map<string, string> {
  const names = new Map<string, string>();
  if (state !== null) {
    for (const k of [...state.roster.keepers, ...state.roster.invites]) names.set(keeperDoor(k.keeper_id), k.display);
    for (const p of [...viewersWaiting(state), ...state.people]) {
      names.set(personDoor(p.email_hmac), p.display);
    }
  }
  const ownerLabel = founderDisplay(state);
  const ownerEmail = options.ownerEmail?.trim().toLowerCase() ?? null;
  if (ownerEmail !== null && ownerEmail !== "") {
    names.set(ownerEmail, ownerLabel);
  }
  for (const row of options.rows ?? []) {
    const username = row.username.toLowerCase();
    if (username === OWNER_DOOR || COGNITO_UUID.test(username)) names.set(username, ownerLabel);
  }
  return names;
}

function parseSessionHours(raw: string | null | undefined): number | null {
  if (raw === undefined || raw === null || !/^[0-9]{1,2}$/.test(raw)) return null;
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 && n <= 24 ? n : null;
}

/** Configured console session length in hours, from the signed edge parameter, genesis, or console config. */
export function sessionHoursOf(state: FoldState | null, fallback = DEFAULT_SESSION_HOURS): number {
  const signed = state?.install_records.params.find((p) => p.stack === "edge" && p.name === "SessionHours")?.shown;
  const fromSigned = parseSessionHours(signed);
  if (fromSigned !== null) return fromSigned;
  const fromGenesis = parseSessionHours(
    state?.genesis?.params.find((p) => p.stack === "edge" && p.name === "SessionHours")?.shown,
  );
  if (fromGenesis !== null) return fromGenesis;
  return Number.isInteger(fallback) && fallback >= 1 && fallback <= 24 ? fallback : DEFAULT_SESSION_HOURS;
}

/** Plain sentence stating how long a console sign-in lasts. */
export function sessionHoursSentence(hours: number): string {
  return `You stay signed in for ${hours} ${hours === 1 ? "hour" : "hours"}.`;
}

/** Authenticated install identity summary for the Door reference section (never shown unauthenticated). */
export function doorIdentityHtml(cfg: WardenConfig): string {
  const bucketMatch = STATE_BUCKET_PATTERN.exec(cfg.state.bucket);
  const installId = bucketMatch?.[2] ?? cfg.instance_id;
  const edge = cfg.console.edge;
  const albParts = typeof edge.alb_arn === "string" ? edgeArnParts(edge.alb_arn) : null;
  const account = hubAccountOf(cfg.state.bucket) ?? albParts?.account ?? null;
  const region = albParts?.region ?? edge.user_pool_id?.split("_")[0] ?? null;
  const facts: string[] = [`<li>Install: <code>${escHtml(installId)}</code></li>`];
  if (account !== null) facts.push(`<li>AWS account ending in <code>••••${escHtml(account.slice(-4))}</code></li>`);
  if (region !== null) facts.push(`<li>AWS Region: <code>${escHtml(region)}</code></li>`);
  if (cfg.console.hostname)
    facts.push(`<li>Console address: <code>${escHtml(`https://${cfg.console.hostname}/`)}</code></li>`);
  if (edge.cognito_domain) facts.push(`<li>Sign-in host: <code>${escHtml(edge.cognito_domain)}</code></li>`);
  return `<ul>${facts.join("")}</ul>`;
}
