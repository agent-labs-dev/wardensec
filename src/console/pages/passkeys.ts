import { KEY_CLASS_LABELS, KEY_CLASS_NEEDS, SPARE_BUTTON } from "../../authority/words/keyclass.js";
import type { CredentialKeyFacts } from "../../model/enrolment.js";
import { spkiFingerprint } from "../../policy/enrolments.js";
import { escHtml } from "../../render/dashboard.js";
import { AUTHORITY_DRAFT_FORM } from "../authority/draft.js";
import { newEnrolChallenge, newEnrolNonce } from "../enrol.js";
import { shell } from "../html.js";
import { html } from "../http.js";
import { type EnrolHandoff, enrolLink, HANDOFF_TTL_MS, REVOKE_FORM, type Refusal, registerFormFor } from "../review.js";
import { signInPasskeyOffer } from "../sign-in-passkey.js";
import { signingKeysOf } from "../signing-keys.js";
import type { ConsoleResponse, RequestContext } from "../types.js";
import { PASSKEY_WORDS } from "../words/passkeys.js";
import { isoDateTimeWords, isoDateWords } from "../words/when.js";
import { draftForm } from "./keepers.js";

// GET /passkeys: the passkeys this operator holds, where each came from, when it last signed
// something, and the two things a person can do about one — register another device, or remove one.

export { spkiFingerprint };

// The kind of each passkey, in the words, 2.4: a label and the one sentence that says what someone would need to sign
// as this keeper.
export const KEY_CLASS_WORDS = {
  synced: { label: KEY_CLASS_LABELS.synced, sentence: KEY_CLASS_NEEDS.synced },
  device_bound: { label: KEY_CLASS_LABELS.device_bound, sentence: KEY_CLASS_NEEDS.device_bound },
  attested_hardware: { label: KEY_CLASS_LABELS.attested_hardware, sentence: KEY_CLASS_NEEDS.attested_hardware },
  unknown: {
    label: "Not recorded",
    sentence: "This key was added before registrations were recorded, so Warden cannot say what kind of passkey it is.",
  },
} as const;

function kindCell(
  key: (Pick<CredentialKeyFacts, "key_class"> & Partial<Pick<CredentialKeyFacts, "backed_up">>) | null,
  enrolledAt: string | null,
): string {
  const words = KEY_CLASS_WORDS[key?.key_class ?? "unknown"];
  // BS informs and never refuses: a synced key a provider had already backed up says since when.
  const backed = key?.backed_up === true && enrolledAt !== null ? ` · backed up since ${isoDateWords(enrolledAt)}` : "";
  return `${escHtml(words.label)}${escHtml(backed)}<br><span class="muted">${escHtml(words.sentence)}</span>`;
}

const ALG_NAME: Readonly<Record<string, string>> = { "-7": "ES256 (P-256)", "-8": "Ed25519", "-257": "RS256" };

// The fingerprint as a person compares it: four groups of four, so two screens can be checked against each other
// without reading sixty-four characters in a row.
export function groupedFingerprint(fingerprint: string): string {
  return (fingerprint.slice(0, 16).match(/.{1,4}/g) ?? []).join(" ");
}

export interface PasskeysOptions {
  // A refusal from the register or remove route, shown on this page rather than on a page of its own: the operator
  // stays where the list is, and the sentence names the next step.
  error?: Refusal;
}

function when(iso: string): string {
  if (/^[0-9]{4}-[0-9]{2}-[0-9]{2}T/.test(iso)) return isoDateTimeWords(iso);
  return /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(iso) ? isoDateWords(iso) : iso;
}

interface Row {
  id: string;
  label: string | null;
  alg: number;
  added: string;
  fingerprint: string;
  kind: string;
  source: string;
  lastUsed: string;
  removeHref: string | null;
}

// The page's own script: the optimistic row, and the mark for the device being read right now.
const PASSKEYS_JS = `(function () {
  'use strict';
  var list = document.getElementById('passkey-rows');
  var start = document.getElementById('register-start');
  var KEY = 'wardensec.passkeys.thisDevice';
  function held() {
    try { return JSON.parse(localStorage.getItem(KEY) || '[]'); } catch (e) { return []; }
  }
  function remember(id) {
    try {
      var all = held();
      if (all.indexOf(id) < 0) all.push(id);
      localStorage.setItem(KEY, JSON.stringify(all.slice(-16)));
    } catch (e) { /* a browser with storage turned off shows no mark, which is the honest answer */ }
  }
  var justEnrolled = document.getElementById('just-enrolled');
  if (justEnrolled) remember(justEnrolled.getAttribute('data-credential') || '');
  var mine = held();
  var rows = list ? list.getElementsByTagName('tr') : [];
  for (var i = 0; i < rows.length; i++) {
    var id = rows[i].getAttribute('data-credential');
    var mark = rows[i].getElementsByClassName('this-device')[0];
    if (id && mark && mine.indexOf(id) >= 0) mark.textContent = 'this device';
  }
  if (!start || !list) return;
  start.addEventListener('click', function () {
    // The row appears before the tab leaves for the signer, so the list never looks as though nothing happened.
    // It resolves into a real row when the signed result comes back, and into a named error on this same page
    // when it does not.
    var row = document.createElement('tr');
    row.className = 'registering';
    var cells = ['Waiting for your device', '-', '-', '-', '', 'on the signing page'];
    for (var c = 0; c < cells.length; c++) {
      var cell = document.createElement('td');
      cell.textContent = cells[c];
      row.appendChild(cell);
    }
    list.appendChild(row);
  });
})();`;

export async function renderPasskeys(ctx: RequestContext, options: PasskeysOptions = {}): Promise<ConsoleResponse> {
  const cfg = ctx.deps.config.config;
  const email = ctx.identity.email;
  const signing = cfg.console.signing_hostname ?? null;
  const set = await ctx.deps.store.enrolments();
  const keys = await signingKeysOf(ctx);
  const credentials = keys.listed;
  const every = keys.all.map((c) => c.id);
  // A keeper only the ledger knows: this page's register and remove go through the older enrolment ledger, which
  // refuses anyone the operators file does not list, so the page points at the ledger's own flow instead.
  const ledgerOnly = keys.roster.length > 0 && !keys.operator;
  const enrolledHere = new Map(set.enrolled.map((e) => [e.credential.id, e]));

  // Principle 7: "Last used" is what the authority ledger shows. "never" only where the whole window was read and the
  // key signed nothing in it; a read that failed or stopped short says "not measured".
  const used = await ctx.deps.authority?.lastUsed?.().catch(() => null);
  const lastUsedCell = (id: string): string => {
    if (used === undefined || used === null) return "not measured";
    const at = used.at.get(id);
    if (at !== undefined) return when(at);
    const registered = used.firstRegistration?.get(id);
    if (registered !== undefined) return `Registered ${when(registered)}`;
    return used.complete ? "never" : "not measured";
  };

  const nonce = newEnrolNonce();
  const created = ctx.now.toISOString();
  const handoff = (over: Partial<EnrolHandoff>): EnrolHandoff => ({
    v: 1,
    kind: "enroll_credential",
    intent: "",
    instance_id: cfg.instance_id,
    created,
    actor: email,
    actor_sub: ctx.identity.key,
    nonce,
    note: "Registered on the console's Passkeys page.",
    ...over,
  });

  // The ledger's own keys first: genesis made the founder's, and the ledger, not this page, adds or removes them.
  const rosterRows: Row[] = keys.roster.map((k) => ({
    id: k.credential.id,
    label: k.label,
    alg: k.credential.alg,
    added: k.enrolled_seq === 0 ? "at the first signature" : "in the signed record",
    fingerprint: spkiFingerprint(k.credential.public_key),
    lastUsed: lastUsedCell(k.credential.id),
    kind: kindCell({ key_class: k.key_class }, null),
    source: k.enrolled_seq === 0 ? "the first signed record" : "the signed record",
    removeHref: null,
  }));
  const listedRows: Row[] = credentials.map((credential) => {
    const enrolled = enrolledHere.get(credential.id);
    const fingerprint = spkiFingerprint(credential.public_key);
    return {
      id: credential.id,
      label: credential.label ?? null,
      alg: credential.alg,
      added: when(credential.added),
      fingerprint,
      lastUsed: lastUsedCell(credential.id),
      kind: kindCell(enrolled?.key ?? null, enrolled?.created ?? null),
      source:
        enrolled === undefined
          ? "added before registrations were recorded"
          : enrolled.first
            ? "first, on this console"
            : "on this console",
      removeHref:
        signing === null || ledgerOnly
          ? null
          : enrolLink(
              signing,
              handoff({
                kind: "revoke_credential",
                note: "Removed on the console's Passkeys page.",
                nonce: newEnrolNonce(),
                intent: ctx.deps.intents.issue(ctx.identity.key, REVOKE_FORM, ctx.now.getTime(), HANDOFF_TTL_MS),
                credential_id: credential.id,
                spki_fingerprint: fingerprint,
                // Every passkey this operator holds: the signer asks one of the others to sign the removal, and refuses
                // outright where this is the only one, because no other device could.
                exclude: every,
                ...(credential.label === undefined ? {} : { label: credential.label }),
              }),
            ),
    };
  });
  const rows = [...rosterRows, ...listedRows];

  const listed =
    rows.length === 0 && keys.unread
      ? `<p class="bad">${escHtml(PASSKEY_WORDS.ledger_unread)}</p>`
      : rows.length === 0
        ? '<p class="muted">You hold no passkey yet, so you cannot sign a decision. Register this device below.</p>'
        : `<div class="scroll"><table class="passkeys-table"><thead><tr><th>Device</th><th>Kind of passkey</th><th>Added</th><th>Last used</th><th aria-label="This device"></th><th>Where it came from</th></tr></thead><tbody id="passkey-rows">${rows
            .map(
              (r) =>
                `<tr data-credential="${escHtml(r.id)}"><td>${escHtml(r.label ?? "Unnamed passkey")}<br><code class="muted">${escHtml(groupedFingerprint(r.fingerprint))}</code></td><td>${r.kind}</td><td>${escHtml(r.added)}</td><td>${escHtml(r.lastUsed)}</td><td><span class="this-device"></span></td><td>${escHtml(r.source)} · ${escHtml(ALG_NAME[String(r.alg)] ?? String(r.alg))}${
                  r.removeHref === null ? "" : ` · <a href="${escHtml(r.removeHref)}">Remove</a>`
                }</td></tr>`,
            )
            .join("")}</tbody></table></div>`;

  // A key the ledger withdrew is shown with its reason, so a passkey that stopped working has a page that explains it.
  const mineRevoked = set.revoked.filter((r) => r.actor === email);
  const removed =
    mineRevoked.length === 0
      ? ""
      : `<div class="card"><h2>Removed</h2><p class="muted">A removal is permanent: the same key cannot be enrolled again. Register a new passkey on the device instead.</p><div class="scroll"><table><thead><tr><th>Removed</th><th>Note</th><th>Fingerprint</th></tr></thead><tbody>${mineRevoked
          .map(
            (r) =>
              `<tr><td>${escHtml(when(r.created))}</td><td>${escHtml(r.note)}</td><td><code>${escHtml(groupedFingerprint(r.spki_fingerprint))}</code></td></tr>`,
          )
          .join("")}</tbody></table></div></div>`;

  const first = every.length === 0 && !set.enrolled.some((e) => e.actor === email);
  const registerChallenge = newEnrolChallenge();
  const registerLink =
    signing === null
      ? null
      : enrolLink(
          signing,
          handoff({
            intent: ctx.deps.intents.issue(
              ctx.identity.key,
              registerFormFor(registerChallenge),
              ctx.now.getTime(),
              HANDOFF_TTL_MS,
            ),
            challenge: registerChallenge,
            first,
            exclude: every,
          }),
        );
  const broken =
    set.broken === null
      ? ""
      : `<p class="bad">The credential ledger did not verify (${escHtml(set.broken.why)}), so no passkey can be registered until it is fixed. The next run reports it.</p>`;
  const register =
    signing === null
      ? '<p class="bad">console.signing_hostname is not set, so no passkey can be registered. Set it in the config and redeploy.</p>'
      : ledgerOnly
        ? `<p id="ledger-passkeys">${escHtml(PASSKEY_WORDS.ledger_only)} <a href="/settings#your-passkeys">${escHtml(PASSKEY_WORDS.ledger_only_link)}</a>.</p>${
            ctx.role === "viewer"
              ? ""
              : draftForm(
                  "credential.add",
                  "root",
                  {},
                  ctx.deps.intents.issue(ctx.identity.key, AUTHORITY_DRAFT_FORM, ctx.now.getTime()),
                  SPARE_BUTTON,
                  PASSKEY_WORDS.ledger_only_where,
                )
          }`
        : registerLink === null
          ? ""
          : `<p><a class="button" id="register-start" href="${escHtml(registerLink)}">Register this device</a></p><p class="muted">${escHtml(
              first
                ? `Registration opens ${signing}. This is your first passkey, so it is recorded against your own signed sign-in and reported in the next digest: a first passkey is the one enrolment nobody else can authorize for you.`
                : `Registration opens ${signing}. Your device makes the key, and a passkey you already hold authorizes it — so a console that had been tampered with could not add a key to your name.`,
            )}</p>`;

  const enrolledId = ctx.req.query.get("enrolled");
  const justEnrolled = set.enrolled.find((e) => e.id === enrolledId && e.actor === email);
  const marker =
    justEnrolled === undefined
      ? ""
      : `<span id="just-enrolled" hidden data-credential="${escHtml(justEnrolled.credential.id)}"></span>`;
  const flash: { kind: "ok" | "error"; text: string } | undefined =
    options.error !== undefined
      ? { kind: "error", text: options.error.text }
      : justEnrolled !== undefined
        ? { kind: "ok", text: "Passkey registered. It can sign decisions from the next run." }
        : ctx.req.query.get("removed") !== null
          ? { kind: "ok", text: "Passkey removed. It signs nothing from the next run, and cannot be enrolled again." }
          : undefined;

  const signInOffer = await signInPasskeyOffer(ctx);
  const signInCard =
    signInOffer === "on"
      ? `<div class="card"><h2>${escHtml(PASSKEY_WORDS.sign_in_heading)}</h2><p><a class="button" href="/sign-in/passkey">${escHtml(PASSKEY_WORDS.sign_in_action)}</a></p><p class="muted">${escHtml(PASSKEY_WORDS.sign_in_note)}</p></div>`
      : signInOffer === "off"
        ? `<div class="card"><h2>${escHtml(PASSKEY_WORDS.sign_in_heading)}</h2><p class="muted">${escHtml(PASSKEY_WORDS.sign_in_off)}</p></div>`
        : "";
  const registrationTitle = every.length > 0 ? SPARE_BUTTON : PASSKEY_WORDS.registration;
  const body = `<h1>Passkeys</h1>${marker}${broken}<div class="card"><h2>Your passkeys</h2>${listed}</div><div class="card"><h2>${escHtml(registrationTitle)}</h2>${register}</div>${signInCard}${removed}<script nonce="${ctx.nonce}">${PASSKEYS_JS}</script>`;
  return html(
    options.error?.status ?? 200,
    shell({
      title: "Passkeys",
      nonce: ctx.nonce,
      instance: cfg.instance_id,
      role: ctx.role,
      active: "passkeys",
      body,
      ...(flash === undefined ? {} : { flash }),
    }),
  );
}
