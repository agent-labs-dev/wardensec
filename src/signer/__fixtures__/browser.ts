import {
  createHash,
  createPublicKey,
  sign as cryptoSign,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  webcrypto,
} from "node:crypto";
// biome-ignore lint/style/noRestrictedImports: the tests run the signer's page script in a realm of its own, as a browser runs it; nothing under src/ evaluates code at run time
import { createContext, runInContext } from "node:vm";
import { inflateRawSync } from "node:zlib";
import { bodyChallenge } from "../../authority/kernel/webauthn.js";
import type { OperatorCredential } from "../../model/config.js";
import type { DecisionSignature } from "../../model/decision.js";
import { challengeFor } from "../../policy/webauthn.js";
import { assertion, type Key } from "../../testing/authority-ledger.js";
import { signerPage } from "../page.js";

// A browser small enough to read, for the signer's page script (src/signer/page.ts): a DOM with only the calls the
// script makes, WebCrypto from Node, and navigator.credentials played by a test authenticator that signs exactly as
// a platform authenticator does. The script runs in its own vm realm, so it sees none of Node's globals and nothing
// of the test's but what is handed to it here.

type Listener = (event: { type: string; target: FakeElement; key?: string; preventDefault: () => void }) => void;

export interface Submission {
  method: string;
  action: string;
  fields: Record<string, string>;
  // Field names in order, repeats included: a form that sends a field twice is not one the page built.
  names: string[];
}

export class FakeElement {
  readonly tagName: string;
  readonly children: FakeElement[] = [];
  parent: FakeElement | null = null;
  className = "";
  id = "";
  type = "";
  name = "";
  value = "";
  method = "";
  action = "";
  disabled = false;
  hidden = false;
  checked = false;
  private own = "";
  private readonly attributes = new Map<string, string>();
  private readonly listeners = new Map<string, Listener[]>();

  constructor(
    tagName: string,
    private readonly onSubmit: (form: FakeElement) => void,
  ) {
    this.tagName = tagName.toLowerCase();
  }

  get textContent(): string {
    return this.own + this.children.map((c) => c.textContent).join("");
  }

  set textContent(value: string) {
    this.own = String(value);
    for (const c of this.children) c.parent = null;
    this.children.length = 0;
  }

  appendChild(child: FakeElement): FakeElement {
    if (child.parent !== null) child.parent.children.splice(child.parent.children.indexOf(child), 1);
    child.parent = this;
    this.children.push(child);
    return child;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, String(value));
    if (name === "id") this.id = String(value);
    if (name === "class") this.className = String(value);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  addEventListener(type: string, listener: Listener): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }

  dispatch(type: string, key?: string): void {
    for (const l of this.listeners.get(type) ?? [])
      l({ type, target: this, ...(key === undefined ? {} : { key }), preventDefault: () => undefined });
  }

  click(): void {
    if (!this.disabled) this.dispatch("click");
  }

  submit(): void {
    this.onSubmit(this);
  }

  // Test helpers, not DOM: every descendant with this tag, in document order.
  all(tag: string): FakeElement[] {
    return this.children.flatMap((c) => [...(c.tagName === tag ? [c] : []), ...c.all(tag)]);
  }
}

export class FakeDocument {
  readonly body: FakeElement;
  readonly submissions: Submission[] = [];
  private readonly heard = new Map<string, (() => void)[]>();

  constructor() {
    this.body = this.createElement("body");
  }

  createElement(tag: string): FakeElement {
    return new FakeElement(tag, (form) => {
      const inputs = form.all("input");
      this.submissions.push({
        method: form.method,
        action: form.action,
        fields: Object.fromEntries(inputs.map((i) => [i.name, i.value])),
        names: inputs.map((i) => i.name),
      });
    });
  }

  addEventListener(type: string, listener: () => void): void {
    this.heard.set(type, [...(this.heard.get(type) ?? []), listener]);
  }

  dispatch(type: string): void {
    for (const l of this.heard.get(type) ?? []) l();
  }

  createElementNS(_ns: string, tag: string): FakeElement {
    return this.createElement(tag);
  }

  getElementById(id: string): FakeElement | null {
    const walk = (el: FakeElement): FakeElement | null => {
      if (el.id === id) return el;
      for (const c of el.children) {
        const found = walk(c);
        if (found !== null) return found;
      }
      return null;
    };
    return walk(this.body);
  }
}

export interface PageOptions {
  // The URL fragment without its '#'.
  hash: string;
  hostname: string;
  get?: (options: unknown) => Promise<unknown>;
  create?: (options: unknown) => Promise<unknown>;
  clipboard?: string[];
  // Where the page's clock stands. Given one, the clock and the page's timers move only by SignerTab.pass.
  now?: number;
  // A browser that never had DecompressionStream, or one that has it without raw DEFLATE.
  inflate?: "none" | "no-raw";
}

export interface SignerTab {
  document: FakeDocument;
  root: FakeElement;
  lede: FakeElement;
  // Every options object the page passed to navigator.credentials.get / create.
  gets: unknown[];
  creates: unknown[];
  // The rendered decision, as the page laid it out: heading, then label and value pairs.
  sections(): { heading: string; rows: [string, string][] }[];
  button(label: string): FakeElement | undefined;
  status(): string;
  // What the browser tells the window, and how often the page started itself again.
  fire(type: "hashchange" | "pageshow" | "focus" | "visibilitychange", event?: { persisted: boolean }): void;
  // Moves a clock the test gave the page, running the timers that fall due. A sleeping tab runs none.
  pass(ms: number, o?: { asleep: boolean }): void;
  reloads(): number;
  until(what: string, ready: () => boolean): Promise<void>;
}

function unescapeAttribute(s: string): string {
  return s
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function elementFrom(doc: FakeDocument, tag: string, attributes: string): FakeElement {
  const el = doc.createElement(tag);
  for (const m of attributes.matchAll(/([a-z-]+)="([^"]*)"/g))
    el.setAttribute(m[1] ?? "", unescapeAttribute(m[2] ?? ""));
  return el;
}

function notAllowed(): Promise<never> {
  return Promise.reject(Object.assign(new Error("The operation was not allowed."), { name: "NotAllowedError" }));
}

// Loads a page the signer served: the static elements the script looks up, then the script itself.
export function openPage(html: string, o: PageOptions): SignerTab {
  const script = /<script nonce="[^"]+">([\s\S]*)<\/script>/.exec(html)?.[1];
  const main = /<main ([^>]*)>/.exec(html)?.[1];
  const lede = /<p ([^>]*id="signer-lede"[^>]*)>/.exec(html)?.[1];
  if (script === undefined || main === undefined || lede === undefined) throw new Error("not a signer page");
  const document = new FakeDocument();
  const root = document.body.appendChild(elementFrom(document, "main", main));
  const ledeEl = root.appendChild(elementFrom(document, "p", lede));
  const gets: unknown[] = [];
  const creates: unknown[] = [];
  const navigator = {
    credentials: {
      get: (options: unknown) => {
        gets.push(options);
        return o.get === undefined ? notAllowed() : o.get(options);
      },
      create: (options: unknown) => {
        creates.push(options);
        return o.create === undefined ? notAllowed() : o.create(options);
      },
    },
    clipboard: {
      writeText: (text: string) => {
        o.clipboard?.push(text);
        return Promise.resolve();
      },
    },
  };
  let reloads = 0;
  let clock = o.now;
  let timers: { at: number; run: () => void }[] = [];
  const heard = new Map<string, ((event: unknown) => void)[]>();
  const NoRawInflate = class {
    constructor(format: string) {
      throw new TypeError(`Unsupported compression format: '${format}'`);
    }
  };
  const sandbox = {
    document,
    navigator,
    addEventListener: (type: string, listener: (event: unknown) => void) => {
      heard.set(type, [...(heard.get(type) ?? []), listener]);
    },
    location: {
      hash: `#${o.hash}`,
      hostname: o.hostname,
      reload: () => {
        reloads++;
      },
    },
    Date: class extends Date {
      static override now() {
        return clock ?? Date.now();
      }
    },
    setTimeout: (run: () => void, ms: number) => {
      if (clock === undefined) setTimeout(run, ms).unref();
      else timers.push({ at: clock + ms, run });
    },
    crypto: webcrypto,
    TextEncoder,
    TextDecoder,
    atob,
    btoa,
    ReadableStream,
    ...(o.inflate === "none"
      ? {}
      : { DecompressionStream: o.inflate === "no-raw" ? NoRawInflate : DecompressionStream }),
  };
  runInContext(script, createContext(sandbox), { timeout: 2000 });
  return {
    document,
    root,
    lede: ledeEl,
    gets,
    creates,
    sections: () =>
      root.children
        .filter((c) => c.tagName === "section" && c.className.split(" ").includes("decision"))
        .map((s) => {
          // A section's rows are the ones in front of the reader and then the ones in its "exact record" fold.
          const fold = s.children.find((c) => c.className === "exact-record");
          const lists = [s.children.find((c) => c.tagName === "dl"), fold?.children.find((c) => c.tagName === "dl")];
          const rows: [string, string][] = [];
          for (const cells of lists.map((dl) => dl?.children ?? [])) {
            for (let i = 0; i + 1 < cells.length; i += 2) {
              rows.push([cells[i]?.textContent ?? "", cells[i + 1]?.textContent ?? ""]);
            }
          }
          return { heading: s.children.find((c) => c.tagName === "h2")?.textContent ?? "", rows };
        }),
    button: (label) => root.all("button").find((b) => b.textContent === label),
    status: () =>
      root
        .all("p")
        .filter((p) => p !== ledeEl && p.getAttribute("role") === "status")
        .map((p) => p.textContent)
        .join(" | "),
    fire: (type, event) => {
      if (type === "visibilitychange") document.dispatch(type);
      for (const l of heard.get(type) ?? []) l({ type, ...event });
    },
    pass: (ms, how) => {
      if (clock === undefined) throw new Error("the page runs on the real clock");
      clock += ms;
      if (how?.asleep) return;
      const now = clock;
      const due = timers.filter((t) => t.at <= now);
      timers = timers.filter((t) => t.at > now);
      for (const t of due) t.run();
    },
    reloads: () => reloads,
    until: async (what, ready) => {
      for (let i = 0; i < 400; i++) {
        if (ready()) return;
        await new Promise((resolve) => setTimeout(resolve, 5));
      }
      throw new Error(`the page never reached: ${what}`);
    },
  };
}

/**
 * The clock of a person who opens a record as it is drafted; undefined for a text with no time in it. A Defend
 * confirmation carries only its act's deadline, a quarter of an hour after a standard act is drafted.
 */
export function draftedAt(text: unknown): number | undefined {
  try {
    const b = JSON.parse(String(text)) as { created?: string; not_after?: string };
    const at = b.created === undefined ? Date.parse(String(b.not_after)) - 15 * 60_000 : Date.parse(b.created);
    return Number.isNaN(at) ? undefined : at;
  } catch {
    return undefined;
  }
}

/** The record a link carries, inflated when the link is compressed. */
function linkedBody(fragment: string): string | undefined {
  const link = JSON.parse(Buffer.from(fragment, "base64url").toString("utf8")) as { body?: string; bodyz?: string };
  return link.bodyz === undefined ? link.body : inflateRawSync(Buffer.from(link.bodyz, "base64url")).toString("utf8");
}

/** Render the link a production draft handed out, as an approver's tab does the moment it is drafted. */
export async function openDraftWarrant(fragment: string, instanceId: string): Promise<SignerTab> {
  const hostname = "sign.wardensec.example.com";
  const tab = openPage(
    signerPage({
      page: "warrant",
      nonce: "bm9uY2U=",
      consoleOrigin: "https://wardensec.example.com",
      instanceId,
      signingHostname: hostname,
    }),
    { hash: fragment, hostname, now: draftedAt(linkedBody(fragment)) },
  );
  await tab.until("the warrant or refusal", () => tab.sections().length > 0 || tab.lede.className.includes("error"));
  return tab;
}

/** Follow the actual warrant link at `now` and answer its challenge with the key enrolled in the ledger. */
export async function openLedgerWarrant(
  html: string,
  instanceId: string,
  key: Key,
  now: number,
): Promise<{ tab: SignerTab; body: string }> {
  const href = /href="(https:\/\/[^"]+\/warrant#[A-Za-z0-9_-]+)"/.exec(html)?.[1];
  if (href === undefined) throw new Error("Missing draft warrant");
  const url = new URL(href);
  const hash = url.hash.slice(1);
  const { body } = JSON.parse(Buffer.from(hash, "base64url").toString("utf8")) as { body: string };
  const tab = openPage(
    signerPage({
      page: "warrant",
      nonce: "bm9uY2U=",
      consoleOrigin: "https://wardensec.example.com",
      instanceId,
      signingHostname: url.hostname,
    }),
    {
      hash,
      hostname: url.hostname,
      now,
      get: (options) => {
        const pk = (options as { publicKey: { challenge: unknown } }).publicKey;
        if (bytesOf(pk.challenge).toString("base64url") !== bodyChallenge(body))
          throw new Error("Unexpected body challenge");
        const sig = assertion(key, body);
        return Promise.resolve({
          type: "public-key",
          rawId: arrayBuffer(key.id),
          response: {
            authenticatorData: arrayBuffer(Buffer.from(sig.authenticator_data, "base64url")),
            clientDataJSON: arrayBuffer(Buffer.from(sig.client_data_json, "base64url")),
            signature: arrayBuffer(Buffer.from(sig.signature, "base64url")),
          },
        });
      },
    },
  );
  await tab.until("the warrant or refusal", () => tab.sections().length > 0 || tab.lede.className.includes("error"));
  return { tab, body };
}

// The bytes of a typed array from the page's realm.
export function bytesOf(view: unknown): Buffer {
  const v = view as { buffer: ArrayBuffer; byteOffset: number; byteLength: number };
  return Buffer.from(v.buffer, v.byteOffset, v.byteLength);
}

function arrayBuffer(bytes: Buffer): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export interface TestAuthenticator {
  email: string;
  credential: OperatorCredential;
  // An assertion over a body hash, as the signer's page would obtain one: for tests that post to the console directly.
  sign(hash: string, over?: { rp?: string; origin?: string; flags?: number }): DecisionSignature;
  // navigator.credentials.get: signs the page's challenge for the page's rpId and origin, as a browser reports them.
  get(options: unknown): Promise<unknown>;
}

// A P-256 platform authenticator for one operator: user present and verified, a zero sign count.
export function testAuthenticator(email: string, rpId: string): TestAuthenticator {
  return authenticatorFor({
    email,
    id: randomBytes(24).toString("base64url"),
    alg: -7,
    pair: generateKeyPairSync("ec", { namedCurve: "P-256" }),
    rpId,
  });
}

export function ledgerAuthenticator(key: Key, rpId: string): TestAuthenticator {
  return authenticatorFor({
    email: "",
    id: key.credential_id,
    alg: -7,
    pair: { publicKey: createPublicKey(key.priv), privateKey: key.priv },
    rpId,
    flags: 0x05 | (key.synced ? 0x08 : 0) | (key.synced && key.bs ? 0x10 : 0),
  });
}

interface AuthenticatorParts {
  email: string;
  id: string;
  alg: number;
  pair: { publicKey: KeyObject; privateKey: KeyObject };
  rpId: string;
  flags?: number;
}

// One key that answers assertions, whichever way it was made: enrolled in the signed ledger, or created by the
// registration ceremony a moment ago. Both have to sign for the same relying party, so both are this.
function authenticatorFor({ email, id, alg, pair, rpId, flags = 0x05 }: AuthenticatorParts): TestAuthenticator {
  const sign = (data: Buffer) =>
    alg === -8 ? cryptoSign(null, data, pair.privateKey) : cryptoSign("sha256", data, pair.privateKey);
  const assert = (challenge: string, over: { rp?: string; origin?: string; flags?: number } = {}) => {
    const auth = Buffer.concat([
      createHash("sha256")
        .update(over.rp ?? rpId)
        .digest(),
      Buffer.from([over.flags ?? flags]),
      Buffer.alloc(4),
    ]);
    const client = Buffer.from(
      JSON.stringify({ type: "webauthn.get", challenge, origin: over.origin ?? `https://${over.rp ?? rpId}` }),
    );
    const data = Buffer.concat([auth, createHash("sha256").update(client).digest()]);
    return { auth, client, signature: sign(data) };
  };
  return {
    email,
    credential: {
      id,
      alg: alg as -7 | -8 | -257,
      public_key: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
      label: "Test key",
      added: "2026-09-11",
    },
    sign(hash, over) {
      const a = assert(challengeFor(hash), over);
      return {
        credential_id: id,
        authenticator_data: a.auth.toString("base64url"),
        client_data_json: a.client.toString("base64url"),
        signature: a.signature.toString("base64url"),
      };
    },
    get(options) {
      const pk = (options as { publicKey: { challenge: unknown; rpId: string } }).publicKey;
      const a = assert(bytesOf(pk.challenge).toString("base64url"), { rp: pk.rpId });
      return Promise.resolve({
        type: "public-key",
        rawId: arrayBuffer(Buffer.from(id, "base64url")),
        response: {
          authenticatorData: arrayBuffer(a.auth),
          clientDataJSON: arrayBuffer(a.client),
          signature: arrayBuffer(a.signature),
        },
      });
    },
  };
}

// CBOR, only as much as an attestation object needs: definite-length integers, byte and text strings, and maps. It
// is written here and read in src/policy/webauthn.ts, so the encoder a test uses and the decoder the scanner uses are
// two independent pieces of code and a test cannot pass by sharing a mistake with the thing it checks.
function cborHead(major: number, value: number): Buffer {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value < 256) return Buffer.from([(major << 5) | 24, value]);
  if (value < 65536) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(value, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(value, 1);
  return b;
}

export function cborInt(n: number): Buffer {
  return n < 0 ? cborHead(1, -1 - n) : cborHead(0, n);
}

export function cborBytes(value: Buffer): Buffer {
  return Buffer.concat([cborHead(2, value.length), value]);
}

export function cborText(value: string): Buffer {
  return Buffer.concat([cborHead(3, Buffer.byteLength(value)), Buffer.from(value, "utf8")]);
}

export function cborMap(entries: readonly (readonly [Buffer, Buffer])[]): Buffer {
  return Buffer.concat([cborHead(5, entries.length), ...entries.map(([k, v]) => Buffer.concat([k, v]))]);
}

function jwkBytes(value: string | undefined): Buffer {
  return Buffer.from(value ?? "", "base64url");
}

// The COSE key an authenticator puts in its attested credential data.
function coseKey(key: KeyObject, alg: number): Buffer {
  const jwk = key.export({ format: "jwk" }) as { x?: string; y?: string; n?: string; e?: string };
  if (alg === -8) {
    return cborMap([
      [cborInt(1), cborInt(1)],
      [cborInt(3), cborInt(-8)],
      [cborInt(-1), cborInt(6)],
      [cborInt(-2), cborBytes(jwkBytes(jwk.x))],
    ]);
  }
  if (alg === -257) {
    return cborMap([
      [cborInt(1), cborInt(3)],
      [cborInt(3), cborInt(-257)],
      [cborInt(-1), cborBytes(jwkBytes(jwk.n))],
      [cborInt(-2), cborBytes(jwkBytes(jwk.e))],
    ]);
  }
  return cborMap([
    [cborInt(1), cborInt(2)],
    [cborInt(3), cborInt(alg)],
    [cborInt(-1), cborInt(1)],
    [cborInt(-2), cborBytes(jwkBytes(jwk.x))],
    [cborInt(-3), cborBytes(jwkBytes(jwk.y))],
  ]);
}

export interface FakeRegistrar extends TestAuthenticator {
  spki: Buffer;
  // navigator.credentials.create for the registration page: the ceremony a platform authenticator performs, with the
  // clientDataJSON and the CBOR attestation object the scanner parses.
  create(options: unknown): Promise<unknown>;
}

// `backup` sets the authenticator's backup flags in the ceremony: BE (0x08) for a passkey a password manager or keychain
// syncs, and BS (0x10) once a copy has been backed up. A device-bound key, the default, sets neither.
export interface RegistrarFlags {
  backupEligible?: boolean;
  backedUp?: boolean;
}

export function fakeRegistrar(
  alg: number = -7,
  rpId = "sign.wardensec.example.com",
  backup: RegistrarFlags = {},
): FakeRegistrar {
  const pair =
    alg === -8
      ? generateKeyPairSync("ed25519")
      : alg === -257
        ? generateKeyPairSync("rsa", { modulusLength: 2048 })
        : generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = pair.publicKey.export({ type: "spki", format: "der" });
  const id = randomBytes(20).toString("base64url");
  const assertionFlags = 0x05 | (backup.backupEligible === true ? 0x08 : 0) | (backup.backedUp === true ? 0x10 : 0);
  const device = authenticatorFor({ email: "", id, alg, pair, rpId, flags: assertionFlags });
  return {
    ...device,
    spki,
    create(options) {
      const pk = (options as { publicKey: { challenge: unknown; rp?: { id?: string } } }).publicKey;
      const client = Buffer.from(
        JSON.stringify({
          type: "webauthn.create",
          challenge: bytesOf(pk.challenge).toString("base64url"),
          origin: `https://${rpId}`,
        }),
      );
      const credentialId = Buffer.from(id, "base64url");
      const authData = Buffer.concat([
        createHash("sha256").update(rpId).digest(),
        // User present, user verified, attested credential data, and the backup flags asked for.
        Buffer.from([0x45 | (backup.backupEligible === true ? 0x08 : 0) | (backup.backedUp === true ? 0x10 : 0)]),
        Buffer.alloc(4),
        Buffer.alloc(16),
        Buffer.from([credentialId.length >> 8, credentialId.length & 0xff]),
        credentialId,
        coseKey(pair.publicKey, alg),
      ]);
      const attestation = cborMap([
        [cborText("fmt"), cborText("none")],
        [cborText("attStmt"), cborMap([])],
        [cborText("authData"), cborBytes(authData)],
      ]);
      return Promise.resolve({
        type: "public-key",
        rawId: arrayBuffer(credentialId),
        response: {
          clientDataJSON: arrayBuffer(client),
          attestationObject: arrayBuffer(attestation),
          getPublicKey: () => arrayBuffer(spki),
          getPublicKeyAlgorithm: () => alg,
          getAuthenticatorData: () => arrayBuffer(authData),
        },
      });
    },
  };
}

// navigator.credentials.get across several devices: the registration page asks twice, once for the key it has just
// made and once for a key the operator already holds, and each call names the credential it wants.
export function credentialsOfDevices(devices: readonly TestAuthenticator[]): (options: unknown) => Promise<unknown> {
  return (options) => {
    const allow = (options as { publicKey: { allowCredentials?: { id: unknown }[] } }).publicKey.allowCredentials ?? [];
    const wanted = allow.map((c) => bytesOf(c.id).toString("base64url"));
    const device = devices.find((d) => wanted.includes(d.credential.id));
    return device === undefined ? notAllowed() : device.get(options);
  };
}
