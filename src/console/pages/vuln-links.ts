import { escHtml, untrustedHtml } from "../../render/escape.js";
import { ADVISORY_WORDS } from "../words/vuln-detail.js";

// The links between the Vulnerabilities page, the advisory page and the resource page, in one place so every page draws
// an id and a handle the same way and a string outside the grammars is drawn, never linked.

const HANDLE = /^(e\/[1-9A-HJ-NP-Za-km-z]{12}|res-[A-Za-z0-9]{1,16})$/;
export const isHandle = (s: string): boolean => HANDLE.test(s);

/** The public demo's fictional ids. The feed never carries one; the label says so wherever one is shown. */
const DEMO_ID = /^WD-DEMO-\d{4}$/;
export const isDemoId = (s: string): boolean => DEMO_ID.test(s);

/** An advisory id as a link to its page, with the demo label beside a fictional one. */
export const advLink = (id: string): string =>
  `<a href="/vulnerabilities/a/${escHtml(id)}"><code>${escHtml(id)}</code></a>${
    isDemoId(id) ? ` <span class="demo-label">${escHtml(ADVISORY_WORDS.demo)}</span>` : ""
  }`;

/** A resource's drawn name as a link to its page when the handle passes the grammar. */
export const resLink = (handle: string, inner: string): string =>
  isHandle(handle) ? `<a href="/vulnerabilities/r/${escHtml(handle)}">${inner}</a>` : inner;

/**
 * What a reader calls a running thing: an image, function or machine by its short name, never a truncated ARN.
 * Anything this does not recognise is shown as written. The full name stays in the card's Details.
 */
export function shortSubject(subject: string): { readonly name: string; readonly what: string } {
  const ecr = /^arn:aws[a-z-]*:ecr:[^:]*:[0-9]{12}:repository\/(.+)$/.exec(subject);
  if (ecr !== null) return { name: ecr[1] ?? subject, what: "image" };
  const uri = /^[0-9]{12}\.dkr\.ecr\.[^/]+\/([^:@]+)(?:[:@].*)?$/.exec(subject);
  if (uri !== null) return { name: uri[1] ?? subject, what: "image" };
  const fn = /^arn:aws[a-z-]*:lambda:[^:]*:[0-9]{12}:function:([^:]+)/.exec(subject);
  if (fn !== null) return { name: fn[1] ?? subject, what: "function" };
  const ec2 = /^arn:aws[a-z-]*:ec2:[^:]*:[0-9]{12}:instance\/(.+)$/.exec(subject);
  if (ec2 !== null) return { name: ec2[1] ?? subject, what: "machine" };
  const rds = /^arn:aws[a-z-]*:rds:[^:]*:[0-9]{12}:(?:db|cluster):(.+)$/.exec(subject);
  if (rds !== null) return { name: rds[1] ?? subject, what: "database" };
  const eks = /^arn:aws[a-z-]*:eks:[^:]*:[0-9]{12}:cluster\/(.+)$/.exec(subject);
  if (eks !== null) return { name: eks[1] ?? subject, what: "cluster" };
  // Any other ARN: its resource part, the text after the type, which is the part a person named.
  const arn = /^arn:aws[a-z-]*:[a-z0-9-]+:[^:]*:[0-9]{0,12}:(?:[a-z-]+[/:])?(.+)$/.exec(subject);
  if (arn !== null) return { name: arn[1] ?? subject, what: "" };
  return { name: subject, what: "" };
}

/**
 * A resource's short name as drawn: the name as written, quarantined, then what it is in the page's own words. The
 * whole name is on the resource's page, under Full name.
 */
export function subjectHtml(subject: string): string {
  const s = shortSubject(subject);
  return `${untrustedHtml(s.name)}${s.what === "" ? "" : ` ${escHtml(s.what)}`}`;
}
