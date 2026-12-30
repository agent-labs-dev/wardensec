import { randomBytes } from "node:crypto";

// The headers every console and signer response carries.

// A year on this host alone: no includeSubDomains and no preload, because the registrable domain may serve other
// applications that are not Warden's to pin.
export const HSTS = "max-age=31536000";

export type ReferrerPolicy = "same-origin" | "strict-origin" | "no-referrer";

export interface HeaderOptions {
  // The console sends same-origin, so its own form posts carry their Origin; the signer sends strict-origin, so its
  // reply carries the signer's origin and never a path or a fragment.
  referrerPolicy: ReferrerPolicy;
  // https://<cognito_domain> under alb-cognito: where the load balancer redirects a form whose session has ended.
  loginOrigin: string | null;
  // Where POST /signout redirects first. Browsers hold the redirects after a form post to form-action too.
  signOutOrigin?: string | null;
}

export function newNonce(): string {
  return randomBytes(18).toString("base64");
}

// style-src is 'self' rather than the response's nonce because the stylesheet is not in the response: it is one
// same-origin, content-addressed file at /a/<sha256>.css.
export function securityHeaders(nonce: string, opts: HeaderOptions): Record<string, string> {
  const origins = [...new Set([opts.loginOrigin, opts.signOutOrigin ?? null])].filter((o) => o !== null);
  const formAction = ["form-action 'self'", ...origins].join(" ");
  return {
    "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'self' 'nonce-${nonce}'; font-src 'self'; img-src data:; connect-src 'self'; ${formAction}; frame-ancestors 'none'; base-uri 'none'`,
    "referrer-policy": opts.referrerPolicy,
    "strict-transport-security": HSTS,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": "no-store",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
  };
}
