import { enrol } from "../enrol.js";
import { renderPasskeys } from "../pages/passkeys.js";
import { REVOKE_FORM, registerFormFrom } from "../review.js";
import type { Route } from "../types.js";

// The passkey routes.

export const PASSKEY_ROUTES: Route[] = [
  {
    method: "GET",
    pattern: /^\/passkeys$/,
    template: "/passkeys",
    role: "keeper",
    handle: (ctx) => renderPasskeys(ctx),
  },
  {
    method: "POST",
    pattern: /^\/passkeys\/register$/,
    template: "/passkeys/register",
    role: "keeper",
    origin: "signer",
    form: (_p, form) => registerFormFrom(form),
    handle: (ctx) => enrol(ctx),
  },
  {
    method: "POST",
    pattern: /^\/passkeys\/revoke$/,
    template: "/passkeys/revoke",
    role: "keeper",
    origin: "signer",
    form: REVOKE_FORM,
    handle: (ctx) => enrol(ctx),
  },
];
