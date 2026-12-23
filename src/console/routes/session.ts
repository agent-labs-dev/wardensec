import { cognitoPasskeysAddUrl } from "../../install/urls.js";
import { GENESIS_DRAFT_FORM } from "../authority/genesis.js";
import { messagePage } from "../html.js";
import { redirect, SIGN_OUT_FORM, signOutResponse } from "../http.js";
import { ONBOARDING_REVIEW_FORM } from "../pages/onboarding.js";
import { renderNotRecorded } from "../pages/review.js";
import { renderSignInHelp } from "../pages/sign-in-help.js";
import { type DecideTarget, targetPaths } from "../review.js";
import { signInPasskeyOffer } from "../sign-in-passkey.js";
import type { Route } from "../types.js";
import { PASSKEY_WORDS } from "../words/passkeys.js";

// The session's routes, and a GET twin for every draft and decide path.

const signOut: Route = {
  method: "POST",
  pattern: /^\/signout$/,
  template: "/signout",
  role: "viewer",
  form: SIGN_OUT_FORM,
  // Under cloudflare-access there is nothing to sign out of here: the answer is the 404 any unknown path gets.
  handle: (ctx) =>
    Promise.resolve(
      signOutResponse(ctx.deps.config.config.console) ??
        messagePage(ctx, 404, "Not found", "There is nothing here at this address."),
    ),
};

const signInPasskey: Route = {
  method: "GET",
  pattern: /^\/sign-in\/passkey$/,
  template: "/sign-in/passkey",
  role: "viewer",
  handle: async (ctx) => {
    const offer = await signInPasskeyOffer(ctx);
    const cfg = ctx.deps.config.config.console;
    const { cognito_domain: cognitoDomain, client_id: clientId } = cfg.edge;
    if (offer !== "on" || !cognitoDomain || !clientId || !cfg.hostname) {
      return messagePage(
        ctx,
        404,
        offer === "off" ? PASSKEY_WORDS.sign_in_heading : "Not found",
        offer === "off" ? PASSKEY_WORDS.sign_in_off : "There is nothing here at this address.",
      );
    }
    const href = cognitoPasskeysAddUrl({
      cognitoDomain,
      clientId,
      consoleHostname: cfg.hostname,
      path: "/sign-in/passkey/return",
    });
    return messagePage(
      { ...ctx, standalone: true },
      200,
      "Add a sign-in passkey",
      "Keep your password and authenticator app.",
      {
        href,
        label: "Continue",
      },
    );
  },
};

// Only the load balancer's own OAuth callback establishes a console session. Drop any enrollment query parameters.
const signInPasskeyReturn: Route = {
  method: "GET",
  pattern: /^\/sign-in\/passkey\/return$/,
  template: "/sign-in/passkey/return",
  role: "viewer",
  handle: () => Promise.resolve(redirect("/")),
};

const signInHelp: Route = {
  method: "GET",
  pattern: /^\/sign-in-help$/,
  template: "/sign-in-help",
  role: "viewer",
  public: true,
  handle: (ctx) => Promise.resolve(renderSignInHelp(ctx.nonce)),
};

// /setup and /install belong to the Install page (pages/install.ts).

export const SESSION_ROUTES: Route[] = [signOut, signInPasskey, signInPasskeyReturn, signInHelp];

// The page a draft or decide form id belongs to, or null for any other id.
function targetOfForm(formId: string): DecideTarget | null {
  // A run request is the one draft-and-decide target left.
  const candidates: DecideTarget[] = [{ kind: "run" }];
  return (
    candidates.find((t) => {
      const paths = targetPaths(t);
      return paths.draftForm === formId || paths.decideForm === formId || formId.startsWith(`${paths.decideForm}:`);
    }) ?? null
  );
}

// A GET for the path of each POST-only route given: 405 Method Not Allowed with Allow: POST and "Nothing was sent".
export function notRecordedRoutes(posts: readonly Route[]): Route[] {
  // A path that has its own GET (a plan's sign path is also its hand-off into the signer) keeps that GET.
  const gets = new Set(posts.filter((r) => r.method === "GET").map((r) => r.pattern.source));
  return posts
    .filter((r) => r.method === "POST" && !gets.has(r.pattern.source))
    .map(
      (r): Route => ({
        method: "GET",
        pattern: r.pattern,
        template: r.template,
        role: "viewer",
        handle: (ctx) => {
          const formId = typeof r.form === "function" ? r.form(ctx.params, null) : r.form;
          const first = formId === ONBOARDING_REVIEW_FORM || formId === GENESIS_DRAFT_FORM;
          return Promise.resolve(
            renderNotRecorded(ctx, formId === undefined || first ? null : targetOfForm(formId), first),
          );
        },
      }),
    );
}
