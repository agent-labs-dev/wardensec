import { canon } from "../../authority/kernel/canon.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { isObject } from "../../authority/kernel/kinds/read.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { formValue } from "../http.js";
import {
  adoptionHold,
  consoleStackNow,
  namedRelease,
  offeredAdoptFields,
  repairAdoptFields,
  stockedNow,
} from "../stocked-releases.js";
import type { AuthorityConsoleDeps, RequestContext } from "../types.js";
import { adoptionHoldWords } from "../words/version.js";
import { type ReturnRefusal, returnRefusal } from "./return-guard.js";

type Adoption =
  | { readonly ok: true; readonly fields: string }
  /** `why` is null when the posted fields are no form that Install › Version offers. */
  | { readonly ok: false; readonly why: ReturnRefusal | null };

/**
 * Whether the posted release.adopt fields can be signed now, and the fields to sign, bound to the deployment plan they
 * approve. Everything is decided from one read of the release bucket, made for this request: the page's kept read can
 * be older than a withdrawal, and two reads can disagree. A signed adoption that cannot arrive leaves the ledger ahead
 * of the installation, so the signed index must be read and in force, and must still list the exact release, also for
 * an adoption that moves no stack. A return to an older release is judged from the same read.
 */
export async function decideAdoption(
  ctx: Pick<RequestContext, "deps" | "now">,
  authority: AuthorityConsoleDeps,
  state: FoldState,
  form: URLSearchParams | null,
): Promise<Adoption> {
  const notOffered = { ok: false, why: null } as const;
  const parsed = parseStrict(formValue(form, "fields", 16 * 1024) ?? "");
  // Fail closed: a console that cannot read the release bucket offers no form, so it accepts none.
  if (!parsed.ok || !isObject(parsed.value) || authority.stocked === undefined) return notOffered;
  const posted = parsed.value;
  const target = posted.release_sha256;
  if (typeof target !== "string") return notOffered;
  const adopted = state.trust.adopted?.release_sha256 ?? null;
  const read = await stockedNow(authority, state);
  const now = ctx.now.getTime();
  const hold = adoptionHold(read, target, now);
  if (hold !== null) return { ok: false, why: { status: 409, words: adoptionHoldWords(hold, read) } };

  const fields = canon(posted);
  const repairs = form?.has("repair_commitment") === true;
  const repair = repairs ? formValue(form, "repair_commitment", 64) : null;
  if (repairs) {
    if (repair === null || repairAdoptFields(state, read) !== fields) return notOffered;
  } else {
    const stack = await consoleStackNow(ctx.deps, now);
    const release = namedRelease(posted);
    const refusal = release === null ? null : returnRefusal(state, read, stack, release, now);
    if (refusal !== null) return { ok: false, why: refusal };
    if (!offeredAdoptFields(state, read?.running ?? null, read, stack).includes(fields)) return notOffered;
  }
  // A second adoption of the adopted release turns on its ledger rules or trust files. Its plan ran before.
  if (!repairs && target === adopted) return { ok: true, fields };
  if (authority.reviewReleaseDeployment === undefined) return repairs ? notOffered : { ok: true, fields };
  const review = await authority.reviewReleaseDeployment(target).catch(() => null);
  if (repairs && (review === null || review === "legacy" || review.repair !== true || review.commitment !== repair))
    return notOffered;
  if (review === null)
    return {
      ok: false,
      why: {
        status: 409,
        words: "No deployment plan matches this release and request. Run the approved upgrade stocking step first.",
      },
    };
  if (review === "legacy") return { ok: true, fields };
  return { ok: true, fields: canon({ ...posted, deployment_intents_sha256: review.commitment }) };
}
