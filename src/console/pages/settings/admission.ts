import type { FoldState } from "../../../authority/kernel/fold.js";
import { admissionParameter } from "../../../install/cidr-patterns.js";
import { admissionWords } from "../../../install/console-admission.js";
import { escHtml } from "../../../render/html-escape.js";
import { paramRows, settingsHold } from "../../authority/params-form.js";
import { takeDisplayReadFailure } from "../../display-reads.js";
import { captureRead, readConsoleAdmission, readFailedBadge, readProvenanceText } from "../../model/read-model.js";
import type { RequestContext } from "../../types.js";
import { ADMISSION_WORDS, PARAMS_FORM_WORDS, paramLabel } from "../../words/params.js";
import { changeWords, parameterChangeForm } from "../params.js";
import type { RowAccess } from "./row.js";

export async function admissionSettings(ctx: RequestContext, state: FoldState, access: RowAccess): Promise<string> {
  const loadStack = ctx.deps.hubParameterStack;
  const read = await readConsoleAdmission(ctx.now, loadStack === undefined ? undefined : () => loadStack(true));
  const begin = `<section aria-labelledby="console-admission"><h3 id="console-admission">${escHtml(ADMISSION_WORDS.title)}</h3>`;
  if (read.kind !== "ok") {
    const failure = read.kind === "failed" ? readFailedBadge(read) : ADMISSION_WORDS.readUnavailable;
    return `${begin}<p class="warn">${escHtml(failure)}</p></section>`;
  }
  const value = read.value;
  const source = `<p class="muted">${escHtml(readProvenanceText(read))}.</p>`;
  const summary = admissionWords(value)
    .map((line) => `<p>${escHtml(line)}</p>`)
    .join("");
  if (access.kind !== "keeper" || state.degraded !== null) return `${begin}${summary}${source}</section>`;
  const hold = settingsHold(ctx.deps.authority, state);
  if (hold !== null)
    return `${begin}${summary}${source}<p class="warn" data-params-held>${escHtml(PARAMS_FORM_WORDS[hold])}</p></section>`;
  const release = state.trust.adopted?.release_sha256;
  const load = ctx.deps.authority?.paramsManifest;
  const manifest = await captureRead(
    "authority.paramsManifest",
    ctx.now,
    release === undefined || load === undefined ? undefined : () => load(release),
  );
  if (manifest.kind !== "ok") {
    const notice =
      manifest.kind === "failed" ? (takeDisplayReadFailure(manifest.source) ?? readFailedBadge(manifest)) : null;
    return `${begin}${summary}${source}${notice ? `<p class="warn">${escHtml(notice)}</p>` : ""}</section>`;
  }
  const rows = paramRows(manifest.value, state, ctx.deps.config.hosting, new Set(["edge"])).filter(
    (row) =>
      row.stack === "edge" &&
      admissionParameter(row.name) &&
      row.control === "change" &&
      (row.name !== "ConsoleIngressCidrs" || value.administratorGroup === ""),
  );
  const forms = rows.map((row) => {
    const label = paramLabel(row.name);
    const signer = row.name === "SignerIngressCidrs";
    const hint = signer ? ADMISSION_WORDS.signerHint : ADMISSION_WORDS.consoleHint;
    const recovery = `<p class="warn">${escHtml(signer ? ADMISSION_WORDS.signerRecovery : ADMISSION_WORDS.consoleRecovery)}</p>`;
    return `<details class="setting-change"><summary>${escHtml(ADMISSION_WORDS.change(label))}</summary><p>${escHtml(hint)}</p>${recovery}<p>${escHtml(changeWords(row, state))}</p>${parameterChangeForm(row, access.intent, false, true, true)}</details>`;
  });
  return `${begin}${summary}${source}${forms.join("")}</section>`;
}
