// The case summary is served by the console stylesheet, outside the signer bundle.
export const CASE_SUMMARY_CSS = `
.cc-headline .cc-status{color:var(--fg-2);margin:0 0 var(--s-3)}
.cc-response>.response{margin:0;max-width:none}
.cc-response .case-plan{padding:0;border:0;background:none}
.cc-response .plan-review{align-items:center;gap:var(--s-2) var(--s-3);margin:0;padding:0;border:0;background:none}
.cc-response .plan-review .plan-review-note,.cc-response .case-decision{max-width:none;margin:0}
.cc-response .plan-review .plan-review-note{flex:0 0 auto}
.case-step-intro{display:flow-root}
.case-plan-account{color:var(--fg-3);font-size:var(--t-13);float:right;margin-left:var(--s-2)}
@media (max-width:640px){.case-plan-account{display:block;float:none;margin:0 0 var(--s-1);overflow-wrap:anywhere}}
.cc-response .case-decision{flex:1 1 18rem;max-width:var(--w-prose);color:var(--fg-1);font-size:var(--t-13)}
main .cc-response .case-plan ol.steps li.step{grid-template-columns:32px minmax(0,1fr) auto;gap:var(--s-2);padding:var(--s-3);margin:0 0 var(--s-2)}
main .cc-response .case-plan[data-plan-state=drafted] ol.steps li.step{grid-template-columns:32px minmax(0,1fr)}
.case-plan[data-plan-state=drafted] .step-side{display:none}
.case-plan .case-step-line{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:var(--s-2);max-width:none;margin:0;line-height:1.35;overflow-wrap:anywhere}
.case-step-line .tag{margin-inline-start:var(--s-2)}
.case-step-target{color:var(--fg-1);margin-inline:var(--s-1)}
.case-step-duration{color:var(--fg-2);white-space:nowrap}
.case-step-details{margin:0}
.cc-headline .cc-status{display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-2);font-size:var(--t-13);align-items:baseline}
.case-plan-act{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-3);background:var(--bg-2);border:var(--hairline) solid var(--line-1);border-top:2px solid var(--line-3);border-radius:var(--r);padding:var(--s-3)}
.case-step-duration{font-family:var(--mono);font-size:var(--t-13);background:var(--bg-2);padding:var(--s-1) var(--s-2);border-radius:var(--r);white-space:nowrap}
:where(main .cc-response .case-plan ol.steps) li.step{background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-left:2px solid var(--line-1);border-radius:var(--r);padding:var(--s-3);margin:0 0 var(--s-2)}
.case-plan-act>.plan-meta{margin:0;color:var(--fg-2);font-size:var(--t-13)}
.case-plan-act>.plan-gone:not([hidden]){flex-basis:100%;margin:0}
.case-plan .step-note{margin:var(--s-05) 0 0;max-width:var(--w-prose);font-size:var(--t-13);color:var(--fg-3)}
.case-plan .plan-follow{margin:var(--s-2) 0;max-width:var(--w-prose);color:var(--fg-2)}
.case-plan .plan-head{margin-top:var(--s-3)}
@media (max-width:599px){
  .crumb:has([data-case-crumb-name]){white-space:nowrap}
  .cc .cc-response{padding-inline:var(--s-3)}
  .cc-response .case-decision{flex-basis:100%}
  .case-plan .case-step-line{font-size:var(--t-13)}
  .case-plan .step-side{grid-column:2;justify-self:start}
}

.timeline .tl-by{color:var(--fg-3);font-size:var(--t-13)}
.timeline .tl-by::before{content:none}
.timeline a.cite{border-color:transparent}
.timeline a.cite:hover{border-color:var(--fg-1)}
`;
