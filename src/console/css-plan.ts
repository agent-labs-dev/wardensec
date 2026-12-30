// the response panel's rules, appended to the console's stylesheet (html.ts).
export const PLAN_CSS = `
.response{margin:0 0 var(--s-6);max-width:1080px}
.response [hidden]{display:none}
main ol.steps{max-width:none;padding-left:0}
.response-head{display:flex;align-items:baseline;gap:var(--s-3);margin:0 0 var(--s-3)}
.response-head h2{margin:0}
.response-state{font:var(--w-semibold) var(--t-15)/var(--lh-row) var(--sans);color:var(--fg-2)}
.response .mono,.case-line .mono,.live-clock,.live-beat{font-family:var(--mono);font-variant-numeric:tabular-nums}
.live-clock{color:var(--fg-1);font-size:var(--t-13);margin-right:var(--s-3)}
.live-clock:not(.mono){font-family:inherit}
.live-beat{color:var(--fg-3);font-size:var(--t-13);margin-right:var(--s-4)}
.case-line{border-top:3px solid var(--line-3);background:var(--bg-1);padding:var(--s-4) var(--s-5);margin:0 0 var(--s-5);border-radius:var(--r)}
/* An attack in progress is one band on every page: the attack ground, the 6px rule and its word in the attack colour. */
.case-line.case-attack{border-top:0;border-left:6px solid var(--attack-line);background:var(--attack-fill)}
.case-line .label{font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);letter-spacing:0;text-transform:none}
.case-line.case-attack .label{color:var(--attack)}
.case-line p{margin:0 0 var(--s-1)}
.case-headline{font:var(--w-semibold) var(--t-20)/1.25 var(--sans);letter-spacing:var(--ls-22)}
.case-headline a{color:var(--fg-1);text-decoration:none}
.case-conf{color:var(--fg-3);font-size:var(--t-13)}
.case-state .sev{display:inline-flex;align-items:center;height:20px;font:var(--w-semibold) var(--t-13)/1 var(--sans)}
.plan{background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-5);margin:0 0 var(--s-4)}
.plan-head .label{margin:0 0 var(--s-1)}
.plan-title{font:var(--w-semibold) var(--t-20)/1.25 var(--sans);letter-spacing:var(--ls-22);color:var(--fg-1);margin:0 0 var(--s-2)}
.plan-meta{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-4);margin:0 0 var(--s-4);color:var(--fg-3);font-size:var(--t-13)}
.plan-state{color:var(--fg-1);font-weight:var(--w-semibold)}
.plan-gone,.plan-why{color:var(--fg-2);margin:0 0 var(--s-3)}
.plan-changed{margin:0 0 var(--s-3);padding:var(--s-2) var(--s-3);border-left:2px solid var(--fg-1);background:var(--bg-2);color:var(--fg-1);font-weight:var(--w-semibold);position:sticky;top:calc(var(--banner-h,0px) + var(--sticky-header) + var(--s-2));z-index:3}
.plan-sign{display:flex;flex-wrap:wrap;align-items:flex-start;gap:var(--s-4) var(--s-5);margin:0 0 var(--s-4);padding:var(--s-4);background:var(--bg-inset);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
/* The signing button is one button on every page that has it: the plan, the case, Defend and the approval page. */
:is(.plan-sign,.plan-review,li.waiting-plan,.sign-handoff) .button{height:var(--h-action);padding:0 var(--s-6);font-size:var(--t-15);flex:0 0 auto}
.needs-page .item .act[href$="/sign"]{min-height:var(--h-action);padding:0 var(--s-6);font-size:var(--t-15)}
.needs-page .item:first-child .act[href$="/sign"]{background:var(--wd-action);border-color:var(--wd-action);color:var(--wd-on-action)}
.plan-seal{margin:0;color:var(--fg-2);flex:1 1 320px;min-width:0;padding-left:var(--s-3);border-left:2px solid var(--line-3)}
.plan-seal p{margin:0}
.plan-seal-lede{color:var(--fg-1)}
.plan[data-plan-state=signed] .plan-seal{border-left-color:var(--signed)}
.plan[data-plan-state=signed] .plan-seal-lede{color:var(--signed)}
.plan-seal-note{font-size:var(--t-13);color:var(--fg-3)}
.plan-seal .plan-id,.sign-handoff .plan-id{margin:var(--s-2) 0 0;font:var(--w-regular) var(--t-20)/1.3 var(--mono);color:var(--fg-1)}
.plan-id .plan-id-label{font-family:var(--sans);font-size:var(--t-13);color:var(--fg-3);margin-right:var(--s-2)}
/* Two rows of three here and on the signing page, so a person compares the words place by place. */
ol.check-words{list-style:none;display:grid;grid-template-columns:repeat(3,minmax(0,max-content));gap:var(--s-2);margin:var(--s-2) 0;padding:0;max-width:none}
ol.check-words li{margin:0;padding:var(--s-1) var(--s-3);font:var(--w-regular) var(--t-20)/1.3 var(--mono);color:var(--fg-1);background:var(--bg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
/* The case's one action into the signer, with the full plan beside it: no check words here, the signer shows them. */
.plan-review{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-3) var(--s-5);margin:0 0 var(--s-4);padding:var(--s-4);background:var(--bg-inset);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
.plan-review-note{flex:1 1 100%;margin:0;color:var(--fg-3);font-size:var(--t-13)}
.sign-handoff ol.check-words{margin:var(--s-3) 0 var(--s-4)}
.plan-signed{color:var(--signed);margin:0 0 var(--s-3)}
.plan-follow{color:var(--fg-2);margin:0 0 var(--s-4);padding-left:var(--s-3);border-left:2px solid var(--line-3)}
.steps{list-style:none;margin:0 0 var(--s-4);padding:0;border-top:var(--hairline) solid var(--line-1)}
.step{display:grid;grid-template-columns:32px minmax(0,1fr) auto;gap:var(--s-3);padding:var(--s-3);border-bottom:var(--hairline) solid var(--line-1);border-left:2px solid transparent}
:where(.plan,.case-plan) ol:where(.steps) li.step{background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-left:2px solid var(--line-1);border-radius:var(--r);margin:0 0 var(--s-2)}
.step-attention{display:grid;grid-template-columns:auto minmax(0,1fr);align-items:baseline;gap:0 var(--s-2);border-left:3px solid var(--wd-caution);background:var(--bg-2);border-radius:var(--r);padding:var(--s-2) var(--s-3);margin:var(--s-1) 0}
.step-attention::before{content:"!";font-weight:var(--w-semibold);color:var(--wd-caution)}
.step-attention>*{grid-column:2;min-width:0}
.step-attention .step-note{margin:0}
@media (max-width:599px){.step-side{grid-column:2;justify-self:start}.case-step-duration{white-space:normal;overflow-wrap:anywhere}}
/* A plan's step row, also where the case's stylesheet draws steps: the right inset equals the left one, and the
   status column is wide enough for "finished 10:01:13 UTC". */
main .plan ol.steps li.step{grid-template-columns:32px minmax(0,1fr) auto;gap:var(--s-3);padding:var(--s-3);margin:0 0 var(--s-2)}
.step[data-status=running]{border-left-color:var(--fg-1);background:var(--bg-2)}
.step[data-status=done]{border-left-color:var(--line-3);background:var(--bg-1)}
.step[data-status=failed]{border-left-color:var(--fg-1);background:var(--bg-1)}
.step.changed,.step[data-status].changed{outline:2px solid var(--line-3);outline-offset:0}
.step[data-status=undone] .step-main,.step[data-status=stopped] .step-main{color:var(--fg-3)}
.step-n{display:inline-flex;align-items:center;justify-content:center;width:var(--s-6);height:var(--s-6);background:var(--bg-2);border:var(--hairline) solid var(--line-1);border-radius:var(--r);color:var(--fg-1)}
.step-note{margin:0 0 var(--s-1);font-size:var(--t-13);color:var(--fg-3);max-width:var(--w-prose)}
.step-head{margin:0 0 var(--s-1);color:var(--fg-1)}
.step-verb{font-weight:var(--w-semibold)}
.step-notes{list-style:none;margin:0 0 var(--s-1);padding:0 0 0 var(--s-3);border-left:var(--hairline) solid var(--line-3);color:var(--fg-3);font-size:var(--t-13);max-width:var(--w-prose)}
.step-notes li{margin:0 0 var(--s-05)}
.step-group{margin:0 0 var(--s-4)}
.step-group>h2,.step-group>h3{margin:0 0 var(--s-1);font:var(--w-semibold) var(--t-15)/var(--lh-row) var(--sans);color:var(--fg-1)}
.step-group>h2 .count,.step-group>h3 .count{color:var(--fg-3);font-weight:var(--w-regular)}
.step-group>.step-meta{margin:0 0 var(--s-2)}
.decision-card{margin:0 0 var(--s-4)}
/* Where there is room, the button and the check words stand beside what the plan breaks, on the same screen. */
@media (min-width:1100px){.plan-decide{display:grid;grid-template-columns:minmax(0,1.6fr) minmax(300px,1fr);gap:var(--s-6);align-items:start}
.plan-decide>.plan-sign .button{flex:1 1 100%;justify-content:center}
.plan-decide ol.check-words li{font-size:var(--t-15);padding:var(--s-1) var(--s-2)}}
.plan .decision-card>p.warn[data-admin-row=found]{margin:0 0 var(--s-3);border-color:var(--sev-critical);border-left-width:3px}
.decision-card dl{margin:0;display:grid;gap:0}
.decision-card dl>div{display:grid;grid-template-columns:minmax(9.5rem,11rem) minmax(0,1fr);gap:var(--s-1) var(--s-4);padding:var(--s-2) 0;border-top:var(--hairline) solid var(--line-3)}
.decision-card dt{font:var(--w-semibold) var(--t-13)/var(--lh-row) var(--sans);color:var(--fg-2)}
.decision-card dd,.decision-card dd p{margin:0;max-width:var(--w-prose);color:var(--fg-1);font-size:var(--t-15);line-height:var(--lh-row)}
.decision-card dd ul{list-style:none;margin:0;padding:0;display:grid;gap:var(--s-2)}
.decision-card dd b{overflow-wrap:anywhere}
.decision-card .nm{font-weight:var(--w-regular)}
.decision-card dd li>span{display:block}
.use{color:var(--fg-2);font-size:var(--t-15);line-height:var(--lh-row)}
.use[data-tone=amber],.decision-card dd p[data-admin-row=not_confirmed]{color:var(--warn)}
.use[data-tone=muted],.decision-card dd p[data-admin-row=checked]{color:var(--fg-3)}
.step-impact{margin:0 0 var(--s-05);color:var(--fg-1);font-size:var(--t-15);line-height:var(--lh-prose);max-width:var(--w-prose)}
.step-use{margin:0 0 var(--s-05)}
@media (max-width:720px){.decision-card dl>div{grid-template-columns:minmax(0,1fr)}}
.step-meta{margin:0 0 var(--s-1);color:var(--fg-3);font-size:var(--t-13)}
.step-more summary{cursor:pointer;color:var(--fg-2);font-size:var(--t-13)}
.step-target{margin:0 0 var(--s-1);color:var(--fg-1);font-size:var(--t-13);overflow-wrap:anywhere}
.step-does{margin:0 0 var(--s-1);color:var(--fg-1);font-size:var(--t-15);line-height:var(--lh-prose);max-width:var(--w-prose)}
.step-node{margin:0 0 var(--s-1);color:var(--fg-2);font-size:var(--t-13)}
.step-node a{color:var(--fg-1)}
.step-facts{margin:0;padding:0;list-style:none;color:var(--fg-3);font-size:var(--t-13)}
.step-result{margin:var(--s-1) 0 0;color:var(--fg-1)}
.step-side{display:flex;flex-direction:column;flex-wrap:wrap;align-items:flex-end;gap:var(--s-1);text-align:right;min-width:10.5rem}
.step-status{font:var(--w-semibold) var(--t-13)/1.2 var(--mono);color:var(--fg-2);text-transform:uppercase;letter-spacing:.08em}
.step[data-status=running] .step-status,.step[data-status=done] .step-status,.step[data-status=failed] .step-status{color:var(--fg-1)}
.step-time{color:var(--fg-3);font-size:var(--t-13);overflow-wrap:anywhere}
.tag{display:inline-flex;align-items:center;height:18px;padding:0 var(--s-15);margin-left:var(--s-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);font:var(--w-semibold) var(--t-13)/1 var(--mono);color:var(--fg-2)}
.tag.tag-critical{background:transparent;border-color:var(--sev-critical);color:var(--sev-critical)}
.plan-tasks :is(h2,h3,h4){font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);color:var(--fg-1);margin:var(--s-4) 0 var(--s-2)}
.plan-tasks ul{margin:0;padding-left:var(--s-5)}
.plan-body{margin:0}
.plan-words{margin:var(--s-4) 0 0}
.plan-words summary{cursor:pointer;color:var(--fg-2)}
.plan-words pre{white-space:pre-wrap;overflow-wrap:anywhere;font:var(--w-regular) var(--t-13)/var(--lh-prose) var(--mono);color:var(--fg-1);background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-3) var(--s-4);margin:var(--s-2) 0 0}
.secure-offer{margin:0 0 var(--s-4);background:var(--bg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);padding:var(--s-3) var(--s-4);color:var(--fg-1)}
@media (prefers-reduced-motion:no-preference){.plan-state,.secure-offer{transition:background-color var(--t-hover) var(--ease)}.step{transition:background-color var(--t-hover) var(--ease),opacity var(--t-hover) var(--ease)}}
.secure-offer.changed{background:var(--bg-2)}
.live-off{color:var(--fg-2)}
/* The plan's own page: the title is the page head; the sign box sits right under it, above the fold. */
.sign-page .plan-head .plan-title{font:var(--w-semibold) var(--t-28)/1.15 var(--sans);letter-spacing:var(--ls-30);margin:0 0 var(--s-2)}
.sign-page .case-line{padding:var(--s-3) var(--s-4);margin:0 0 var(--s-4)}
.sign-page .case-headline{font-size:var(--t-20);font-family:var(--sans);letter-spacing:0}
.plan-second{margin:0 0 var(--s-4)}
/* Coverage and the active case each get a row, even when their prose measures fit side by side. */
.page-head.defend-head:has(.defend-coverage){display:grid;grid-template-columns:minmax(0,1fr)}
.defend-head .defend-coverage{max-width:var(--w-prose);margin:0;font-size:var(--t-15)}
.defend-head .defend-open-case{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-2);margin:0}
.defend-head .tile.tile-look{font-size:var(--t-15)}
.defend-head .tile{display:inline-flex;flex-direction:row;align-items:baseline;gap:var(--s-2);padding:0;border:0;background:none}
.defend-head .tile-name{display:none}
.defend-head .tile[data-tile-state=chosen] .tile-state{padding:var(--s-05) var(--s-2);border:var(--hairline) solid var(--wd-caution);border-radius:var(--r);color:var(--wd-caution);font-weight:var(--w-semibold)}
.defend-head .tile-fail .tile-state,.defend-head .tile.tile-fail .tile-state{color:var(--fg-1)}
/* On and well is the page's quiet sub-line, like every other page's; a failing state keeps the Paper weight. */
.defend-head .tile-ok .tile-state{font-weight:var(--w-regular);color:var(--fg-3)}
section.defend-limit p{margin:0}
ul.waiting-plans{list-style:none;margin:0 0 var(--s-3);padding:0;max-width:none}
li.waiting-plan{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:var(--s-3) var(--s-5);padding:var(--s-3) 0;border-bottom:var(--hairline) solid var(--line-1)}
li.waiting-plan:first-child{padding-top:0}
li.waiting-plan:last-child{border-bottom:0;padding-bottom:0}
.waiting-plan-main{flex:1 1 320px;min-width:0}
.waiting-plan-main p{margin:0 0 var(--s-1)}
.waiting-plan-case{font:var(--w-semibold) var(--t-20)/1.3 var(--sans)}
.waiting-plan-case a{color:var(--fg-1)}
.plan-second h2{font:var(--w-semibold) var(--t-20)/1.3 var(--sans);margin:0 0 var(--s-2)}
/* One contain option on a finding, or one step of a Defend review: a bordered block in the page's flow at every width,
   so it never sits over the finding it acts on. Long ARNs wrap inside it. */
.contain-opt{margin:0 0 var(--s-3);padding:var(--s-4);background:var(--bg-inset);border:var(--hairline) solid var(--line-3);border-radius:var(--r);min-width:0;overflow-wrap:anywhere}
.contain-opt ul,.contain-opt ol{margin:0 0 var(--s-3);padding-left:var(--s-5)}
.contain-opt p:last-child,.contain-opt form{margin-bottom:0}
.step-node a.mono{display:inline-block;line-height:var(--s-6)}
@media (max-width:720px){.step,main .plan ol.steps li.step{grid-template-columns:32px minmax(0,1fr)}.step-side{grid-column:2;align-items:flex-start;text-align:left;min-width:0;flex-direction:row;gap:var(--s-2)}
.plan-sign .button.primary,.plan-review .button.primary{flex:1 1 100%;justify-content:center}
ol.check-words li{font-size:var(--t-15);padding:var(--s-1) var(--s-2)}}
`;
