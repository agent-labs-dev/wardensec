// The Install and Runs pages' own rules: the release table, the grouped parameters, the pieces that are not installed, and
// the one-line reason field on Runs. Appended to the console's stylesheet in place (css.ts). Tokens only.
export const INSTALL_CSS = `
/* Runs, Run a scan now: the reason is a field of its own with a visible edge and room to type. */
.why-field{margin:var(--s-3) 0 var(--s-1)}
.why-field label{margin:0 0 var(--s-1)}
.why-field input[type=text]{max-width:64ch}
form[action="/runs/request"] button{margin-top:var(--s-2)}
form[action="/runs/request"]+p{margin-top:var(--s-3)}
/* Install › Version: three rows, the fingerprints short enough to compare by eye. */
.scroll>table.release-now,table.release-now{width:auto;min-width:0;max-width:100%}
table.release-now th,table.release-now td{vertical-align:middle;padding-right:var(--s-5)}
table.release-now th[scope=row]{white-space:nowrap}
/* The whole fingerprint sits in a hidden field the Copy button reads: held in its cell, so it never widens the page. */
table.release-now td,table.params td{position:relative}
table.release-now button{margin-inline-start:var(--s-2)}
@media (max-width:640px){table.release-now button{margin:var(--s-1) 0 0}}
/* Install › Parameters: a group says once what a change does; a row's own notes sit at the table's size. */
/* AWS checks: each Check button ends where the table ends. */
@media (min-width:641px){main tr[data-check]>td:last-child{padding-right:0;text-align:right}}
table.params tr.param-group-row th{padding-top:var(--s-5);text-align:left;font-size:var(--t-15);color:var(--fg-2);border-bottom:0}
table.params p.param-note,table.params p.muted,table.params p.param-when{margin:var(--s-1) 0 0;font-size:var(--t-13);line-height:var(--lh-row)}
details.param-absent{margin-top:var(--s-5)}
/* Install › Where it lives: what is not installed is named apart, and a fold's line has room before the next. */
details.where-absent summary h3{color:var(--fg-1)}
[data-deploy-window]{margin-bottom:var(--s-2)}
details.deploy-window{margin:var(--s-2) 0 var(--s-3)}
/* Install overview: advisory-feed status and next scan stay visible on one compact row without hiding behind a fold. */
.install-status-meta{display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-4);margin:0 0 var(--s-2);font-size:var(--t-13);line-height:var(--lh-row)}
.install-status-meta p{margin:0;font-size:var(--t-13);line-height:var(--lh-row)}
.install-verdict{margin-bottom:var(--s-3)}
main .verdict-band.install-verdict{background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-left-width:3px;border-radius:var(--r);padding:var(--s-3) var(--s-4);margin:0 0 var(--s-3)}
main .verdict-band.install-verdict .verdict-headline{font-weight:var(--w-semibold);margin:0 0 var(--s-1)}
main .verdict-band.install-verdict .sub,main .verdict-band.install-verdict .muted{margin:var(--s-1) 0 0;font-size:var(--t-13);line-height:var(--lh-row)}
main .verdict-band.install-verdict details.fold{margin:var(--s-1) 0 0}
main .install-ref-head{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:var(--s-1) var(--s-4);margin:0 0 var(--s-3);padding-bottom:var(--s-2);border-bottom:var(--hairline) solid var(--line-1)}
main .install-ref-head h1{margin:0}
main .install-ref-head .install-back{margin:0;font-size:var(--t-13)}
main .install-ref-head .install-back a{display:inline-flex;align-items:center;min-height:var(--h-button)}
.install-overview section.card{padding:var(--s-3) var(--s-4);margin:0 0 var(--s-3)}
main section.card#needs{padding:var(--s-3) var(--s-4);margin:0 0 var(--s-3)}
main section.card#needs>h2{margin:0 0 var(--s-2)}
main section.card#needs:not(:has(ol.needs)):not(:has(.warn)){display:flex;flex-direction:column;gap:var(--s-2)}
main section.card#needs:not(:has(ol.needs)):not(:has(.warn))>h2,main section.card#needs:not(:has(ol.needs)):not(:has(.warn))>p{margin:0}
main section.card#needs>ol.needs{max-width:none;padding:0}
@media(min-width:980px){
main section.card#needs>ol.needs>li.need{display:grid;grid-template-columns:96px minmax(0,1fr) minmax(180px,30%);align-items:baseline}
main section.card#needs .need-status{justify-self:start}
main section.card#needs .need-text{max-width:none}
main section.card#needs .need-act{grid-column:3;grid-row:1;text-align:right}
main section.card#needs li.need>:not(.need-status,.need-text,.need-act){grid-column:2/-1;min-width:0}
}
main section.card#needs>ol.needs>li{padding:var(--s-2) 0;gap:var(--s-1) var(--s-3)}
main section.card#needs>ol.needs>li .need-act{margin-left:auto;font-weight:var(--w-semibold)}
main [data-tile-sources],main [data-defend-deployment]:not(.warn),main .install-overview details:not([class])>summary,main .install-overview details:not([class])>p:not(.warn){font-size:var(--t-13);line-height:var(--lh-row);margin:0 0 var(--s-2)}
main [data-tile-sources] .meta-fact{display:inline-block;max-width:100%;overflow-wrap:anywhere}
/* Health by part tiles: 3 cols >=1100, 2 cols 641-1099, 1 col below; title and status share baseline, 12px pad. */
main .tile-row[aria-label="Health by part"]{display:grid;align-items:start;gap:var(--s-3);grid-template-columns:repeat(3,minmax(0,1fr));margin:0 0 var(--s-4)}
@media (max-width:1099px){main .tile-row[aria-label="Health by part"]{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:640px){main .tile-row[aria-label="Health by part"]{grid-template-columns:minmax(0,1fr)}}
main .tile-row[aria-label="Health by part"]>a.tile{display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:baseline;align-self:stretch;align-content:start;column-gap:var(--s-2);row-gap:var(--s-1);padding:var(--s-3)}
main .tile-row[aria-label="Health by part"]>a.tile.tile-ok{background:var(--bg-inset)}
main .tile-row[aria-label="Health by part"]>a.tile>.tile-name{grid-column:1;grid-row:1;font-weight:var(--w-semibold);color:var(--fg-1)}
main .tile-row[aria-label="Health by part"]>a.tile>.tile-state{grid-column:2;grid-row:1;justify-self:end;font-size:var(--t-13);white-space:nowrap}
main .tile-row[aria-label="Health by part"]>a.tile>:not(.tile-name):not(.tile-state){grid-column:1/-1}
/* Noninteractive Reads completion meter: 8px inset track, Paper fill, never default green. */
meter.read-meter{display:block;width:100%;height:var(--s-2);margin:var(--s-05) 0;background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-radius:var(--r);overflow:hidden}
meter.read-meter::-webkit-meter-bar{height:var(--s-2);background:var(--bg-inset);border:0;border-radius:var(--r)}
meter.read-meter::-webkit-meter-optimum-value,meter.read-meter::-webkit-meter-suboptimum-value,meter.read-meter::-webkit-meter-even-less-good-value{background:var(--fg-1);border-radius:var(--r)}
meter.read-meter::-moz-meter-bar{background:var(--fg-1);border-radius:var(--r)}
details.install-reference-links{margin-top:var(--s-2)}
/* After the first signature: the heading's row carries a link to every Install page and stays under the page header
   while the page scrolls, as nav.install-links does before it. Where the links no longer fit beside the title, the
   title scrolls away and the links alone stay. --install-bar is the bar's height at each width's number of rows, so a
   linked check or a focused control stops below the bar. */
html:has(.install-head){--install-bar:calc(var(--h-button) + var(--s-5));scroll-padding-top:calc(var(--sticky-header) + var(--banner-h,0px) + var(--install-bar))}
main .install-overview,main .install-overview :target{scroll-margin-top:var(--s-3)}
.install-head{position:sticky;top:calc(var(--sticky-header) + var(--banner-h,0px));z-index:3;display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-4);margin:calc(-1 * var(--s-1)) calc(-1 * var(--gutter,var(--s-6))) var(--s-3);padding:var(--s-1) var(--gutter,var(--s-6)) var(--s-2);background:var(--bg-0);border-bottom:var(--hairline) solid var(--line-1)}
.install-head h1{margin:0 auto 0 0}
.install-pages{display:flex;flex-wrap:wrap;gap:var(--s-05) var(--s-2);font-size:var(--t-13)}
.install-pages a{display:inline-flex;align-items:center;min-height:var(--h-button);padding:0 var(--s-2);border-radius:var(--r);color:var(--fg-2);text-decoration:none}
.install-pages a:hover{background:var(--bg-2);color:var(--fg-1);text-decoration:none}
@media (max-width:1116px){
.install-head{display:contents}
.install-pages{position:sticky;top:calc(var(--sticky-header) + var(--banner-h,0px));z-index:3;margin:0 calc(-1 * var(--gutter,var(--s-6))) var(--s-3);padding:var(--s-1) var(--gutter,var(--s-6));background:var(--bg-0);border-bottom:var(--hairline) solid var(--line-1)}
}
@media (max-width:1023px){html:has(.install-head){--install-bar:calc(var(--h-button) * 2 + var(--s-4))}}
@media (max-width:640px){html:has(.install-head){--install-bar:calc(var(--h-button) * 3 + var(--s-4))}}
@media (max-width:359px){html:has(.install-head){--install-bar:calc(var(--h-button) * 4 + var(--s-4))}}
.install-ref-name{font-weight:var(--w-semibold);color:var(--fg-1)}
/* Risks (/posture): ranked rows with rank + theme + severity paired above fix and basis. */
main [data-posture-open]{font-size:var(--t-13);font-variant-numeric:tabular-nums;margin:0 0 var(--s-2)}
main .posture-stories .stories{display:flex;flex-direction:column;gap:var(--s-3);margin:0 0 var(--s-4)}
main .posture-stories .story{background:var(--bg-1);padding:var(--s-4);border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
@media (min-width:1100px){main .posture-stories .story{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));column-gap:var(--s-5);align-items:start}main .posture-stories .story>.story-top,main .posture-stories .story>.story-head{grid-column:1/-1}main .posture-stories .story p{max-width:530px}}
main .posture-stories .story .story-top{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2);margin:0 0 var(--s-15)}
main .posture-stories .story .rank{display:inline-flex;align-items:center;justify-content:center;min-width:24px;height:24px;padding:0 var(--s-15);background:var(--bg-2);border-radius:var(--r);font:var(--w-semibold) var(--t-15)/1 var(--sans);font-variant-numeric:tabular-nums;color:var(--fg-1)}
main .posture-stories .story .story-head{margin:0 0 var(--s-2)}
main .posture-stories .story .fix{margin:var(--s-2) 0 var(--s-15);padding-top:var(--s-2);border-top:var(--hairline) solid var(--line-1)}
/* What to do stands level with the severity, at the head of its own column. */
@media (min-width:1100px){main .posture-stories .story .fix{margin-top:0;padding-top:0;border-top:0}main .posture-stories .story .sevshown{padding-top:var(--s-1)}}
main .posture-stories .story p:last-child{margin-bottom:0}
/* Findings (/findings): aligned controls strip, severity chip strip, and search-first filter bar. */
main .flush:has(form.findings-filter):not(:has(.filterbar:not(form.findings-filter))){--stick:calc(var(--sticky-header) + var(--banner-h,0px))}
main .page-title:has(+[data-full-scan]){margin-bottom:var(--s-2)}
main p[data-full-scan],main [data-pagination] p{max-width:none;text-wrap:pretty;font-size:var(--t-13)}
main [data-findings-controls]{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:var(--s-2) var(--s-4);margin:0 0 var(--s-2)}
main [data-findings-controls] .views{margin:0;display:inline-flex;flex-wrap:wrap;align-items:center;gap:var(--s-1);padding:var(--s-05);background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
main [data-findings-controls] .views .view{padding:0 var(--s-3);border-radius:var(--r);text-decoration:none}
main [data-findings-controls] .views .view[aria-current]{background:var(--bg-2);color:var(--fg-1)}
main [data-findings-chips]{display:flex;flex-wrap:wrap;align-items:center;min-width:0}
main .flush form.findings-filter{position:static;top:auto;gap:var(--s-2);padding:var(--s-1) 0}
main form.findings-filter .filter-search{margin:0;flex:1 1 348px;min-width:0;max-width:none}
main form.findings-filter .filter-search .search{width:100%;max-width:none}
main form.findings-filter>.muted{font-size:var(--t-13);order:1}
main .flush:has(form.findings-filter)>section.card{margin-inline:0}
main .flush form.findings-filter{border:0;background:transparent;margin-bottom:var(--s-3)}
/* Filters is a control beside the others, so it has their edge. */
main form.findings-filter details[data-filter-facets]>summary{display:inline-flex;align-items:center;gap:var(--s-1);min-height:var(--h-control);padding:0 var(--s-3);border:var(--hairline) solid var(--line-3);border-radius:var(--r);font-weight:var(--w-semibold);color:var(--fg-1)}
main form.findings-filter details[data-filter-facets]>summary:hover{background:var(--bg-2)}
main form.findings-filter .control{border-color:var(--line-3);color:var(--fg-1)}
main [data-findings-chips] .chip{border-color:var(--line-3)}
main .flush .coverage-gap{border:0;border-radius:var(--r);margin-bottom:var(--s-3)}
main .flush .linked{border:0}
main .flush .list{border-radius:var(--r);overflow:clip}
main [data-hourly-found]>p{max-width:none}
main [data-pagination]{margin-block:var(--s-2)}
@media(min-width:721px) and (max-width:1100px){main .flush form.findings-filter{padding-inline:var(--s-2);gap:var(--s-1)}}
main [data-hourly-found] summary.row>.title{white-space:normal;line-height:var(--lh-row);overflow-wrap:anywhere}
@media(max-width:1100px){main form.findings-filter>.muted{flex-basis:100%}}
main form.findings-filter details[data-filter-facets]{margin:0}
/* Open, the word stays where it is and the fields take a row of their own under the form. */
main form.findings-filter details[data-filter-facets][open]{display:contents}
main form.findings-filter details[data-filter-facets][open]::details-content{flex-basis:100%}
main form.findings-filter .filter-facets{flex-basis:100%}
main form.findings-filter .filter-facets{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:var(--s-2) var(--s-3);align-items:end;padding:var(--s-2) 0 var(--s-1)}
main form.findings-filter .filter-facets label.filter-field{margin:0;display:flex;flex-direction:column;gap:var(--s-1)}
main .triage-detail{padding:var(--s-1) var(--s-4);font-size:var(--t-13);color:var(--fg-3)}
@media (max-width:720px){
main [data-findings-controls]{gap:var(--s-05) var(--s-2);margin:0}
main [data-findings-controls] .views{padding:0;background:transparent;border:0;gap:var(--s-05) var(--s-2)}
main [data-findings-controls] .views .view{padding:0}
main [data-findings-controls] .views .view[aria-current]{background:transparent;text-decoration:underline;text-underline-offset:var(--s-1)}
main form.findings-filter{gap:var(--s-05) var(--s-15);padding:var(--s-05) var(--s-3)}
main .flush form.findings-filter{padding:var(--s-2) 0;gap:var(--s-1) var(--s-2);border:0;background:transparent}
main form.findings-filter .filter-search{flex:1 1 200px}
main form.findings-filter .filter-search .search{padding-inline:var(--s-2);font-size:var(--t-13)}
main form.findings-filter .control{padding-inline:var(--s-2)}
main .triage-detail{padding:0 var(--s-3)}
}
/* Runs (/runs): three adjacent inset readings (1 col on phone) and tabular history columns. */
main .runs-summary[data-runs-summary]{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:var(--s-3) var(--s-6);padding:var(--s-4);margin:0 0 var(--s-4)}
.page-title:has(+.runs-summary)>.sub{flex-basis:100%;max-width:none}
main .runs-summary[data-runs-summary]>p{margin:0;font-size:var(--t-15);line-height:var(--lh-row);font-variant-numeric:tabular-nums;color:var(--fg-2)}
@media (max-width:720px){main .runs-summary[data-runs-summary]{grid-template-columns:minmax(0,1fr);gap:var(--s-2)}}
main:has(.runs-summary) table td,main:has(#hourly) table td{font-variant-numeric:tabular-nums}
/* Rules (/rules): grouped filter toolbar and aligned summary counts. */
main form.rules-filters{display:flex;flex-wrap:wrap;align-items:end;gap:var(--s-2) var(--s-4);padding:var(--s-3) var(--s-4);margin:0 0 var(--s-3)}
main form.rules-filters>label{margin:0;display:flex;flex-direction:column;gap:var(--s-1)}
main form.rules-filters>label:has(input[type=checkbox]){flex-direction:row;align-items:center;min-height:var(--h-button)}
main form.rules-filters select{width:auto;max-width:100%}
main form.rules-filters .filter-group{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-3)}
main form.rules-filters .filter-group>label{margin:0;min-height:var(--h-button)}
main form.rules-filters .filter-group>.muted{font-size:var(--t-13);font-weight:var(--w-semibold);color:var(--fg-1)}
main .summary-line{font-size:var(--t-13);line-height:var(--lh-row);font-variant-numeric:tabular-nums;margin:0 0 var(--s-15)}
/* Agents (/agents): cadence, limits and status above job runs, inset run cards. */
main .agents-record .agent-cadence{margin:var(--s-2) 0 var(--s-4);padding:0;list-style:none;display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,240px),1fr));gap:var(--s-2);max-width:none}
main .agents-record .agent-cadence>li{margin:0;padding:var(--s-2) var(--s-3);background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-radius:var(--r);font-size:var(--t-13);line-height:var(--lh-row)}
main .agents-record .agent-runs{list-style:none;margin:var(--s-2) 0 var(--s-4);padding:0;display:flex;flex-direction:column;gap:var(--s-2);max-width:none}
main .agents-record .agent-run{margin:0;padding:var(--s-3);background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
main .agents-record .agent-run .band-top{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:var(--s-1) var(--s-3);margin:0 0 var(--s-15)}
main .agents-record .agent-run>p{margin:0 0 var(--s-1);font-size:var(--t-13);line-height:var(--lh-row)}
main .agents-record .agent-trip,main .agents-record .agent-denied{padding:var(--s-2) var(--s-3);background:var(--bg-inset);border:var(--hairline) solid var(--line-3);border-left:3px solid var(--warn);border-radius:var(--r)}
/* Passkeys (/passkeys): visible priority on current device, kind, last use and registration state. */
main table.passkeys-table td:first-child{font-weight:var(--w-semibold);color:var(--fg-1)}
main table.passkeys-table td:first-child code{font-weight:var(--w-regular);color:var(--fg-3)}
main table.passkeys-table td:nth-child(2){color:var(--fg-1)}
main table.passkeys-table td:nth-child(4){color:var(--fg-1);font-variant-numeric:tabular-nums;white-space:nowrap}
@media (min-width:641px){main table.passkeys-table td:nth-child(3){overflow-wrap:normal}}
main table.passkeys-table .this-device:not(:empty){display:inline-flex;align-items:center;padding:var(--s-05) var(--s-2);background:var(--bg-2);border:var(--hairline) solid var(--line-3);border-radius:var(--r);font-size:var(--t-13);font-weight:var(--w-semibold);color:var(--fg-1);white-space:nowrap}
main table.passkeys-table tr.registering td{background:var(--bg-2);color:var(--fg-1)}
`;
