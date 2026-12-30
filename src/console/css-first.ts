// First signature, followed by the row grid shared by Settings and Install.
export const FIRST_CSS = `
p.hint{margin:var(--s-1) 0 var(--s-4);font-size:var(--t-13);line-height:var(--lh-prose);color:var(--fg-3);max-width:var(--w-prose)}
form.onboarding,.before-passkeys{max-width:36rem}
form.onboarding{margin:var(--s-4) 0}
form.onboarding input[type=text],form.onboarding input[type=email],form.onboarding textarea{width:100%;max-width:100%}
form.onboarding details.fold{margin:0 0 var(--s-3)}
form.onboarding details.fold[open]{padding-bottom:var(--s-2)}
form.onboarding .scope-row{border:0;border-radius:0;padding:0;margin:var(--s-3) 0 0}
form.onboarding .scope-row legend{padding:0;margin:0 0 var(--s-1);font-size:var(--t-13);font-weight:var(--w-semibold);color:var(--fg-1)}
form.onboarding .scope-row select{margin:0 0 var(--s-2)}
form.onboarding textarea{font:var(--w-regular) var(--t-13)/1.5 var(--mono);margin-bottom:var(--s-3)}
form.onboarding textarea:has(+.hint){display:block;margin-bottom:0}
/* What is wrong with a field is a line under it, on the field's own left edge, not a box that looks like a second field. */
form.onboarding .banner.warn{max-width:none;padding:0;border:0;background:none;margin:var(--s-1) 0 var(--s-2);font-size:var(--t-13)}
form.onboarding label.defend-choice{min-height:32px;margin-top:var(--s-3);align-items:center}
form.onboarding .primary{min-height:var(--h-action)}
/* The row grid: a label column and a value column, as Settings draws its advanced rows. */
dl.rows-grid{display:grid;grid-template-columns:minmax(max-content,18ch) minmax(0,1fr);gap:var(--s-2) var(--s-5);align-items:baseline;margin:var(--s-2) 0 var(--s-4);max-width:none}
dl.rows-grid>dt{margin:0;font:var(--w-regular) var(--t-13)/var(--lh-row) var(--sans);color:var(--fg-3)}
dl.rows-grid>dd{margin:0;font-size:var(--t-15);line-height:var(--lh-row);color:var(--fg-1);overflow-wrap:anywhere;max-width:var(--w-prose)}
dl.rows-grid>dd .mono{font-size:var(--t-13)}
/* Review: one row per screen, its choices one to a line, a Change at the foot of the value. */
dl.review{row-gap:0;column-gap:0;align-items:stretch;margin:var(--s-4) 0 var(--s-6);padding:0;border-top:var(--hairline) solid var(--line-1)}
dl.review>dt,dl.review>dd{padding:var(--s-3) 0;border-bottom:var(--hairline) solid var(--line-1)}
dl.review>dt{color:var(--fg-1);font-weight:var(--w-semibold);padding-right:var(--s-5)}
dl.review .review-line{display:block;color:var(--fg-1)}
dl.review .review-line+.review-line{margin-top:var(--s-1)}
button.link{display:inline-flex;align-items:center;height:auto;min-height:var(--h-button);margin:var(--s-2) 0 0;padding:0;background:none;border:0;color:var(--fg-2);font-size:var(--t-13);text-decoration:underline;text-underline-offset:3px;cursor:pointer}
button.link:hover{color:var(--fg-1);background:none}
form.review-form .button-row{margin-top:var(--s-4)}
form.review-form textarea.words-field+.button-row,form.review-form .button-row{margin-top:var(--s-4)}
form.review-form .button-row>button,form.review-form .button-row>.button{min-height:var(--h-action)}
form.review-form p.hint{margin:var(--s-2) 0 var(--s-4)}
textarea.words-field{font:var(--w-regular) var(--t-13)/1.5 var(--mono);max-width:68ch}
/* The page before the passkeys: the check words and the sigil as the signer draws them, then one row of actions. */
.before-passkeys .check-seal{display:grid;grid-template-columns:minmax(0,1fr);grid-template-areas:"label" "chips" "sigil";justify-items:start;align-items:center;gap:var(--s-2) var(--s-4);margin:var(--s-4) 0;padding:var(--s-3) var(--s-4);background:var(--bg-0);border:var(--hairline) solid var(--line-1);border-left:2px solid var(--signed);border-radius:var(--r)}
.before-passkeys .check-seal>p.seal-label{grid-area:label;margin:0;font:var(--w-regular) var(--t-13)/var(--lh-row) var(--mono);color:var(--signed)}
.before-passkeys .check-seal>ol.check-words{grid-area:chips;margin:0;justify-content:flex-start}
.before-passkeys .check-seal>svg.sigil-svg{grid-area:sigil}
.before-passkeys ol.check-words li{color:var(--signed);background:var(--bg-0)}
@media (min-width:1024px){
.before-passkeys .check-seal{grid-template-columns:auto minmax(0,1fr);grid-template-areas:"label label" "sigil chips"}
}
.before-passkeys .button-row{margin:var(--s-4) 0 var(--s-2)}
.before-passkeys .button-row form{margin:0}
.before-passkeys .button-row .button.primary{min-height:var(--h-action);padding:0 var(--s-6)}
.before-passkeys .button-row button{min-height:var(--h-action)}
svg.sigil-svg{display:block;width:88px;height:88px;background:var(--bg-0)}
svg.sigil-svg path{fill:var(--wd-seal)}
/* Settings: a group's title reads as a title; a notice says what the whole section has in common; Check now is sized to
   its words. */
.settings-group>h3{margin:var(--s-8) 0 var(--s-2)}
.settings-group:first-of-type>h3{margin-top:var(--s-5)}
p.notice{margin:0 0 var(--s-4);padding:var(--s-3) var(--s-4);background:var(--bg-inset);border-left:2px solid var(--line-3);border-radius:var(--r);color:var(--fg-2);font-size:var(--t-15);line-height:var(--lh-row);max-width:var(--w-prose)}
form.policy-form.check-now{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-3);max-width:none}
form.policy-form.check-now>button{height:var(--h-group);padding:0 var(--s-3);width:auto}
dl.kv.rows-grid{max-width:none}
/* Install: the section links stay under the page header while the page scrolls, edge to edge of main at any width
   (main's own --gutter); the identities are one row each on a wide screen and one card each under 1024px. */
.install-section ol.needs{max-width:none;padding-left:0}
/* Under 861px the rail is the tab row above the header, so a crumb that only names the selected tab is dropped. */
@media (max-width:860px){.pagehead .crumb-tab{display:none}}
nav.install-links{position:sticky;top:calc(var(--sticky-header) + var(--banner-h,0px));z-index:3;display:flex;flex-wrap:wrap;gap:var(--s-05) var(--s-2);margin:0 calc(-1 * var(--gutter,var(--s-6)));padding:var(--s-2) var(--gutter,var(--s-6));background:var(--bg-0);border-bottom:var(--hairline) solid var(--line-1)}
nav.install-links a{display:inline-flex;align-items:center;min-height:var(--h-button);padding-inline:var(--s-2);border-radius:var(--r);font-size:var(--t-13);color:var(--fg-1);text-decoration:none}
nav.install-links a:hover{color:var(--fg-1);text-decoration:underline;text-underline-offset:3px}
p.lede+.verdict-band{padding-block:var(--s-1);margin-bottom:var(--s-3)}
p.lede+.verdict-band .verdict-headline{font-size:var(--t-15);line-height:var(--lh-row)}
.install-section{scroll-margin-top:calc(var(--sticky-header) + var(--h-row) + var(--s-6))}
@media (max-width:720px){.install-section{scroll-margin-top:calc(var(--h-row) * 3 + var(--s-4))}}
/* Health is the first section. Include the header and its readback on arrival via the legacy anchor. */
main #health.install-section:target{scroll-margin-top:100vh}
/* So do the old anchors that now name a link of the page's own menu. */
.install-page,.install-page>span{scroll-margin-top:100vh}
table.identities,table.identities thead,table.identities tbody{display:block;width:100%}
table.identities tr{display:grid;grid-template-columns:repeat(2,minmax(0,.9fr)) minmax(0,1fr) minmax(0,1.2fr) minmax(0,1fr);gap:0 var(--s-4);align-items:start;border-bottom:var(--hairline) solid var(--line-1)}
table.identities th,table.identities td{display:block;min-width:0;width:auto;white-space:normal;overflow-wrap:anywhere;border-bottom:0;padding:var(--s-1) 0}
table.identities th{text-align:left}
table.identities code{white-space:normal;overflow-wrap:anywhere}
details.cell-more>summary{cursor:pointer;list-style:none;color:var(--fg-2);min-width:0;overflow-wrap:anywhere}
details.cell-more>summary::-webkit-details-marker{display:none}
details.cell-more>summary .less{display:none;color:var(--fg-3)}
details.cell-more[open]{display:flex;flex-direction:column}
details.cell-more[open]>.cell-full{order:1}
details.cell-more[open]>summary{order:2;margin-top:var(--s-1)}
details.cell-more[open]>summary .pv{display:none}
details.cell-more[open]>summary .less{display:inline-block;margin:0;text-decoration:underline;text-underline-offset:3px}
details.cell-more:not([open])>summary .pv::after{content:" Show all";color:var(--fg-3);text-decoration:underline;text-underline-offset:3px}
details.where-place{margin:var(--s-2) 0 var(--s-4)}
details.where-place>summary{cursor:pointer;list-style:none;display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3);min-height:var(--h-row)}
details.where-place>summary::-webkit-details-marker{display:none}
details.where-place>summary::before{content:"›";color:var(--fg-4)}
details.where-place[open]>summary::before{content:"⌄"}
details.where-place>summary h3{margin:0}
@media (max-width:860px){details.where-place>summary{min-height:44px;align-items:center}}
/* The links to what is left after the first signature: whole on one line, and tall enough to press. */
[data-genesis-unfinished] .need a,[data-defend-offer] a{display:inline-flex;align-items:center;min-height:24px;white-space:nowrap}
@media (max-width:860px){[data-genesis-unfinished] .need a,[data-defend-offer] a{min-height:44px}}
table.identities thead tr{border-bottom:var(--hairline) solid var(--line-3)}
@media (max-width:1023px){
table.identities thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
table.identities tbody tr{grid-template-columns:minmax(0,1fr);gap:0;margin:0 0 var(--s-3);padding:var(--s-3) var(--s-4);background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
table.identities td[data-label]::before{content:attr(data-label);display:block;font-size:var(--t-13);color:var(--fg-3)}
table.identities td{padding:var(--s-1) 0}
/* Each row is its own card here, so a table that stands alone on its page drops its own frame around them. */
main>.scroll:has(>table.identities){padding:0;background:none;border:0}
}
/* On a phone a long AWS role name, one word with no spaces, keeps its line: the card's sides narrow and the name is
   set a step smaller, so it breaks only when it is wider than the card. */
@media (max-width:479px){table.identities tbody tr{padding:var(--s-3)}table.identities tbody th code{font-size:var(--t-13)}}
@media (max-width:640px){
dl.rows-grid{grid-template-columns:minmax(0,1fr);gap:var(--s-05) 0}
dl.rows-grid>dd{margin-bottom:var(--s-2)}
ol.ob-steps{flex-wrap:nowrap;overflow-x:auto;gap:var(--s-1) var(--s-4);scrollbar-width:none}
ol.ob-steps li{flex:none;white-space:nowrap}
}
/* The glossary sits at the foot of the screen on a short page, not under its last line. */
@media (min-width:721px){
.content{min-height:100vh}
.content>main{flex:1 0 auto}
/* Home is short when all is well: what it was built from follows its last line. */
.content>main:has(>.now-now){flex:none}
}
/* A phone's header is one line: the name of the page and Sign out. The wordmark shows once the rail has one row only. */
@media (max-width:720px){
.pagehead:not(:has(.head-right>:not(.signout))){flex-wrap:nowrap;align-items:center}
.pagehead:not(:has(.head-right>:not(.signout))) .crumb{flex:1 1 auto;min-width:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.pagehead:not(:has(.head-right>:not(.signout))) .head-right{flex:0 0 auto}
.pagehead:not(:has(.head-right>:not(.signout))) .head-right>.signout{flex:none}
}
/* Settings: an index of short lines in two columns, single track sections, and 36px/44px find grid. */
main .settings-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3);margin:0 0 var(--s-1)}
main .settings-head>h1{margin:0}
main .settings-head>.lede{margin:0;font-size:var(--t-13);line-height:var(--lh-row)}
main .settings-head>details.fold.why{margin:0}
main .settings-head>details.fold.why[open]{flex-basis:100%}
main .settings-head>p.banner{flex-basis:100%;margin:var(--s-1) 0 0}
main nav.section-tabs[data-settings-tabs]{gap:var(--s-05) var(--s-2);padding:0 0 var(--s-1);margin:0 0 var(--s-2);border-bottom:var(--hairline) solid var(--line-1)}
main nav.section-tabs[data-settings-tabs] a{padding:var(--s-1) var(--s-2);font-size:var(--t-15);color:var(--fg-2)}
main nav.section-tabs[data-settings-tabs] a:first-child:not([aria-current]){margin-inline-start:calc(-1 * var(--s-2))}
main nav.section-tabs[data-settings-tabs] a[aria-current]{color:var(--fg-1)}
main nav.section-tabs[data-settings-tabs]:not(:has([aria-current])) a{text-decoration:underline;text-decoration-color:var(--line-3);text-underline-offset:4px}
main .settings-toolbar{position:sticky;top:calc(var(--sticky-header) + var(--banner-h,0px));z-index:3;display:flex;flex-wrap:wrap;align-items:end;justify-content:space-between;gap:var(--s-1) var(--s-4);margin:0 0 var(--s-1);padding:var(--s-05) 0 var(--s-1);background:var(--bg-0)}
main .settings-index li{position:relative}
main .settings-index li:hover{background:var(--bg-1)}
main .settings-index li>a:first-child::after{content:"";position:absolute;inset:0}
main form.settings-find{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:var(--s-2);align-items:center;flex:1 1 300px;max-width:560px;width:100%;margin:0}
main form.settings-find>label{grid-column:1/-1;margin:0;font-size:var(--t-13);color:var(--fg-3)}
main form.settings-find>input[type=text]{max-width:none;min-height:var(--h-row)}
main form.settings-find>button{min-height:var(--h-row);white-space:nowrap}
main .settings{display:grid;grid-template-columns:minmax(0,1fr);gap:var(--s-4);align-items:start}
main .settings-index{columns:2;column-gap:var(--s-8);margin:var(--s-3) 0 0}
main .settings-index>section{break-inside:avoid;margin:0 0 var(--s-6)}
main .settings-index h2{margin:0 0 var(--s-1)}
main .settings-index ul{max-width:none;margin:0;padding:var(--s-1) 0 0;border-top:var(--hairline) solid var(--line-1);list-style:none}
main .settings-index li{display:grid;grid-template-columns:minmax(0,14rem) minmax(0,1fr);gap:0 var(--s-3);align-items:center;min-height:var(--h-row);max-width:none;margin:0 calc(-1 * var(--s-2));padding:0 var(--s-2);border-radius:var(--r);scroll-margin-top:calc(var(--sticky-header) + var(--banner-h,0px) + var(--s-12) + var(--s-8))}
@media (max-width:900px){main .settings-index{columns:1}}
/* On a phone a setting is its name with its value under it, and a line above it, so a value of two lines has one owner. */
@media (max-width:640px){main .settings-index ul{padding:0;border-top:0}
main .settings-index li{grid-template-columns:minmax(0,1fr);gap:var(--s-05);justify-items:start;margin:0;padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1);border-radius:0}
main .settings-index li>a:first-child{min-height:0;padding-block:0}}
main .settings-body{min-width:0}
main .settings-section.card{padding:var(--s-4);margin:0 0 var(--s-4);scroll-margin-top:calc(var(--sticky-header) + var(--banner-h,0px) + var(--s-12) + var(--s-8))}
main .settings-section>h2{margin:0 0 var(--s-1)}
main .settings-section>.lede{margin:0 0 var(--s-3);font-size:var(--t-13);line-height:var(--lh-row)}
main .settings-section table.setting-rows{margin:0 0 var(--s-3)}
main .settings-section table.setting-rows td:first-of-type{color:var(--fg-1)}
main .settings-section table.setting-rows .setting-state{display:inline-block;margin-right:var(--s-2);font-weight:var(--w-semibold);color:var(--fg-1)}
main .settings-section table.setting-rows .setting-state.warn{color:var(--warn)}
main .settings-section table.setting-rows .setting-prov{color:var(--fg-3)}
main .settings-found.card{margin:var(--s-3) 0 0;padding:var(--s-4)}
@media (pointer:coarse){
main form.settings-find>input[type=text],main form.settings-find>button{min-height:var(--h-action)}
}
@media (max-width:760px){
main .settings-head{gap:var(--s-05) var(--s-2);margin:0 0 var(--s-1)}
main .settings-toolbar{position:static;margin:0 0 var(--s-1);padding:var(--s-05) 0 var(--s-1);gap:var(--s-1)}
main form.settings-find{flex:1 1 100%}
main form.settings-find>input[type=text],main form.settings-find>button{min-height:var(--h-action)}
main nav.section-tabs[data-settings-tabs]{gap:0 var(--s-2);padding:0 0 var(--s-05);margin:0 0 var(--s-1);border-bottom:var(--hairline) solid var(--line-1)}
main nav.section-tabs[data-settings-tabs] a:first-child:not([aria-current]){margin-inline-start:0}
main nav.section-tabs[data-settings-tabs] a{padding:var(--s-05) 0;margin-inline-end:var(--s-2);min-height:var(--h-button);border-radius:0;background:transparent;border-bottom:2px solid transparent;color:var(--fg-3)}
main nav.section-tabs[data-settings-tabs] a[aria-current]{background:transparent;border-bottom-color:var(--fg-1);color:var(--fg-1)}
}
@media (max-width:499px){
.sidebar:not(:has(.nav-more)) .sidebar-brand .wordmark{display:block}
}
`;
