// Now's state band and the attack strip, appended to the console's stylesheet in place (css.ts).
export const NOW_CSS = `
/* An attack anywhere is on every page: one full-width red line under the header, linking to the case. */
.attack-strip{overflow-wrap:anywhere;display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3);margin:0;max-width:none;padding:var(--s-2) var(--s-6);
background:var(--attack-fill);color:var(--fg-1);border-left:6px solid var(--attack-line);font-size:var(--t-15);line-height:var(--lh-row)}
.attack-strip[hidden]{display:none}
@media (max-width:720px){.attack-strip{row-gap:0;padding-block:var(--s-1)}}
.attack-strip.strip-unread{background:var(--bg-2);color:var(--fg-1);border-left:3px solid var(--fg-1)}
.attack-strip b{font:var(--w-semibold) var(--t-15)/var(--lh-tight) var(--sans);color:var(--attack)}
.attack-strip.strip-unread b{color:inherit}
.attack-strip a{color:inherit;font-weight:var(--w-semibold);text-decoration-color:currentColor}
.pill.demo{color:var(--fg-2);border-color:var(--line-3);font-size:var(--t-13)}
.now .muted{color:var(--fg-3)}
.now p.muted{font-size:var(--t-13)}
.now .label{font-size:var(--t-13)}
.now-ember .label{color:inherit}
.now-state{margin:0 0 var(--s-5)}
/* With no problem to list, the state is the page: it stands in a card, and its way on is a button. */
.now-now>.now-state:first-child:not(:has(~.fix-first,>.cards,>.attack-card)){padding:var(--s-5);border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:var(--bg-1)}
.now-state .page-head{margin:0 0 var(--s-3)}
.now-state h1{text-wrap:balance}
.needs-page>ul.needs>.need{padding:0 0 var(--s-3);border-bottom:0}
.now-state>.state-line+.cards{margin-top:var(--s-5)}
.now-state>.state-line+.warn{margin-top:var(--s-3)}
.now-state>.cards:last-child{margin-bottom:0}
/* The first scan runs and nothing else is on the page: the one way on is the button. */
.now-state:not(:has(.button)) .state-line[data-warden-state=starting]>a{display:flex;align-items:center;width:fit-content;min-height:var(--h-button);margin-top:var(--s-4);padding:0 var(--s-4);border-radius:var(--r);background:var(--wd-action);color:var(--wd-on-action);font-weight:var(--w-semibold);text-decoration:none}
.now-state:not(:has(.button)) .state-line[data-warden-state=starting]>a:hover{background:var(--wd-action-hover)}
.now-now .all-findings{margin:0 0 var(--s-4)}
.now-now>.now-state:first-child+.all-findings>.button{background:var(--wd-action);border-color:var(--wd-action);color:var(--wd-on-action)}
.now-now>.now-state:first-child+.all-findings>.button:hover{background:var(--wd-action-hover);border-color:var(--wd-action-hover)}
.gap-list{display:grid;gap:var(--s-2);margin:0;padding:0;list-style:none}
main .gap-list{max-width:none}
main .gap-list>li{position:relative;margin:0;max-width:88ch;line-height:var(--lh-row)}
.gap-list:has(>[data-gap])>li{padding-left:var(--s-5)}
.gap-list>li[data-gap]::before{position:absolute;left:0;content:var(--mark-look);color:var(--warn)}
.gap-list>li[data-choice]{color:var(--fg-2)}
.gap-list>li[data-gap]+li[data-choice]{margin-top:var(--s-2);padding-top:var(--s-3);border-top:var(--hairline) solid var(--line-1)}
/* Health's head: the state, what is not checked, and four lines that each hold a mark, a name, what it does and a time. */
.install-status{margin:0 0 var(--s-5)}
:is(#not-checked,#is-warden-running){margin:0 0 var(--s-5)}
.parts{display:grid;margin:0;padding:0;list-style:none}
main .parts{max-width:none}
main .parts>li{display:grid;grid-template-columns:var(--s-5) 8.5rem minmax(0,1fr) auto;align-items:baseline;gap:0;margin:0;padding:var(--s-2) 0;max-width:none;border-top:var(--hairline) solid var(--line-1);line-height:var(--lh-row)}
.parts>li::before{content:var(--mark-ok);color:var(--good)}
.parts>li[data-tone=warn]::before{content:var(--mark-look);color:var(--warn)}
.parts>li[data-tone=bad]::before{content:var(--mark-failing);color:var(--warn)}
.parts>li[data-tone=neutral]::before{content:var(--mark-look);color:var(--fg-3)}
.parts b{font-weight:var(--w-semibold)}
.parts a{white-space:nowrap}
.parts .when{padding-left:var(--s-4);color:var(--fg-3);font-size:var(--t-13);font-variant-numeric:tabular-nums}
.parts+p{margin:var(--s-3) 0 0}
@media (max-width:640px){
main .parts>li{grid-template-columns:var(--s-5) minmax(0,1fr)}
.parts>li>span{grid-column:2}
.parts>li>.when{padding-left:0}
main .gap-list a{display:block;width:fit-content}
}
details.support{margin:0 0 var(--s-4)}
details.support[open]>summary{margin-bottom:var(--s-3)}
/* The attack band is a dark red card: its thick left rule and its eyebrow are the attack colours, and the words sit
   Paper on the attack ground at full contrast. Blinded is not an attack, so that band keeps the Surface ground and a
   caution rule. */
.now-ember{background:var(--attack-fill);color:var(--fg-1);border:var(--hairline) solid var(--attack-line);border-left:6px solid var(--attack-line);border-radius:var(--r);padding:var(--s-5) var(--s-6);margin:0 0 var(--s-4)}
.now-ember:not(.attack){background:var(--bg-1);border-color:var(--line-3);border-left-color:var(--wd-caution)}
.now-ember p,.now-ember li,.now-ember dd,.now-ember dt,.now-ember h1,.now-ember h2,.now-ember a,.now-ember b,.now-ember .muted{color:inherit}
.now-ember a{text-decoration-color:currentColor}
/* Waiting for the first scan: nothing is wrong, so no alarm ground and no caution rule. */
.now-wait{background:var(--bg-1);color:var(--fg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);padding:var(--s-5) var(--s-6);margin:0 0 var(--s-4)}
.now-wait .band-lede{margin:0 0 var(--s-3);max-width:var(--w-prose);font-size:var(--t-15);line-height:var(--lh-row);color:var(--fg-2)}
.now-wait .band-facts{margin:0 0 var(--s-4);max-width:var(--w-prose);font-size:var(--t-13);line-height:var(--lh-row);color:var(--fg-3)}
.chat.chat-wait{margin:0 0 var(--s-4);padding:0;background:none;border:0}
.chat-wait .chat-off-words{margin:0;font-size:var(--t-13);color:var(--fg-3)}
@media (max-width:720px){
.pagehead:has(.livehead-wait){flex-wrap:nowrap}
.pagehead:has(.livehead-wait) .crumb{flex:1 1 auto;min-width:0}
.pagehead:has(.livehead-wait) .head-right{flex:0 0 auto}
.pagehead:has(.livehead-wait) .head-right>.signout{flex:none}
.pagehead:has(.livehead-wait) .head-right>.livehead-wait{flex:0 0 auto}
}
.health-waiting,.rail-badge .health-waiting{color:var(--fg-3);border-color:var(--line-3)}
.health-waiting::before{content:var(--mark-look)}
.now-ember .band+.band{margin-top:var(--s-5);padding-top:var(--s-5);border-top:var(--hairline) solid var(--line-3)}
.now-ember .band-eyebrow{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-3);margin:0 0 var(--s-2);max-width:none;
font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);color:var(--attack)}
.now-ember .band-eyebrow .band-word,.now-ember .band-word{color:var(--attack)}
.now-ember:not(.attack) .band-eyebrow,.now-ember:not(.attack) .band-eyebrow .band-word,.now-ember:not(.attack) .band-word{color:var(--wd-caution)}
.now-ember .chip-live{font:var(--w-semibold) var(--t-13)/1.3 var(--sans);color:var(--fg-1);font-variant-numeric:tabular-nums}
.now-ember .band-lede{margin:0 0 var(--s-2);max-width:var(--w-prose);font-size:var(--t-15);line-height:var(--lh-row);color:var(--fg-2)}
.band-top{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3);margin:0 0 var(--s-2);max-width:none;
font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans)}
.band-word{font-weight:var(--w-semibold)}
.band-head{margin:0 0 var(--s-2);max-width:56ch}
h2.band-head{font:var(--type-section)}
.band-sev{margin:0 0 var(--s-4);max-width:none}
.band-count{font-weight:var(--w-semibold);max-width:none}
h1.band-count{margin:0 0 var(--s-4)}
.band-quiet{margin:0 0 var(--s-3);font-size:var(--t-15);max-width:var(--w-prose)}
.band-related{margin:0 0 var(--s-4)}
.band-related ul,.blind-lines{margin:var(--s-1) 0 0;padding:0;list-style:none}
.band-related li,.blind-lines li{margin:0 0 var(--s-1);font-size:var(--t-15);line-height:var(--lh-row);overflow-wrap:anywhere}
.blind-lines{margin:0 0 var(--s-3)}
.band-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--s-4) var(--s-5);margin:0 0 var(--s-4)}
.now-ember .band-grid{grid-template-columns:repeat(3,minmax(0,1fr));margin:var(--s-5) 0 var(--s-4);padding-top:var(--s-4);border-top:var(--hairline) solid var(--attack-line)}
.band-grid dt{font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);margin:0 0 var(--s-1);color:var(--fg-3)}
.band-grid dd{margin:0;font-size:var(--t-15);line-height:var(--lh-row);overflow-wrap:anywhere}
.band-grid dd>details:not([open]){margin:0}
.band-grid dd>p{margin:var(--s-1) 0 0}
@media (max-width:860px){.now-ember .band-grid .fold>summary{padding-block:var(--s-3);margin-block:calc(-1*var(--s-2))}}
.now-ember .band-grid dt{color:var(--fg-3)}
.band-grid .big{display:block;font:var(--w-semibold) var(--t-20)/1.2 var(--sans);font-variant-numeric:tabular-nums;margin:0 0 var(--s-1)}
main .band ol.items{margin-top:var(--s-3)}
main .band-grid ul.reach,main ul.reach{margin:0;padding:0;list-style:none}
.band-grid .of{display:block;margin:0 0 var(--s-1);font-size:var(--t-13)}
main ul.also{list-style:none;margin:var(--s-3) 0 0;padding:0}
main ul.also li{margin:0 0 var(--s-1);font-size:var(--t-13)}
.contain-lead{font-size:var(--t-15);color:var(--fg-1)}
/* The rolling figures are a column of numbers: right-aligned, tabular, and clear of the line under the table. */
#contain-rolling table{margin:0 0 var(--s-3)}
#contain-rolling td{font-variant-numeric:tabular-nums}
@media (min-width:641px){#contain-rolling td,#contain-rolling thead th[scope=col]{text-align:right;white-space:nowrap}}
main ul.reach li{margin:0 0 var(--s-1);font-size:var(--t-15);line-height:var(--lh-row)}
/* Now's reach line is one sentence whose names are chips, so it flows as text rather than stacking its parts. */
main .band-grid ul.reach li,main .reach-line ul.reach li{display:block}
.cert{display:block;font:var(--w-semibold) var(--t-13)/var(--lh-row) var(--sans)}
.band-act{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-3) var(--s-5);margin:var(--s-4) 0 0;max-width:none}
.band-act + .band-quiet{margin:var(--s-2) 0 0}
.band-progress{margin:0;font-size:var(--t-15);line-height:var(--lh-row);color:var(--fg-1)}
/* Each case has one filled action. */
.now-ember .button.sign{min-height:var(--h-action);padding:var(--s-1) var(--s-5);font-size:var(--t-15)}
.now-ember .button.sign[data-coached]{outline:2px solid var(--wd-focus);outline-offset:3px}
/* What the action does, in one small line. After a quiet spell only the ring above is new, so nothing on the page moves. */
.now-ember .coach{flex-basis:100%;margin:0;max-width:none;font-size:var(--t-13);line-height:var(--lh-row);color:var(--fg-2)}
.button.ghost{background:transparent;border-color:currentColor;color:inherit}
.button.ghost:hover{background:transparent;color:inherit;text-decoration:underline}
.growing{font-weight:var(--w-semibold);color:var(--fg-1)}
.segs{display:flex;gap:var(--s-05);height:8px;margin:var(--s-1) 0 0;max-width:280px}
.segs i{flex:1 1 0;min-width:3px;border-radius:var(--r);border:var(--hairline) solid currentColor;background:transparent}
.segs i.on{background:var(--fg-1)}
.segs.steps{margin-top:var(--s-2)}
/* Containment is a proportion. The number is already in the line above it. */
.band-grid .segs:not(.steps){gap:var(--s-05);width:100%;max-width:240px;height:10px}
.band-grid .segs:not(.steps) i{min-width:0;border:var(--hairline) solid var(--line-3);border-radius:var(--r);background:transparent}
.band-grid .segs:not(.steps) i.on{background:var(--fg-1);border-color:var(--fg-1)}
.band-grid dd:has(>.segs-n){display:flex;flex-direction:column;align-items:flex-start}
.band-grid .segs-n{display:block;order:-1;margin-left:0;font:var(--w-semibold) var(--t-20)/1.2 var(--sans);font-variant-numeric:tabular-nums;color:var(--fg-1)}
.todo .act{max-width:100%;white-space:normal;overflow-wrap:anywhere}
@media (max-width:1100px){.now-ember .band-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media(max-width:640px){.now-ember .band-grid{grid-template-columns:repeat(2,minmax(0,1fr))}.now-ember .band-grid>div:first-child{grid-column:1/-1}}
@media(max-width:359px){.now-ember .band-grid{grid-template-columns:minmax(0,1fr)}.now-ember .band-grid>div:first-child{grid-column:auto}}
.swarm{display:flex;flex-wrap:wrap;align-items:flex-end;gap:var(--s-3);margin:0;padding:var(--s-3) 0 0;border-top:var(--hairline) solid currentColor}
main .swarm ol{display:flex;flex-wrap:wrap;gap:var(--s-4);margin:0;padding:0;list-style:none;max-width:none}
main .swarm li{display:flex;flex-direction:column;gap:var(--s-1);margin:0}
.swarm .gen{font:var(--w-semibold) var(--t-13)/1 var(--mono)}
.swarm .nodes{display:flex;gap:var(--s-1)}
.node{display:inline-block;width:12px;height:12px;border-radius:var(--r);border:var(--hairline) solid currentColor;background:transparent}
.node.acting{background:var(--fg-1)}
.quiet-link{font-size:var(--t-13)}
.scope{margin:0 0 var(--s-2)}
.agent-line{font-size:var(--t-15);max-width:var(--w-prose);line-height:var(--lh-prose);margin:var(--s-2) 0 0}
/* What is not ready yet, under the card's action: small type, one line each, below a hairline. */
.now-notes{margin:var(--s-4) 0 0;padding:var(--s-3) 0 0;border-top:var(--hairline) solid var(--line-1)}
.now-notes .now-note,.now-notes .agent-line{font-size:var(--t-13);line-height:var(--lh-row);color:var(--fg-3);max-width:var(--w-prose);margin:0 0 var(--s-1)}
.agent-line>a{font-weight:var(--w-semibold)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(320px,100%),1fr));gap:var(--s-4);margin:0 0 var(--s-4)}
.case-card{padding:var(--s-5);border:var(--hairline) solid var(--line-3);border-radius:var(--r);background:var(--bg-1)}
.case-card.suspected{border-color:var(--fg-1)}
.card-head{font:var(--w-semibold) var(--t-20)/1.25 var(--sans);letter-spacing:var(--ls-22);color:var(--fg-1);margin:0 0 var(--s-2)}
.card-head a{text-decoration:none}
.card-head a:hover{text-decoration:none}
.reach-line{display:flex;gap:var(--s-3);align-items:baseline;margin:0 0 var(--s-3)}
@media (max-width:640px){
.now-ember .band-grid{margin:var(--s-3) 0 0;gap:var(--s-3);padding:var(--s-3) 0 0}
.now-ember{padding:var(--s-3)}
.now-ember .band-sev{margin-bottom:var(--s-2)}
}
/* Under attack, everything that can wait sits under one divider. */
/* Under attack Ask is its input line: no suggestions, no empty-state sentence. */
/* A promise is said on the row it is made for. */
.row-promise{display:block;margin:var(--s-05) 0 0;font:var(--w-regular) var(--t-13)/var(--lh-row) var(--sans);color:var(--fg-3)}`;
