// Now's state band and the attack strip, appended to the console's stylesheet in place (css.ts).
export const NOW_CSS = `
/* An attack anywhere is on every page: one full-width red line under the header, linking to the case. */
.attack-strip{overflow-wrap:anywhere;display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3);margin:0;max-width:none;padding:var(--s-2) var(--s-6);
background:var(--attack-fill);color:var(--fg-1);border-left:6px solid var(--attack-line);font-size:var(--t-13);line-height:var(--lh-row)}
.attack-strip[hidden]{display:none}
.attack-strip.strip-unread{background:var(--bg-2);color:var(--fg-1);border-left:3px solid var(--fg-1)}
.attack-strip b{font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);color:var(--attack)}
.attack-strip.strip-unread b{color:inherit}
.attack-strip a{color:inherit;font-weight:var(--w-semibold);text-decoration-color:currentColor}
.pill.demo{color:var(--fg-2);border-color:var(--line-3);font-size:var(--t-13)}
.now .muted{color:var(--fg-3)}
.now p.muted{font-size:var(--t-13)}
.now .label{font-size:var(--t-13)}
.now-ember .label{color:inherit}
.now-state{margin:0 0 var(--s-6)}
/* The attack band is a dark red card: its thick left rule and its eyebrow are the attack colours, and the words sit
   Paper on the attack ground at full contrast. Blinded is not an attack, so that band keeps the Surface ground and a
   caution rule. */
.now-ember{background:var(--attack-fill);color:var(--fg-1);border:var(--hairline) solid var(--attack-line);border-left:6px solid var(--attack-line);border-radius:var(--r);padding:var(--s-5) var(--s-6);margin:0 0 var(--s-4)}
.now-ember:not(.attack){background:var(--bg-1);border-color:var(--line-3);border-left-color:var(--wd-caution)}
.now-ember p,.now-ember li,.now-ember dd,.now-ember dt,.now-ember h1,.now-ember h2,.now-ember a,.now-ember b,.now-ember .muted{color:inherit}
.now-ember a{text-decoration-color:currentColor}
/* Waiting for the first scan: nothing is wrong, so no alarm ground and no caution rule. */
.now-wait{background:var(--bg-1);color:var(--fg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);padding:var(--s-5) var(--s-6);margin:0 0 var(--s-4)}
.now-wait .band-top{margin:0 0 var(--s-2)}
.now-wait .band-word{color:var(--fg-2)}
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
.health-waiting::before{content:var(--mark-wait)}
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
.now-ember .band-grid{grid-template-columns:repeat(3,minmax(0,1fr));margin:var(--s-5) 0 var(--s-4);padding-top:var(--s-4);border-top:var(--hairline) solid var(--line-1)}
.band-grid dt{font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);margin:0 0 var(--s-1);color:var(--fg-3)}
.band-grid dd{margin:0;font-size:var(--t-15);line-height:var(--lh-row);overflow-wrap:anywhere}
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
#contain-rolling td,#contain-rolling thead th[scope=col]{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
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
/* After a quiet spell with a plan ready, one line points at the action (client.ts); it moves only if motion is welcome. */
.now-ember .coach{flex-basis:100%;margin:0;max-width:var(--w-prose);padding:var(--s-2) var(--s-3);border-left:3px solid var(--fg-1);background:var(--bg-2);font-size:var(--t-15);line-height:var(--lh-row);color:var(--fg-1)}
.now-ember .coach[hidden]{display:none}
@keyframes coachIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion:no-preference){.now-ember .coach{animation:coachIn var(--t-dialog) var(--ease)}}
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
.now-ember .band-grid{background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-3)}
.band-grid dd:has(>.segs-n){display:flex;flex-direction:column;align-items:flex-start}
.band-grid .segs-n{display:block;order:-1;font:var(--w-semibold) var(--t-20)/1.2 var(--sans);font-variant-numeric:tabular-nums;color:var(--fg-1)}
.now-sect.needs .items.shared-urgency{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:var(--s-3)}
.now-sect.needs .shared-urgency>.item.need{min-width:0;grid-template-columns:minmax(0,1fr);gap:var(--s-2);padding:var(--s-3);background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
.now-sect.needs .item.need .act{justify-self:start;max-width:100%;white-space:normal;overflow-wrap:anywhere}
.now-sect.needs .shared-urgency>.item.need:has(>.act:only-child){padding:0}
.now-sect.needs .shared-urgency>.item.need>.act:only-child{justify-self:stretch;min-height:var(--h-action);border:0;justify-content:space-between}
.now-sect.needs .shared-urgency>.item.need>.act:only-child::after{content:"›";font-weight:var(--w-semibold);color:var(--fg-1)}
.now-sect.needs .shared-urgency>.item.need:only-child{grid-column:1/-1}
@media(min-width:761px){.now-sect.needs .shared-urgency>.item.need:only-child:has(>.what+.act){grid-template-columns:minmax(0,1fr) fit-content(35%);align-items:center}}
@media(max-width:760px){.now-sect.needs .items.shared-urgency{grid-template-columns:minmax(0,1fr)}}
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
.now-off{border:var(--hairline) solid var(--line-3);border-radius:var(--r);padding:var(--s-5) var(--s-6);margin:0 0 var(--s-6);background:var(--bg-1)}
.now-off .off-head{font:var(--w-semibold) var(--t-20)/1.25 var(--sans);letter-spacing:var(--ls-22);color:var(--fg-1);margin:0 0 var(--s-2)}
.now-quiet{font:var(--w-semibold) var(--t-20)/1.25 var(--sans);letter-spacing:var(--ls-22);color:var(--fg-1);margin:0 0 var(--s-2)}
h1.now-quiet{font-size:var(--t-28)}
.watching{margin:0 0 var(--s-4)}
.watching.look{background:var(--bg-1);border:var(--hairline) solid var(--line-3);border-left:6px solid var(--wd-caution);border-radius:var(--r);padding:var(--s-5) var(--s-6)}
.scope{margin:0 0 var(--s-2)}
.watch-scope-cells{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:var(--s-3);margin:0 0 var(--s-3)}
.watch-scope-cell{display:flex;flex-direction:column;gap:var(--s-1);padding:var(--s-3);background:var(--bg-inset);border:var(--hairline) solid var(--line-1);border-radius:var(--r);font-size:var(--t-13);line-height:var(--lh-row)}
.watch-scope-cell .cap{font-weight:var(--w-semibold);color:var(--fg-1)}
@media(max-width:640px){.watch-scope-cells{grid-template-columns:minmax(0,1fr)}}
.agent-line{font-size:var(--t-15);max-width:var(--w-prose);line-height:var(--lh-prose);margin:var(--s-2) 0 0}
/* What is not ready yet, under the card's action: small type, one line each, below a hairline. */
.now-notes{margin:var(--s-4) 0 0;padding:var(--s-3) 0 0;border-top:var(--hairline) solid var(--line-1)}
.now-notes .now-note,.now-notes .agent-line{font-size:var(--t-13);line-height:var(--lh-row);color:var(--fg-3);max-width:var(--w-prose);margin:0 0 var(--s-1)}
.need[data-delivery] .what>p:first-child{color:var(--warn)}
.watching .delivery-line{margin:var(--s-2) 0 var(--s-3)}
.agent-line>a{font-weight:var(--w-semibold)}
.now-off .off-line{margin:0 0 var(--s-2);max-width:var(--w-prose);line-height:var(--lh-prose);color:var(--fg-2)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(320px,100%),1fr));gap:var(--s-4);margin:0 0 var(--s-4)}
.case-card{padding:var(--s-5);border:var(--hairline) solid var(--line-3);border-radius:var(--r);background:var(--bg-1)}
.case-card.suspected{border-color:var(--fg-1)}
.card-head{font:var(--w-semibold) var(--t-20)/1.25 var(--sans);letter-spacing:var(--ls-22);color:var(--fg-1);margin:0 0 var(--s-2)}
.card-head a{text-decoration:none}
.card-head a:hover{text-decoration:none}
.reach-line{display:flex;gap:var(--s-3);align-items:baseline;margin:0 0 var(--s-3)}
@media (max-width:640px){
.now-ember .band-grid{margin:var(--s-2) 0 0;gap:var(--s-2);padding:var(--s-1) var(--s-2)}
.now-ember{padding:var(--s-3)}
.watching.look{padding:var(--s-2) var(--s-3)}
.now-ember .band-sev{margin-bottom:var(--s-2)}
.now-sect.needs .shared-urgency>.item.need{padding:var(--s-1) var(--s-2);gap:var(--s-1)}
@media(max-width:400px){.now-sect.needs .shared-urgency>.item.need{background:var(--bg-inset);border:var(--hairline) solid var(--line-1);padding:var(--s-1) var(--s-2)}}
.now-sect.needs .items.shared-urgency{gap:var(--s-2)}
}
/* Under attack, everything that can wait sits under one divider. */
/* Under attack Ask is its input line: no suggestions, no empty-state sentence. */
/* A promise is said on the row it is made for. */
.row-promise{display:block;margin:var(--s-05) 0 0;font:var(--w-regular) var(--t-13)/var(--lh-row) var(--sans);color:var(--fg-3)}`;
