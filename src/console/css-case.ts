// The Cases list and the case page, appended to the console's stylesheet (css.ts).
export const CASE_CSS = `
/* the live frame */
.case-bar{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-5);margin:0 0 var(--s-5);
padding:var(--s-3) var(--s-5);border:var(--hairline) solid var(--line-3);border-radius:var(--r);background:var(--bg-1);color:var(--fg-1)}
.case-bar-main{min-width:0;display:flex;align-items:center;flex-wrap:wrap;gap:var(--s-2) var(--s-3)}
.case-bar .case-status{font:var(--w-semibold) var(--t-20)/1.2 var(--sans);letter-spacing:var(--ls-17)}
.case-bar .because{font-size:var(--t-15)}
.case-bar-basis{flex-basis:100%;font-size:var(--t-13)}
.case-bar-conf{flex-basis:100%;font-size:var(--t-13)}
.case-bar-more{flex-basis:100%;display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-4);font-size:var(--t-13)}
.case-bar-more .case-bar-basis{flex-basis:auto}
.case-bar-exposed{color:inherit}
.case-bar-live{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-3);font:var(--w-regular) var(--t-13)/1.3 var(--mono)}
.live-dot{display:inline-block;width:8px;height:8px;background:var(--fg-1);opacity:.5}
.cc.cc-pulse .live-dot{opacity:1}
.cc.stale .live-dot{background:var(--fg-3);opacity:1}
.case-bar.case-suspected{border-color:var(--fg-1)}
.case-bar.case-closed{border-color:var(--line-1)}
.case-bar.case-contained{border-color:var(--signed);border-left-width:4px;background:var(--bg-2)}
.case-bar.case-contained .case-status{color:var(--signed)}
.case-bar.case-contained .case-status::before{content:"✓ "}
.case-bar.case-contained .case-status{font-size:var(--t-20);letter-spacing:var(--ls-22)}
.case-bar-left{font:var(--w-semibold) var(--t-15)/1.4 var(--sans);color:var(--fg-1)}
main .case-bar p.case-bar-since{flex-basis:100%;margin:0;max-width:none;font-size:var(--t-15);color:var(--fg-1)}
.case-bar-steps{font:var(--w-semibold) var(--t-15)/1.4 var(--sans);font-variant-numeric:tabular-nums}
.case-bar.case-attack{background:var(--attack-fill);border-color:var(--attack-line);color:var(--fg-1)}
.case-bar.case-blind{border-color:var(--wd-caution)}
.case-attack .live-dot{background:var(--attack)}
.case-blind .live-dot{background:var(--wd-caution)}
.cc-cases .cases-live{display:flex;flex-wrap:wrap;align-items:center;max-width:none;gap:var(--s-1) var(--s-3);font:var(--w-regular) var(--t-13)/1.3 var(--sans);color:var(--fg-3);font-variant-numeric:tabular-nums}

.cases-live>.live-dot,.cases-live>.live-dot+span,.cases-live>.live-clock{flex:none;white-space:nowrap}
.cases-live>span{min-width:0;max-width:100%;overflow-wrap:normal}
.cases-live>.sep{display:none}
.cc-cases .cases-empty{max-width:none;padding:var(--s-5)}
.cc-cases .cases-empty p{max-width:80ch}
.cc-cases+.delivery-line{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3);max-width:none;font-size:var(--t-13)}
.cc-cases+.delivery-line[data-delivery=test_needed]{border:0;padding:0;color:var(--fg-3)}
.cc-cases+.delivery-line>a{display:inline-flex;align-items:center;min-height:var(--h-button)}
.cc-cases+.delivery-line time{white-space:nowrap}

/* the headline and its figures; under attack the head is the same red band as on Home */
.cc-headline.case-attack{margin:0 0 var(--s-4);padding:var(--s-4) var(--s-5);border-left:6px solid var(--attack-line);border-radius:var(--r);background:var(--attack-fill)}
.cc-headline.case-attack .page-head{margin-bottom:0}
.cc-headline h1{max-width:42ch;text-wrap:balance;margin:0 0 var(--s-2)}
.cc-headline p.cc-count{margin:0 0 var(--s-2);max-width:none;font-size:var(--t-15);color:var(--fg-2)}
.cc-headline p.cc-created{margin:0 0 var(--s-2);max-width:none;font-size:var(--t-15);color:var(--fg-2)}
.cc-figures .stat .sub{font-size:var(--t-13);color:var(--fg-3)}
.cc-ref{font:var(--w-regular) var(--t-13)/1.3 var(--mono);color:var(--fg-3);margin:0 0 var(--s-2)}
.cc-who{font-size:var(--t-15);color:var(--fg-2)}
.cc-figures{margin:var(--s-4) 0 var(--s-3)}
.cc-response-line{display:flex;align-items:baseline;gap:var(--s-3);flex-wrap:wrap}
.cc-note{font-size:var(--t-13);color:var(--fg-3)}
.cc .muted-line{color:var(--fg-3)}
.cc .mono{font-family:var(--mono)}
.cc-grid{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:0 var(--s-4);align-items:start}
@media (max-width:1100px){.cc-grid{grid-template-columns:minmax(0,1fr)}}
.cc-section h2{margin-top:0}
.cc .count{color:var(--fg-3);font-weight:var(--w-regular);font-variant-numeric:tabular-nums}

/* the response, read only: the signing panel renders into this section */
.response-state{font-size:var(--t-15);color:var(--fg-1)}
.plan h3{color:var(--fg-1)}
.plan-meta{font-size:var(--t-13);color:var(--fg-3)}
main ol.steps{list-style:none;padding:0;margin:var(--s-2) 0 var(--s-3);max-width:none}
main ol.steps li.step{display:grid;grid-template-columns:32px minmax(0,1fr) auto;gap:var(--s-2);margin:0;padding:var(--s-15) 0;
border-top:var(--hairline) solid var(--line-1);font-size:var(--t-15);line-height:var(--lh-row);color:var(--fg-2)}
.step-n{display:inline-flex;align-items:center;justify-content:center;width:var(--s-6);height:var(--s-6);background:var(--bg-2);border:var(--hairline) solid var(--line-1);border-radius:var(--r);font-family:var(--mono);color:var(--fg-1)}
.step-result{display:block;color:var(--fg-3)}
.step-status{font:var(--w-semibold) var(--t-13)/1.6 var(--mono);color:var(--fg-3);white-space:nowrap}
.step-running .step-status,.step-failed .step-status{color:var(--fg-1)}
.step-done .step-status::before{content:"✓ "}
.step-running .step-status::before{content:"› "}
.step-done{color:var(--fg-3)}

/* narrative, cites */
.cc-narrative{font-size:var(--t-15);color:var(--fg-1)}
a.cite{display:inline-block;margin-left:var(--s-05);padding:0 var(--s-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);
font:var(--w-regular) var(--t-13)/1.4 var(--mono);color:var(--fg-3);text-decoration:none;vertical-align:text-top}
a.cite:hover{color:var(--fg-1);border-color:var(--fg-1)}

/* the timeline */
main ol.timeline{list-style:none;padding:0;margin:0;max-width:none}
main ol.timeline li.tl{display:grid;grid-template-columns:84px minmax(0,1fr);gap:var(--s-3);margin:0;padding:var(--s-2) 0;
border-top:var(--hairline) solid var(--line-1)}
.tl-when{display:flex;flex-direction:column;gap:var(--s-05);font:var(--w-regular) var(--t-13)/1.3 var(--mono);color:var(--fg-3)}
.tl-when .mono{color:var(--fg-2)}
.tl-body p{margin:0;font-size:var(--t-15);color:var(--fg-1)}
main .tl-body p.tl-meta{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-2);margin-top:var(--s-1);font-size:var(--t-13);color:var(--fg-3)}
.tl-defend .tl-by,.tl-follow_up_read .tl-by{color:var(--fg-1)}
.tl-defend .tl-by::before{content:"◆ "}
.actor-chip{display:inline-block;padding:0 var(--s-15);border:var(--hairline) solid var(--line-3);border-radius:var(--r);
font:var(--w-regular) var(--t-13)/1.6 var(--mono);color:var(--fg-2);text-decoration:none;max-width:100%;overflow-wrap:anywhere}
.actor-chip .nm{display:inline;border:0;padding:0;background:none}
.actor-chip.held{border-style:dashed;color:var(--fg-3)}

/* actors, reach, exposure, activity */
table.actors td.estate,table.evidence td{overflow-wrap:anywhere}
.mark{display:inline-block;padding:0 var(--s-15);border:var(--hairline) solid var(--line-3);border-radius:var(--r);font:var(--w-semibold) var(--t-13)/1.6 var(--sans);white-space:nowrap}
.mark-active{border-color:var(--fg-1);color:var(--fg-1)}
.mark-held{border-style:dashed;border-color:var(--signed);color:var(--signed)}
.mark-quiet{color:var(--fg-3)}
tr.actor-held td{color:var(--fg-3)}
tr.actor-held td:first-child{border-left:2px solid var(--signed)}
.linked-head{margin-top:var(--s-5)}
main ul.exposed .rotate{font:var(--w-semibold) var(--t-13)/1.3 var(--sans);margin-right:var(--s-2)}
main ul.reach,main ul.exposed,main ul.coord,main ul.gaps{list-style:none;padding:0;max-width:none}
main ul.reach li{display:flex;flex-direction:column;gap:var(--s-05);padding:var(--s-2) 0;margin:0;border-top:var(--hairline) solid var(--line-1)}
.reach-cls{font:var(--w-semibold) var(--t-13)/1.4 var(--mono);color:var(--fg-3)}
.reach-how{color:var(--fg-1)}
.reach-cert{font-size:var(--t-13);color:var(--fg-3)}
.reach-seen .reach-cls::before{content:"● "}
.reach-allowed .reach-cls::before{content:"○ "}
main ul.exposed li{padding:var(--s-2) 0;margin:0;border-top:var(--hairline) solid var(--line-1)}
main ul.exposed p{margin:0;color:var(--fg-1)}
main ul.exposed p.do{color:var(--fg-2)}
main ul.gaps li::before,main ul.coord li::before{content:"– ";color:var(--fg-3)}
main ul.gaps li{max-width:var(--w-prose)}
main ol.feed{list-style:none;padding:0;margin:0;max-width:none}
main ol.feed li{margin:0;padding:var(--s-2) 0;border-top:var(--hairline) solid var(--line-1)}
main ol.feed p{margin:0;font-size:var(--t-15)}
main ol.feed p.feed-what{color:var(--fg-1)}
main ol.feed p.feed-why{color:var(--fg-3)}
.job{display:inline-block;margin-right:var(--s-2);font:var(--w-semibold) var(--t-13)/1.4 var(--sans);color:var(--fg-3)}
.job-defend{color:var(--fg-1)}
.ev-fold{margin:0 0 var(--s-4)}
.ev-spelled{margin:var(--s-2) 0}
.worked-opinion dd .mono{color:var(--fg-1)}
main p.worked-lead{max-width:var(--w-prose);font-size:var(--t-15);color:var(--fg-1)}
.worked-tech{margin-top:var(--s-3)}
.ev-fields{display:grid;grid-template-columns:auto minmax(0,1fr);gap:0 var(--s-2);margin:var(--s-1) 0 0;font:var(--w-regular) var(--t-13)/1.4 var(--mono);color:var(--fg-3)}
.ev-fields dd{margin:0;color:var(--fg-2);overflow-wrap:anywhere}
.ev-id{color:var(--fg-3)}

/* the record and actor tables on a phone: the console stacks every table under 640 px (css.ts), each cell under its
   data-label; here each row also reads as a card, and a record's fields stack so a long name never squeezes its value */
@media (max-width:599px){
main table.actors tr,main table.evidence tr{margin:0 0 var(--s-2);padding:var(--s-2) var(--s-3);border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
main table.actors tbody tr:last-child,main table.evidence tbody tr:last-child{border-bottom:var(--hairline) solid var(--line-1)}
main table.actors td:empty,main table.evidence td:empty{display:none}
.ev-fields{grid-template-columns:minmax(0,1fr)}
.ev-fields dt{overflow-wrap:anywhere}
.ev-fields dd{margin:0 0 var(--s-1)}
}

/* the swarm lineage tree */
/* The tree is drawn at its own size, so its letters stay 13px; a wide one scrolls inside this frame. */
.lineage-wrap{overflow-x:auto;margin:0 0 var(--s-3);padding:var(--s-3);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
svg.lineage{display:block;min-width:560px;height:auto}
.lineage text{font:var(--w-regular) var(--t-13)/1 var(--mono);fill:var(--fg-3)}
.lineage text.ln-gen{font:var(--w-semibold) var(--t-13)/1 var(--sans);fill:var(--fg-1)}
.lineage text.ln-count-held{fill:var(--signed)}
.lineage .ln-node rect{fill:var(--bg-1);stroke:var(--fg-1);stroke-width:1}
.lineage .ln-origin rect{stroke-width:2}
.lineage .ln-node text.ln-value{fill:var(--fg-1)}
.lineage .ln-active text .ln-mark{fill:var(--fg-1)}
.lineage text.ln-how{paint-order:stroke;stroke:var(--bg-1);stroke-width:4px;stroke-linejoin:round;fill:var(--fg-3)}
.lineage .ln-held rect{stroke:var(--signed);stroke-dasharray:4 3}
.lineage .ln-held text.ln-value{fill:var(--fg-2)}
.lineage .ln-held text .ln-mark{fill:var(--signed)}
.lineage .ln-node:hover rect{fill:var(--bg-2)}
.lineage .ln-edge path{fill:none;stroke:var(--line-3);stroke-width:1}
.lineage .ln-edge-held path{stroke:var(--signed);stroke-dasharray:3 3}
.lineage .ln-growing line{stroke:var(--fg-1);stroke-dasharray:4 4}
.lineage .ln-workload rect{rx:10}
.lineage .ln-linked rect{stroke:var(--fg-3);stroke-dasharray:2 4}
.lineage .ln-edge-linked path{stroke:var(--fg-3);stroke-dasharray:2 4}
.lineage .ln-linked-band line{stroke:var(--line-2)}
.lineage .ln-growing text{fill:var(--fg-1)}

/* the lineage as a list, under 640 px: every node, one group per wave, indented by wave */
main ol.lineage-list{display:none;list-style:none;padding:0;margin:0 0 var(--s-3);max-width:none}
@media (max-width:639px){.lineage-wrap{display:none}main ol.lineage-list{display:block}}
main ol.lineage-list li.ll-wave{margin:0 0 var(--s-3);padding-left:var(--s-3);border-left:var(--hairline) solid var(--line-3)}
main ol.lineage-list li.ll-d1{margin-left:var(--s-3)}
main ol.lineage-list li.ll-d2{margin-left:var(--s-5)}
main ol.lineage-list li.ll-d3,main ol.lineage-list li.ll-d4{margin-left:var(--s-6)}
main ol.lineage-list li.ll-linked{margin-left:0;border-left-style:dashed}
main ol.lineage-list p.ll-head{margin:0 0 var(--s-1);font:var(--w-semibold) var(--t-13)/1.3 var(--sans);color:var(--fg-1)}
main ol.lineage-list ul.ll-items{list-style:none;padding:0;margin:0;max-width:none}
main ol.lineage-list li.ll-item{margin:0 0 var(--s-1);padding:var(--s-1) var(--s-2);border:var(--hairline) solid var(--fg-1);border-radius:var(--r);background:var(--bg-1)}
main ol.lineage-list li.ll-held{border-color:var(--fg-3);border-style:dashed}
main ol.lineage-list li.ll-item a{display:flex;flex-wrap:wrap;align-items:baseline;gap:0 var(--s-2);color:var(--fg-1);text-decoration:none}
.ll-kind{font:var(--w-regular) var(--t-13)/1.4 var(--mono);color:var(--fg-3)}
.ll-mark{margin-left:auto;font:var(--w-semibold) var(--t-13)/1.4 var(--mono);color:var(--fg-2)}
.ll-active .ll-mark{color:var(--fg-1)}
.ll-name{flex-basis:100%;font:var(--w-regular) var(--t-13)/1.4 var(--mono);overflow-wrap:anywhere}
.ll-held .ll-name{color:var(--fg-2)}
.ll-from{display:block;font-size:var(--t-13);color:var(--fg-3);overflow-wrap:anywhere}

/* the case clock: the payoff as four steps */
.cc-clock{margin:0 0 var(--s-4)}
.cc-clock p{margin:0;max-width:none}
main .cc-clock ol.clock-steps{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--s-2);list-style:none;padding:0;margin:0;max-width:none}
main .cc-clock li.clock-step{position:relative;display:flex;flex-direction:column;gap:var(--s-05);margin:0;padding:var(--s-2) 0 0;border-top:2px solid var(--line-3)}
main .cc-clock li.clock-step::before{content:"";position:absolute;top:-5px;left:0;width:8px;height:8px;border-radius:var(--r);background:var(--fg-1)}
main .cc-clock li.clock-contained{border-top-color:var(--signed)}
.cc-clock .clock-what{font:var(--w-semibold) var(--t-13)/1.3 var(--sans);color:var(--fg-2)}
.cc-clock .clock-contained .clock-what{color:var(--signed)}
.cc-clock .clock-contained .clock-what::before{content:"✓ "}
.cc-clock time{font:var(--w-semibold) var(--t-20)/1.3 var(--mono);font-variant-numeric:tabular-nums;color:var(--fg-1)}
.cc-clock .cc-note{margin-top:var(--s-2)}
@media (max-width:599px){main .cc-clock ol.clock-steps{grid-template-columns:minmax(0,1fr)}main .cc-clock li.clock-step{border-top:0;border-left:2px solid var(--line-3);padding:var(--s-2) 0 var(--s-2) var(--s-3)}main .cc-clock li.clock-step::before{top:var(--s-2);left:-5px}}
.cc-proof{margin:0 0 var(--s-4)}

/* the Cases list */
.cases-head{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:var(--s-2) var(--s-4);margin:0 0 var(--s-4)}
.cases-head .lede{margin:0}
.case-group h2{display:flex;gap:var(--s-2);align-items:baseline}
main ol.case-list{list-style:none;padding:0;margin:0 0 var(--s-5);max-width:none}
/* The list's frame is a floor (:where adds nothing), so a status border below always wins: an attack row is red. */
main :where(ol.case-list) li.case-row{margin:0 0 var(--s-3);border:var(--hairline) solid var(--line-1);border-left-width:4px;border-radius:var(--r);background:var(--bg-1)}
li.case-row.case-suspected{border-left-color:var(--fg-1)}
li.case-row.case-attack{border-color:var(--attack-line);background:var(--attack-fill)}
li.case-row.case-blind{border-color:var(--wd-caution)}
/* The link carries the row's padding, so the row itself takes none: two paddings left 40px of ground on its left. */
main ol.case-list li.case-row{padding:0}
a.case-link{display:block;padding:var(--s-4) var(--s-5);color:var(--fg-1);text-decoration:none}
@media (max-width:640px){a.case-link{padding:var(--s-3) var(--s-4)}}
a.case-link:hover{background:var(--bg-2)}
.case-row-top{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-3);font-size:var(--t-13)}
.case-row .case-status{font:var(--w-semibold) var(--t-15)/1.2 var(--sans);color:var(--fg-1)}
.case-row .case-ref{margin-left:auto;font-size:var(--t-13);color:var(--fg-3)}
.case-row .because{color:var(--fg-2)}
.case-row .case-age{font-size:var(--t-13);color:var(--fg-1)}
main .case-row p.case-sev-why{margin:0;padding:0 var(--s-5) var(--s-4);font-size:var(--t-15);color:var(--fg-2);max-width:var(--w-prose)}
@media (max-width:640px){main .case-row p.case-sev-why{padding:0 var(--s-4) var(--s-3)}}
.case-bar-age{font-size:var(--t-15);color:var(--fg-1)}
main .case-row p.case-headline{margin:var(--s-2) 0 var(--s-3);font:var(--type-section);color:var(--fg-1);max-width:none}
.case-facts{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:var(--s-2) var(--s-4);margin:0 0 var(--s-2)}
@media (max-width:1100px){.case-facts{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:600px){.case-facts{grid-template-columns:minmax(0,1fr)}}
.case-facts dt{font-size:var(--t-13);color:var(--fg-3)}
.case-facts dd{margin:0;font-size:var(--t-15);color:var(--fg-1)}
.case-facts .muted{color:var(--fg-3)}
main .case-row p.case-conf{margin:0;font-size:var(--t-13);color:var(--fg-3)}

/* what arrived since the last update */
.cc .fresh,.cc .changed:where(:not(.step)){background:var(--bg-2)}
.cc .tl.fresh .tl-by::after{content:" · new"}
.cc .ln-node.fresh rect,.cc .ln-node.changed rect{fill:var(--bg-2)}
.cc tr.fresh>td,.cc tr.changed>td{background:var(--bg-2)}
@media (prefers-reduced-motion:no-preference){
.cc .fresh,.cc .changed{animation:ccIn var(--t-dialog) var(--ease)}
.cc .live-dot{transition:opacity var(--t-dialog) var(--ease)}
}
@keyframes ccIn{from{opacity:0;transform:translateY(-4px)}to{opacity:1;transform:none}}
/* Decide this case: the review button sits one step under the note box above it, never against it. */
#decide form>p:last-child{margin:var(--s-3) 0 0}
`;
