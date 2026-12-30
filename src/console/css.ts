// The console's stylesheet rules, without the font faces (html.ts).
import { CASE_CSS } from "./css-case.js";
import { FIRST_CSS } from "./css-first.js";
import { INSTALL_CSS } from "./css-install.js";
import { NOW_CSS } from "./css-now.js";

export const CONSOLE_CSS = `
/* Console tokens. Dark by default, a light theme the reader can pick, and print. This screen is read at 3am beside a terminal, so the ground is Ink and
   the type is Paper. The --wd-* hex declarations are the brand kit's dark palette (tokens.json) and three signal
   colours, and they are the only colour values in this file outside the print block; every other colour is one of them
   by another name. The roles:
   Paper is the action (buttons, links, keyboard focus), Brass (--signed) marks what is signed or held, Red on a
   filled ground (--attack on --attack-fill) is an attack in progress and nothing else, Orange (--wd-caution) marks what
   needs a look and a High problem, and Light (--live) is the mark's gate and nothing else. The signals are marks:
   --wd-critical and --wd-medium colour the severity bar and its word, never a ground, and --wd-good is the dot of a
   thing that works. A bar is a severity, a dot is a state, so the two never differ by colour alone. A test holds each role to its selectors, holds
   every text colour to 4.5:1 on its ground, and refuses any colour that is not a token. */
:root{
color-scheme:dark;
/* brand */
--wd-bg:#0A0E14;--wd-surface:#111722;--wd-raised:#18202E;--wd-line:#273143;--wd-line-strong:#5A6578;
--wd-text:#ECE8DF;--wd-text-muted:#A4AAB6;--wd-action-hover:#FFFFFF;--wd-mark-field:#1C2533;
--wd-light:#8CC8F5;--wd-seal:#C9A45C;--wd-seal-strong:#DDBB76;
--wd-attack:#F06A6A;--wd-attack-fill:#2A1417;--wd-attack-line:#B8383C;--wd-caution:#F0904A;
/* signals */
--wd-critical:#FF6254;--wd-medium:#EFD25C;--wd-good:#46C08A;
/* the kit's role names for the same values */
--wd-action:var(--wd-text);--wd-on-action:var(--wd-bg);--wd-focus:var(--wd-text);
--wd-gate:var(--wd-light);--wd-on-seal:var(--wd-bg);
--bg-canvas:var(--wd-bg);--bg-surface:var(--wd-surface);--bg-elevated:var(--wd-raised);
--border-subtle:var(--wd-line);--border-strong:var(--wd-line-strong);
--text-primary:var(--wd-text);--text-secondary:color-mix(in srgb,var(--wd-text) 72%,var(--wd-text-muted));--text-muted:var(--wd-text-muted);
--accent-soft:var(--wd-raised);--danger:var(--wd-attack);--danger-soft:var(--wd-attack-fill);
--warn-soft:color-mix(in srgb,var(--wd-caution) 8%,var(--wd-surface));--ok-soft:var(--wd-raised);
--radius-none:0;--radius-sm:var(--r);--radius-card:var(--r);--radius-control:var(--r);
--shadow-card:none;--shadow-elevated:none;--font-sans:var(--sans);--font-mono:var(--mono);

/* Inter for the interface, IBM Plex Mono for identifiers and evidence. */
--sans:"Inter",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:"IBM Plex Mono",ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace;

--t-13:13px;--t-15:15px;--t-20:20px;--t-28:28px;
--type-section:var(--w-semibold) var(--t-20)/var(--lh-tight) var(--sans);
--type-subsection:var(--w-semibold) var(--t-15)/var(--lh-tight) var(--sans);
--lh-tight:1.3;--lh-row:1.45;--lh-prose:1.6;
/* Tracking only ever tightens, except on a label (.label), which is the one place capitals are allowed. */
--ls-12:0;--ls-13:-.006em;--ls-15:-.011em;--ls-17:-.014em;--ls-22:-.012em;--ls-30:-.01em;
--w-regular:400;--w-semibold:600;

/* space: a 4px grid with two half-steps. Fifty ad-hoc pixel values is what made nothing line up. */
--s-05:2px;--s-1:4px;--s-15:6px;--s-2:8px;--s-3:12px;--s-4:16px;--s-5:20px;--s-6:24px;--s-8:32px;--s-10:40px;--s-12:48px;

/* heights: six, reused everywhere. */
--h-row:36px;--h-group:32px;--h-bar:40px;--h-header:44px;
--h-nav:32px;--h-control:32px;--h-input:32px;--h-button:32px;--h-action:44px;
--sticky-header:var(--pagehead-h,var(--h-header));
--w-sidebar:232px;--w-panel:380px;--w-prose:60ch;--w-text:800px;

--r:6px;
--hairline:1px;

/* motion: nothing over 120ms, and only background, colour, opacity and transform ever animate. */
--ease:cubic-bezier(.25,.46,.45,.94);
--t-quick:80ms;--t-hover:120ms;--t-dialog:120ms;

/* The ladders every rule below is written against, each a brand token. Grounds: Ink is the page, Surface a raised
   card, Raised a hovered or selected one. Lines hold a hairline in --wd-line and a control's edge in --wd-line-strong,
   which meets the 3:1 rule for a non-text edge on both grounds. Text: Paper, and Muted for the secondary step. */
--bg-0:var(--wd-bg);--bg-1:var(--wd-surface);--bg-2:var(--wd-raised);--bg-3:var(--wd-raised);--bg-inset:var(--wd-bg);
--line-1:var(--wd-line);--line-2:var(--wd-line);--line-3:var(--wd-line-strong);
--fg-1:var(--wd-text);--fg-2:var(--wd-text);--fg-3:var(--wd-text-muted);--fg-4:var(--wd-text-muted);
--accent:var(--wd-action);--on-accent:var(--wd-on-action);--focus:var(--wd-focus);
/* The roles by their console names. */
--signed:var(--wd-seal);--attack:var(--wd-attack);--attack-fill:var(--wd-attack-fill);--attack-line:var(--wd-attack-line);--live:var(--wd-light);
/* Severity is a word and a bar, coloured alike wherever it stands: red for CRITICAL, orange for HIGH, yellow for
   MEDIUM, Muted for LOW and INFO. The word is always there, so colour is never the only sign, and none of them fills a
   ground: a red ground is an attack in progress. */
--sev-critical:var(--wd-critical);--sev-high:var(--wd-caution);--sev-medium:var(--wd-medium);--sev-low:var(--wd-text-muted);--sev-info:var(--wd-text-muted);
--sev-mark-critical:var(--wd-critical);--sev-mark-high:var(--wd-caution);
--sev-mark-medium:var(--wd-medium);--sev-mark-low:var(--wd-text-muted);
--sev-mark-info:var(--wd-line-strong);
/* A state is a word with a mark. What works has a green mark (--good) beside a Paper word; a failure is Paper at full
   weight; a warning is caution orange. None of them is red. */
--good:var(--wd-good);
--ok:var(--wd-text);--warn:var(--wd-caution);--bad:var(--wd-text);
/* Only Failing is caution text. Look is Muted text on a lighter warm edge, and Cannot tell is Paper text on a dashed
   caution edge: three states, three colourings, each with its own glyph. */
--look:color-mix(in srgb,var(--wd-caution) 40%,var(--wd-text));
--tone-failing:color-mix(in srgb,var(--wd-caution) 85%,var(--wd-text));--tone-partly:color-mix(in srgb,var(--wd-caution) 55%,var(--wd-text));--tone-limits:color-mix(in srgb,var(--wd-text) 78%,var(--wd-text-muted));--tone-not-yet:var(--wd-text-muted);--tone-stale:color-mix(in srgb,var(--wd-text-muted) 80%,var(--wd-text));
--mark-ok:"\\25CF" / "";--mark-look:"\\25CB" / "";--mark-failing:"\\00D7" / "";--mark-unknown:"?" / "";--mark-wait:"\\25CC" / "";
--w-content:1240px;
/* The names the older screens and the signer page still spell. They are aliases onto the ladders above rather than a
   second palette: two palettes is how the last redesign ended up with 50 pixel values and 13 font sizes. */
--bg:var(--bg-0);--panel:var(--bg-1);--sunk:var(--bg-inset);--head:var(--bg-1);--hover:var(--bg-2);
--ink:var(--fg-1);--ink-2:var(--fg-2);--muted:var(--fg-3);--code:var(--fg-2);
--line:var(--line-1);--rule:var(--line-1);--link-rule:var(--line-3);
--crit:var(--sev-critical);--high:var(--sev-high);--med:var(--sev-medium);
--low:var(--sev-low);--info:var(--sev-info);
/* Keep lining and tabular figures available for counts and times. */
font-family:var(--sans);color:var(--fg-2);background:var(--bg-0);font-variant-numeric:lining-nums}
/* Light, only when the reader picked it. Screen only: this selector outranks the :root print uses for paper. */
@media screen{
:root[data-theme="light"]{color-scheme:light;
--wd-bg:#F5F6F8;--wd-surface:#FFFFFF;--wd-raised:#ECEEF2;--wd-line:#D3D8E0;--wd-line-strong:#7E8494;
--wd-text:#0E1320;--wd-text-muted:#4C5364;--wd-action-hover:#273043;--wd-mark-field:#0E1320;
--wd-light:#1D5E9E;--wd-seal:#7C5A1C;--wd-seal-strong:#5F4413;
--wd-attack:#B42024;--wd-attack-fill:#FBECEC;--wd-attack-line:#D04A4D;--wd-caution:#9A4A0E;
--wd-critical:#C2281D;--wd-medium:#666600;--wd-good:#16794F}
}
/* A theme switch is one step, never a fade. */
:root[data-theme-switch] *,:root[data-theme-switch] *::before,:root[data-theme-switch] *::after{transition:none!important}

/* base */
*{box-sizing:border-box}
[hidden]{display:none!important}

*{font-feature-settings:"lnum" 1 !important}
html,body{overflow-x:clip}
main,fieldset{min-inline-size:0}
main{overflow-wrap:anywhere}
body{margin:0;background:var(--bg-0);color:var(--fg-2);
font:var(--w-regular) var(--t-15)/var(--lh-row) var(--sans);letter-spacing:var(--ls-15);
-webkit-font-smoothing:antialiased;-moz-osx-font-smoothing:grayscale;-webkit-text-size-adjust:100%}
::selection{background:var(--line-1);color:var(--fg-1)}
/* Override the browser’s default bold weight. */
b,strong,h4,h5,h6,optgroup{font-weight:var(--w-semibold)}
h4{font-size:var(--t-15)}
h5,h6{font-size:var(--t-13)}
small,sub,sup{font-size:var(--t-13)}
th{font-weight:var(--w-semibold)}
/* A link is Paper, underlined in the line colour, so it reads as a link without a colour of its own. */
a{color:var(--fg-1);text-decoration:underline;text-decoration-color:var(--line-3);text-underline-offset:2px}
a:hover{color:var(--fg-1);text-decoration-color:currentColor}
/* Focus is inset on a list row so it cannot paint over its neighbour, and outset everywhere else. The one place the
   ring is taken away is a focus that is not keyboard focus, which is the rule that makes it safe to leave it on
   everywhere else. */
:focus:not(:focus-visible){outline:none}
:focus-visible{outline:2px solid var(--focus);outline-offset:2px;border-radius:var(--r)}
.skip{position:absolute;left:var(--s-2);top:-40px;z-index:60;padding:var(--s-1) var(--s-3);background:var(--bg-1);color:var(--fg-1);border-radius:var(--r)}
.skip:focus{top:var(--s-2)}

/* A name copied from the reader's own accounts: the code font alone, with no box, so it reads as quoted data and the
   sentence around it still reads as one line. Its quarantine marks stay in the text for copy and for a screen reader,
   drawn as nothing, and placed inside the name: an unplaced mark sits where the whole name would end, so a name cut
   short in a narrow place pushed the page wider than a phone. */
.nm{position:relative;display:inline;max-width:100%;font-family:var(--mono);letter-spacing:0;color:var(--fg-1);overflow-wrap:anywhere}
.nm-q{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0 0 0 0);clip-path:inset(50%);white-space:nowrap;border:0}
.attack-strip .nm{color:inherit}

/* the shell */
/* align-content:start because the grid's min-height is the viewport: with the default stretch, a short page on a
   narrow window distributed the leftover height between the nav strip and the content and left 93px of nothing
   between them. */
.app{display:grid;grid-template-columns:var(--w-sidebar) minmax(0,1fr);min-height:100vh;align-content:start}
/* The demo banner above the app sets --banner-h; the rail is the window less that, and scrolls inside itself rather
   than cutting off its foot on a short screen. */
.sidebar{position:sticky;top:var(--banner-h,0px);align-self:start;height:calc(100vh - var(--banner-h,0px));display:flex;flex-direction:column;
background:var(--bg-1);border-right:var(--hairline) solid var(--line-1);overflow-x:hidden;overflow-y:auto;scrollbar-width:thin;scroll-padding-block:var(--s-2)}
.rail-dock{scroll-padding-block:var(--s-2)}
.nav-more{display:none}
.rail-dock{display:grid;grid-template-columns:minmax(0,1fr);position:sticky;top:var(--banner-h,0px);align-self:start;height:calc(100vh - var(--banner-h,0px));min-width:0}
.rail-dock>.sidebar{position:static;align-self:stretch;height:auto}
.rail-dock>.sidebar>*{flex-shrink:0}
.rail-context{min-width:0}
.rail-context>.section-tabs,.rail-shortcuts{display:flex;flex-direction:column;flex-wrap:nowrap;gap:var(--s-05);margin:0 var(--s-2) var(--s-1) var(--s-6);padding:0 0 0 var(--s-2);border:0;border-left:var(--hairline) solid var(--line-1)}
.rail-context .count{margin-left:auto;min-width:0;overflow-wrap:anywhere;font-variant-numeric:tabular-nums;color:var(--fg-3)}
.rail-context .since{color:var(--fg-2);font-weight:var(--w-regular)}
.rail-context>.section-tabs a{min-height:var(--h-button);padding:var(--s-1) var(--s-3);font-size:var(--t-15)}
.rail-shortcuts a{display:inline-flex;align-items:center;min-height:var(--h-button);padding:var(--s-1) var(--s-3);border-radius:var(--r);font-size:var(--t-15);color:var(--fg-2);text-decoration:none}
.rail-shortcuts a:hover,.rail-shortcuts a[aria-current]{background:var(--bg-2);color:var(--fg-1)}
.rail-shortcuts a[aria-current]{font-weight:var(--w-semibold)}
.rail-item{position:relative;display:block}
.rail-item>.wd-icon{position:absolute;left:var(--s-3);top:50%;transform:translateY(-50%);pointer-events:none;color:var(--fg-3)}
.rail-item>a{padding-left:var(--s-10);height:var(--h-bar)}
@media (max-width:860px){.rail-dock{display:block;position:static;height:auto}.rail-dock>.sidebar{display:flex;height:auto}.rail-item{display:contents}.rail-item>.wd-icon{display:none}.nav-group-label{display:none}.rail-context{grid-column:1/-1;grid-row:3;order:1;flex-basis:100%}.rail-context:not(:has(.section-tabs)){display:none}.rail-item>a{height:var(--h-nav)}}
.nav-group-label{display:block;padding:var(--s-2) var(--s-3) var(--s-1);font-size:var(--t-13);color:var(--fg-3)}
.wd-icon{flex:none;vertical-align:middle}

.sidebar-brand{display:flex;align-items:center;gap:calc(var(--s-2) + var(--s-05));height:var(--h-header);padding:var(--s-3) var(--s-4) 0;
font:var(--w-semibold) var(--t-20)/1 var(--sans);letter-spacing:-.03em;color:var(--fg-1)}
.sidebar-brand .mark{flex:none;display:block;border:0;padding:0;border-radius:0;fill:currentColor}
.sidebar-brand .wordmark{flex:none;display:block}
.sidebar-brand small{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font:var(--w-regular) var(--t-13)/1 var(--sans);letter-spacing:0;color:var(--fg-3)}
/* In the side rail the install's name has no room beside the wordmark: it sits on its own line under it (past the 32px
   mark and its 11px gap), in a band added below the lockup's row, so the lockup keeps its place and the name is read
   whole. */
@media (min-width:861px){.sidebar-brand:has(small){position:relative;height:calc(var(--h-header) + var(--s-4));padding-bottom:var(--s-4)}
.sidebar-brand:has(small) small{position:absolute;left:calc(var(--s-4) + 38px);bottom:var(--s-05);max-width:calc(100% - var(--s-4) * 2 - 38px)}}
.nav{display:flex;flex-direction:column;gap:var(--s-05);padding:var(--s-1) var(--s-2)}
.nav a{position:relative;display:flex;align-items:center;gap:var(--s-2);height:var(--h-nav);padding:0 var(--s-3);border-radius:var(--r);
font:var(--w-semibold) var(--t-15)/1 var(--sans);letter-spacing:var(--ls-15);color:var(--fg-2);text-decoration:none}
.nav a:hover{background:var(--bg-2);color:var(--fg-1);text-decoration:none}
/* The selected destination keeps its indicator even when a different row is hovered. */
.nav a[aria-current]{background:var(--bg-2);color:var(--fg-1)}
.nav a::before{content:"";position:absolute;inset-inline-start:var(--s-05);width:2px;height:1em;border-radius:var(--r);background:transparent}
.nav a[aria-current]::before{background:currentColor}
@media (min-width:861px){
.rail-dock .sidebar-brand{margin-bottom:var(--s-3)}
.rail-dock .nav-group-label{padding-inline:var(--s-5)}
.rail-dock .nav{padding-block:0}
.rail-dock .nav-rule{margin-block:var(--s-3)}
.rail-dock .rail-context a[aria-current]{border-inline-start:2px solid var(--fg-2)}
.rail-dock .rail-context a{padding-inline:var(--s-3);min-height:var(--h-button)}
.rail-context>.section-tabs{border-bottom:0}
}
.nav .count{margin-left:auto;padding:0 var(--s-15);border-radius:var(--r);background:var(--bg-3);
font-size:var(--t-13);line-height:18px;color:var(--fg-3);font-variant-numeric:tabular-nums}
.nav a[aria-current] .count{background:var(--bg-1);color:var(--fg-1)}
.nav-rule{height:var(--hairline);margin:var(--s-1) var(--s-4);background:var(--line-1)}
/* The foot of the rail is Warden's own state in one group of words. Everything else ambient (the scan times, the run
   strip, the licence and the role) is one click away in its fold. */
.sidebar-foot{margin-top:auto;display:flex;flex-direction:column;gap:var(--s-05);padding:var(--s-2) var(--s-2) var(--s-2) var(--s-3);
background:var(--bg-inset);border-top:var(--hairline) solid var(--line-1);font-size:var(--t-13);color:var(--fg-3)}
.sidebar-foot b{font-weight:var(--w-regular);color:var(--fg-2);font-variant-numeric:tabular-nums}
.rail-line{position:relative;display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-15);min-height:var(--h-button);
cursor:pointer;list-style:none}
.rail-line::-webkit-details-marker{display:none}
.rail-line::after{content:"\\25BE";position:absolute;right:0;top:var(--s-2);color:var(--fg-3)}
.rail-state[open]>.rail-line::after{content:"\\25B4"}
.rail-state>.rail-line::before,.rail-state[open]>.rail-line::before{content:none}
.rail-badge{display:flex;flex-direction:column;align-items:flex-start;gap:var(--s-05);min-width:0}
.sidebar-foot:has(>.rail-state){display:grid;grid-template-columns:minmax(0,1fr) auto;align-items:center;column-gap:var(--s-1)}
.rail-state{display:contents}
.rail-state::details-content{grid-column:1/-1;min-width:0}
.rail-more{grid-column:1/-1}
.sidebar-foot .rail-line{min-width:28px;min-height:36px}
.sidebar-foot .rail-line::after{right:var(--s-2);top:50%;transform:translateY(-50%)}
.rail-badge .pill.health{gap:var(--s-15);padding-inline:0;border:0;background:transparent;white-space:normal;line-height:var(--lh-tight);text-wrap:balance}
.rail-badge .pill.health-look::before{color:var(--warn)}
.rail-badge .pill.health-under-attack{padding-inline:var(--s-2);border:var(--hairline) solid var(--attack-line);background:var(--attack-fill)}
.rail-badge .pill[hidden]{display:none}
.rail-more{display:flex;flex-direction:column;gap:var(--s-1);padding-top:var(--s-2)}
/* The role reads as one more ambient line here, not as a badge: .who carries a margin-left:auto for the signer's own
   row header, which in this column would push it off to the right. */
.sidebar-foot .who{margin-left:0;font-size:inherit;color:var(--fg-2)}
.sidebar-foot .rail-scan,.sidebar-foot .next-scan,.sidebar-foot .running,.sidebar-foot .install-id{color:var(--fg-2)}
.install-id{min-width:0;overflow-wrap:anywhere}
.install-id .mono{user-select:all}
.watch-label{margin:var(--s-2) 0 0;font-size:var(--t-13);color:var(--fg-3)}
/* Match health tiles: a filled dot for OK, a hollow dot for Look, a cross for Failing, and a dashed edge for
   Cannot tell. The words stay visible alongside the marks. */
.health-row{display:flex;flex-direction:column;align-items:flex-start;gap:var(--s-1);margin-bottom:var(--s-1)}
.health-line{font-size:var(--t-13);color:var(--fg-2);min-width:0;overflow-wrap:anywhere}
.pill.health{display:inline-flex;align-items:center;gap:var(--s-1);min-height:var(--h-button);padding:0 var(--s-2);font-size:var(--t-13);white-space:nowrap}
.pill.health::before{font-size:var(--t-13)}
.health-under-attack,.rail-badge .health-under-attack{background:var(--attack-fill);border-color:var(--attack-line);color:var(--attack);font-weight:var(--w-semibold)}
.health-under-attack::before{content:"\\25B2"}
.health-contained,.rail-badge .health-contained{color:var(--signed);border-color:var(--signed)}
.health-contained::before{content:"\\25A0"}
.health-watching,.rail-badge .health-watching{color:var(--fg-1);border-color:var(--fg-1)}
.health-watching::before{content:var(--mark-ok);color:var(--good)}
.health-look,.rail-badge .health-look{color:var(--fg-3);border-color:var(--look)}
.health-look::before{content:var(--mark-look)}
.health-failing,.rail-badge .health-failing{background:transparent;border:var(--hairline) solid var(--wd-caution);color:var(--wd-caution);font-weight:var(--w-semibold)}
.health-failing::before{content:var(--mark-failing)}
.health-unknown,.rail-badge .health-unknown{background:transparent;border:var(--hairline) dashed var(--wd-caution);color:var(--fg-1);font-weight:var(--w-semibold)}
.health-unknown::before{content:var(--mark-unknown)}
.health-setup,.rail-badge .health-setup{color:var(--fg-1);border-color:var(--line-3)}
.health-setup::before{content:var(--mark-wait)}
/* /health. The verdict band carries the verdict on its left rule: Paper when watching, Paper for a look, and the
   brightest ink for failing and unknown, which are drawn alike (unknown is never drawn like healthy). Tiles are one row of links; a tile's state is a word, never colour alone. Missing data and unwatched
   places are SVG hatches defined once per page and coloured here, because no style attribute may carry them. */
.verdict-band{border-left:3px solid var(--line-3);padding:var(--s-2) var(--s-4);margin:0 0 var(--s-4)}
.verdict-band h1{margin:0 0 var(--s-1)}
.verdict-healthy{border-left-color:var(--fg-1)}
.verdict-attention{border-left-color:var(--fg-2)}
.verdict-failing,.verdict-unknown{border-left-color:var(--fg-1)}
.verdict-headline{font-size:var(--t-20);color:var(--fg-1);margin:0 0 var(--s-1)}
.verdict-meta,.verdict-outside{font-size:var(--t-13);color:var(--fg-2);margin:0}
.install-reference-links{display:block;width:100%}
.install-reference-list{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,18rem),1fr));gap:var(--s-3);margin-top:var(--s-3)}
.install-ref-item{padding:var(--s-3);border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:var(--bg-1)}
.install-ref-link{font-weight:var(--w-semibold);color:var(--fg-1);display:inline-flex;align-items:center;min-height:24px;text-decoration:underline;text-underline-offset:3px}
.install-ref-item p{margin:var(--s-1) 0 0;font-size:var(--t-13)}
.tile-row{display:grid;align-items:start;gap:var(--s-3);grid-template-columns:repeat(3,minmax(0,1fr));margin:0 0 var(--s-4)}
@media (max-width:860px){.tile-row{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:520px){.tile-row{grid-template-columns:1fr}}
.tile{display:flex;flex-direction:column;gap:var(--s-1);padding:var(--s-3);border:var(--hairline) solid var(--line-1);
border-radius:var(--r);background:var(--bg-1);color:var(--fg-2);text-decoration:none}
a.tile:hover{border-color:var(--line-3);text-decoration:none}
.tile-name{font-size:var(--t-13);color:var(--fg-3)}
.tile-state{font-weight:var(--w-semibold);color:var(--fg-1)}
/* A tile's state is a word, a glyph and a colour, as the health pill's: OK is Paper; Look is Muted on a lighter warm
   edge; Failing is caution orange outlined whole; Cannot tell is Paper in a dashed caution outline; Not due yet is muted and dashed. */
.tile-state::before{display:inline-block;width:1.2em;font-weight:var(--w-regular)}
.tile-ok .tile-state{color:var(--fg-1)}
.tile-ok .tile-state::before{content:var(--mark-ok);color:var(--good)}
.tile-look{border-left:3px solid var(--look)}
.tile-look .tile-state{color:var(--fg-3)}
.tile-look .tile-state::before{content:var(--mark-look)}
.tile-fail{border-color:var(--warn);border-left:3px solid var(--warn)}
.tile-fail .tile-state{color:var(--wd-caution);border-bottom:var(--hairline) solid var(--tone-failing)}
.tile-fail .tile-state::before{content:var(--mark-failing)}
.tile-unknown{border:var(--hairline) dashed var(--warn)}
.tile-unknown .tile-state{color:var(--fg-1)}
.tile-unknown .tile-state::before{content:var(--mark-unknown)}
.tile-due{border-style:dashed;border-color:var(--line-3)}
.tile-due .tile-state{color:var(--tone-not-yet)}
.tile-due .tile-state::before{content:var(--mark-wait)}
.tile-note{display:block;font-size:var(--t-13);color:var(--fg-3);line-height:var(--lh-tight)}
.tile-note code,.tile-note .rule-id{white-space:nowrap}
.copy-inline{display:inline-flex;align-items:center;gap:var(--s-2);white-space:nowrap;vertical-align:middle}
.copy-inline-btn{display:inline-flex;align-items:center;justify-content:center;padding:0 var(--s-2);min-height:24px;height:24px;font-size:var(--t-13);line-height:1;border:var(--hairline) solid var(--line-2);border-radius:var(--r);background:var(--bg-2);color:var(--fg-2);cursor:pointer;white-space:nowrap}
.copy-inline-btn:hover{border-color:var(--line-3);color:var(--fg-1)}
.hatch-defs{position:absolute;width:0;height:0;overflow:hidden}
.hatch{display:inline-block;vertical-align:middle}
.hatch-line{stroke:var(--line-3);stroke-width:2}
.hatch-line-unwatched{stroke:var(--fg-2);stroke-width:1}
.nodata{font-size:var(--t-13);color:var(--fg-3);margin-left:var(--s-1)}
.needs{list-style:none;margin:0;padding:0}
.need{padding:var(--s-2) 0;border-bottom:var(--hairline) solid var(--line-1)}
ol.needs .need{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-3);padding:var(--s-1) 0}
ol.needs .need-text{max-width:var(--w-prose)}
.need-status{font-weight:var(--w-semibold);color:var(--fg-1)}
.need-fail .need-status{color:var(--wd-caution);border-bottom:var(--hairline) solid var(--tone-failing)}
.need-look .need-status{color:var(--fg-3)}
.need-not_due .need-status{color:var(--tone-not-yet)}
.need-since{font-size:var(--t-13);color:var(--fg-3)}
.need-act{display:inline-flex;align-items:center;min-height:var(--h-button);font-size:var(--t-13)}
.own-notes{list-style:none;margin:0 0 var(--s-2);padding:0}
.own-notes li{padding:var(--s-1) 0;display:flex;align-items:center;gap:var(--s-2)}
.own-notes .sev{min-width:64px;justify-content:center}
.own-notes li>a{display:inline-flex;align-items:center;min-height:var(--h-button)}
.alarm-means{margin:var(--s-1) 0 0;font-size:var(--t-13);color:var(--fg-2)}
details.footprint-unread{margin:var(--s-3) 0}
details.footprint-unread>summary{cursor:pointer;color:var(--fg-2)}
.window-switch{display:flex;gap:var(--s-2);margin:0 0 var(--s-2);font-size:var(--t-13)}
.window-switch a[aria-current]{font-weight:var(--w-semibold);color:var(--fg-1)}
/* The 24-hour table: five even number columns beside the row names, its caption flush left. */
table.estate{width:auto;min-width:min(100%,560px);table-layout:fixed}
table.estate caption{text-align:left;caption-side:top;padding:0 0 var(--s-2);color:var(--fg-3);font-size:var(--t-13)}
table.estate thead td:first-child{width:128px}
table.estate th[scope=col],table.estate td{width:84px;text-align:right;font-variant-numeric:tabular-nums}
table.estate th[scope=row]{text-align:left;font-weight:var(--w-regular)}
.estate-counts{display:grid;grid-template-columns:auto auto;gap:var(--s-1) var(--s-4);margin:var(--s-3) 0 0}
.estate-counts dd{margin:0;font-variant-numeric:tabular-nums}
.spark,.step-bar{display:inline-block;vertical-align:middle}
.spark-line{stroke:var(--fg-2);stroke-width:1.5}
.bar-p95{fill:var(--line-3)}
.bar-p50{fill:var(--fg-2)}
.bar-wall{stroke:var(--fg-1);stroke-width:1.5}
.slo td,.timing td,.alarms td{font-variant-numeric:tabular-nums}
.departed{font-weight:var(--w-semibold);color:var(--fg-1);margin:0 0 var(--s-1)}
.step-up{font-size:var(--t-13);color:var(--fg-2)}
.step-up-head{font-weight:var(--w-semibold)}
.assurance-rows{list-style:none;margin:var(--s-2) 0 0;padding:0}
.health-headline{color:var(--fg-1);margin:0 0 var(--s-1)}
/* The watch strip: the last 30 runs, one 4px tick each, oldest to newest. The state is the tick's height as well as
   its shade, and the list item carries it in words for a screen reader. Nothing here is coloured. */
.watch-strip{display:flex;align-items:flex-end;gap:var(--s-05);height:14px;margin:var(--s-2) 0 var(--s-1);padding:0;list-style:none}
.tick{flex:1 1 0;min-width:2px;max-width:5px}
.tick-ok{height:10px;background:var(--fg-1)}
.tick-partial{height:10px;background:var(--fg-2)}
.tick-failed{height:14px;background:var(--line-3);border-top:2px solid var(--fg-1)}
.tick-running{height:6px;background:var(--fg-3)}
.content{display:flex;flex-direction:column;min-width:0}
.pagehead{position:sticky;top:var(--banner-h,0px);z-index:4;display:flex;align-items:center;flex-wrap:wrap;gap:var(--s-2) var(--s-3);
min-height:var(--h-header);padding:0 max(var(--s-6),calc((100% - var(--w-content)) / 2 + var(--s-6)));background:var(--bg-0);border-bottom:var(--hairline) solid var(--line-1)}
@media (min-width:861px){.pagehead{flex-wrap:nowrap}.pagehead .crumb{flex:1 1 auto}.pagehead:has(.livehead) .crumb{flex:1 1 0;min-width:12%;white-space:normal;overflow-wrap:anywhere}
.pagehead .head-right .livehead{flex:1 1 16rem;min-width:0}
.pagehead .head-right:has(>.livehead-wait){flex-wrap:nowrap}
.pagehead .head-right .livehead.livehead-wait{flex:none;white-space:nowrap}}
@media (min-width:861px) and (max-width:1439px){
.pagehead:has([data-case-crumb-name]){flex-wrap:wrap;row-gap:0;padding-top:var(--s-1)}
.pagehead:has([data-case-crumb-name]) .head-right{flex-basis:100%}
}
/* Give a live case its own line when the rail leaves too little space to share it with status. */
.crumb{flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis;font:var(--w-semibold) var(--t-13)/1.4 var(--sans);color:var(--fg-1);white-space:nowrap}
.pill.demo-tag{flex:none;color:var(--fg-3);border-color:var(--line-1)}
.crumb .sep{color:var(--fg-4);margin:0 var(--s-1)}
.head-right{display:flex;flex-wrap:wrap;align-items:center;justify-content:flex-end;gap:var(--s-1) var(--s-3);margin-left:auto;min-width:0;padding:var(--s-1) 0}
.signout{font-size:var(--t-13);color:var(--fg-3);white-space:nowrap;margin:0}
.signout button,.signout-inline button{min-height:var(--h-button);margin:0;padding:0;border:0;background:none;font:inherit;color:inherit;cursor:pointer}
.signout button:hover,.signout-inline button:hover{text-decoration:underline}
.signout-inline{display:inline;margin:0}
/* A reading page is a centred column with air around it; a list screen is full-bleed (main.flush). */
/* --gutter is main's side padding, so a band that runs edge to edge (nav.install-links) bleeds by exactly that. */
main{--gutter:var(--s-6);min-width:0;width:100%;max-width:var(--w-content);margin:0 auto;padding:var(--s-6) var(--gutter) var(--s-10)}
/* The list screens hand main their own full-bleed grid, so they take the padding off; a banner or a card that lands
   above one of them keeps the title's inset rather than touching the rail. */
main.flush{padding-block:0}
main.flush>.banner,main.flush>.flash,.flush>section.card{margin:var(--s-3) 0}
/* A notice is a raised surface with a strong line. What kind of notice it is, the sentence says; an error's edge is
   Paper so it is the brightest line on the screen without borrowing a role colour. */
.setup-banner,.banner,.flash{margin:0 0 var(--s-4);padding:var(--s-3) var(--s-4);border-radius:var(--r);
background:var(--bg-1);border:var(--hairline) solid var(--line-3);
color:var(--fg-1);max-width:var(--w-prose);font-size:var(--t-15);line-height:var(--lh-prose)}
.flash.error{border-color:var(--fg-1)}
.pagehead .setup-banner{flex-basis:100%;margin:0 0 var(--s-2)}
main>.banner[data-license-banner]{display:flex;align-items:baseline;justify-content:space-between;gap:var(--s-3);max-width:none;padding:var(--s-05) var(--s-3);margin-bottom:var(--s-3);
border-color:color-mix(in srgb,var(--warn) 25%,var(--line-1));border-inline-start:3px solid var(--tone-partly);
background:color-mix(in srgb,var(--warn) 5%,var(--bg-0));color:var(--fg-2);font-size:var(--t-13);line-height:var(--lh-row)}
[data-license-banner] summary{padding-inline-start:var(--s-4);position:relative}
[data-license-banner] summary::before{position:absolute;left:0}
[data-license-banner] strong{color:var(--warn)}
[data-license-banner] p{max-width:none;margin:var(--s-1) 0 var(--s-2) var(--s-4);font-size:inherit}
[data-license-banner]>a{display:inline-flex;align-items:center;flex:none;min-height:var(--h-button);font-weight:var(--w-semibold);color:var(--fg-1)}
@media (max-width:720px){main>.banner[data-license-banner]{gap:var(--s-2);padding-inline:var(--s-2);margin-bottom:var(--s-2)}[data-license-banner] strong{display:block}}

/* prose and headings */
h1,.band-head,h1.band-count{font:var(--w-semibold) var(--t-28)/1.15 var(--sans);letter-spacing:var(--ls-30);color:var(--fg-1);margin:0 0 var(--s-1)}
h2{font:var(--type-section);letter-spacing:var(--ls-15);color:var(--fg-1);margin:var(--s-6) 0 var(--s-3)}
h3{font:var(--type-subsection);color:var(--fg-1);margin:var(--s-5) 0 var(--s-2)}
/* The page title row: the title, and beside it the sentence that says what state the page is in. */
.page-title{display:flex;align-items:baseline;flex-wrap:wrap;gap:var(--s-2) var(--s-4);margin:0 0 var(--s-5)}
.page-title h1{margin:0}
.page-title .sub{font-size:var(--t-13);color:var(--fg-3);max-width:var(--w-prose);margin:0}
p{margin:0 0 var(--s-3);max-width:var(--w-prose)}
/* Body prose is 15px and no longer competes with the list for the same column: a sentence belongs in the panel, on a
   finding's own page and in an empty state, where somebody is reading. */
main p,.panel p{font-size:var(--t-15);line-height:var(--lh-prose);color:var(--fg-2)}
.lede{color:var(--fg-3);margin:0 0 var(--s-5);font-size:var(--t-15)}
.facts{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:var(--s-4) var(--s-5);margin:0}
.facts dt{font-size:var(--t-13);color:var(--fg-3);margin:0 0 var(--s-1)}
.facts dd{margin:0;font-size:var(--t-15);overflow-wrap:anywhere}
.fold>summary{cursor:pointer;color:var(--fg-3);font-size:var(--t-13);list-style:none;padding:var(--s-1) 0}
.fold>summary::-webkit-details-marker{display:none}
.fold>summary::before{content:"› ";color:var(--fg-4)}
.fold[open]>summary::before{content:"⌄ "}
details.row-fold>summary.row::before,details.row-fold[open]>summary.row::before{content:none}
.row-fold>summary{cursor:pointer}
.row-fold>summary::marker{content:""}
.row-fold>summary.rule>.title::before,.row-fold[open]>summary.rule>.title::before{content:none}
.row-fold>summary>.title::before{content:"› ";color:var(--fg-4)}
.row-fold[open]>summary>.title::before{content:"⌄ "}
.row-fold.record-fold{padding:0 var(--s-4) var(--s-2) calc(var(--s-4) + var(--s-3));border-bottom:var(--hairline) solid var(--line-2);background:var(--bg-1)}
.row-fold.record-fold>summary{display:inline-flex;align-items:center;min-height:24px;color:var(--fg-3);font-size:var(--t-13);list-style:none}
.row-fold.record-fold>summary::-webkit-details-marker{display:none}
.row-fold.record-fold>summary::before{content:"› ";color:var(--fg-4)}
.row-fold.record-fold[open]>summary::before{content:"⌄ "}
.row-fold.record-fold>ul{margin:var(--s-1) 0 0;padding-left:var(--s-5)}
details.footprint-place>summary{cursor:pointer;list-style:none;display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3)}
details.footprint-place>summary::-webkit-details-marker{display:none}
details.footprint-place>summary::before{content:"›";color:var(--fg-4)}
details.footprint-place[open]>summary::before{content:"⌄"}
details.footprint-place>summary h3{margin:0}
details.footprint-place[open]>summary{margin-bottom:var(--s-3)}
.fold>pre{margin-top:var(--s-3)}
main ul,main ol{margin:var(--s-2) 0 var(--s-4);padding-left:var(--s-5);max-width:var(--w-prose)}
/* A plain definition list is a term and its sentence, at the prose measure, never the browser's 40px indent. */
main dl:not([class]){margin:var(--s-2) 0 var(--s-4);max-width:var(--w-prose)}
main dl:not([class])>dt{margin:var(--s-3) 0 var(--s-1);font-weight:var(--w-semibold);color:var(--fg-1)}
main dl:not([class])>dt:first-child{margin-top:0}
main dl:not([class])>dd{margin:0;font-size:var(--t-15);line-height:var(--lh-prose);color:var(--fg-2)}
main li{margin:0 0 var(--s-2);font-size:var(--t-15);line-height:var(--lh-prose)}
/* A section is a run of prose on the ground, separated from the next by air rather than by a rule to the right
   margin. Without the margin the sections ran together: a heading sat on the last line of the section above it. */
/* A card is a Surface on the Ink ground with a hairline, and nothing else: no shadow and no rounding. The
   dashboard is a set of them; the eye finds a section by its edge, not by hunting for a heading in a column of prose. */
section.card,div.card,form.card,details.card{background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);
padding:var(--s-5);margin:0 0 var(--s-4)}
div.card>h1:first-child,div.card>h2:first-child,form.card>h2:first-child,section.card>h2:first-child{margin-top:0}
div.card>:last-child,form.card>:last-child,section.card>:last-child{margin-bottom:0}
.card[role=alert]{border-color:var(--fg-1)}
/* Install, the detail behind each part: one closed card whose summary says what is in it; the blocks inside are its
   sections, set apart by a hairline instead of a card each. */
details.health-detail>summary h2{display:inline;margin:0}
details.health-detail>summary>.muted{display:block;margin:var(--s-1) 0 0;font-size:var(--t-13)}
details.health-detail>section.card{background:none;border:0;border-top:var(--hairline) solid var(--line-2);border-radius:0;padding:var(--s-5) 0 0;margin:var(--s-5) 0 0}
/* The figures behind a sparkline: a day or a scan a row, each figure on one line; the table keeps its grid and scrolls
   sideways inside its card when a phone is narrower than it. */
table.slo-days th,table.slo-days td{white-space:nowrap;padding-right:var(--s-4)}
details.health-detail .scroll{margin:var(--s-4) 0 0}
details.health-detail .scroll>table>caption{caption-side:top;text-align:left;padding:0 0 var(--s-2);font-size:var(--t-13);color:var(--fg-3)}
/* The day stays in view while the levels scroll under it. */
table.slo-days th[scope=row]{position:sticky;left:0;z-index:1;background:var(--bg-1)}
/* Cards side by side. A card that spans is a chart or a list; the rest sit two or three up. */
.dash{display:grid;gap:var(--s-4);grid-template-columns:repeat(12,minmax(0,1fr));margin:0 0 var(--s-4)}
.dash>*{margin:0;min-width:0}
.span-12{grid-column:span 12}.span-8{grid-column:span 8}.span-6{grid-column:span 6}.span-4{grid-column:span 4}
@media (max-width:1100px){.span-8,.span-6,.span-4{grid-column:span 12}}
.card div.list{margin:0 calc(var(--s-5) * -1);border-top:var(--hairline) solid var(--line-1)}
.card div.list .group,.card div.list .row,.card div.list .list-head,.card div.list .rule{padding-left:var(--s-5);padding-right:var(--s-5)}
.card div.list .group{position:static}
:target{scroll-margin-top:calc(var(--sticky-header) + var(--banner-h,0px) + var(--s-6))}
section.card:target,div.card:target{border-color:var(--line-3)}
tr:target>td,tr:target>th[scope=row]{background:var(--bg-2)}

/* stats: four tabular numerals with sentence-case captions, inline and unboxed */
/* A stat is a tile: the caption above, the number below at 24px, tabular so a row of them lines up. */
.grid{display:grid;gap:var(--s-3);grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin:0 0 var(--s-4)}
.stat,.card.stat{display:flex;flex-direction:column-reverse;justify-content:flex-end;gap:var(--s-1);
padding:var(--s-4);margin:0;background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);
color:var(--fg-2);text-decoration:none}
.card .grid .stat{background:var(--bg-inset)}
a.stat:hover{text-decoration:none;border-color:var(--line-3)}
a.stat:hover .n{color:var(--fg-1);text-decoration:none}
.n{font:var(--w-semibold) var(--t-20)/1.2 var(--sans);letter-spacing:var(--ls-22);
font-variant-numeric:tabular-nums;color:var(--fg-1)}
.n .muted{font:var(--w-regular) var(--t-13)/1.25 var(--sans);letter-spacing:0;color:var(--fg-3)}
.l{font-size:var(--t-13);letter-spacing:var(--ls-12);color:var(--fg-3)}
.stat .n.sev-critical{color:var(--sev-critical)}.stat .n.sev-high{color:var(--sev-high)}
/* Each severity tile carries its step of the ramp as a short bar before the number, so high never reads as body text. */
.stat .n[class*="sev-"]::before{content:"";display:inline-block;width:3px;height:16px;margin-right:var(--s-2);vertical-align:-1px;border-radius:var(--r)}
.stat .n.sev-critical::before{background:var(--sev-mark-critical)}.stat .n.sev-high::before{background:var(--sev-mark-high)}
.stat .n.sev-medium::before{background:var(--sev-mark-medium)}.stat .n.sev-low::before{background:var(--sev-mark-low)}
.stat .n.sev-info::before{background:var(--sev-mark-info)}
/* The headline tiles: five across on the overview, each a link into the list it counts. */
.kpis{display:grid;gap:var(--s-3);grid-template-columns:repeat(auto-fit,minmax(150px,1fr));margin:0 0 var(--s-4)}
.status-pill{display:inline-flex;align-items:center;gap:var(--s-15);height:22px;padding:0 var(--s-2) 0 var(--s-15);
border-radius:var(--r);font:var(--w-semibold) var(--t-13)/1 var(--sans);background:var(--bg-2);color:var(--fg-2)}
.status-pill::before{content:"";width:6px;height:6px;background:currentColor}
.status-pill.ok{color:var(--ok)}
.status-pill.warn{color:var(--warn)}
.status-pill.bad{color:var(--bad);font-weight:var(--w-semibold)}
/* The trend: a chart, its legend, and the sentence under it. Text on a chart wears text tokens, never a series colour. */
.chart{margin:var(--s-2) 0 var(--s-3)}
.chart svg{width:100%;height:auto;max-width:none}
.chart text{font:var(--w-regular) var(--t-13)/1 var(--sans);fill:var(--fg-3)}
.chart .axis{stroke:var(--line-1)}
.chart .bar-critical{fill:var(--sev-mark-critical)}
.chart .bar-high{fill:var(--sev-mark-high)}
.legend{display:flex;flex-wrap:wrap;gap:var(--s-2) var(--s-4);margin:0 0 var(--s-2);font-size:var(--t-13);color:var(--fg-3)}
.legend span::before{content:"";display:inline-block;width:10px;height:10px;border-radius:0;margin-right:var(--s-15);
vertical-align:-1px;background:currentColor}
.legend .sev-critical,.legend .sev-high{color:var(--fg-3)}
.legend .sev-critical::before{background:var(--sev-mark-critical)}
.legend .sev-high::before{background:var(--sev-mark-high)}
/* Severity share: one bar, segments in severity order and to scale, each filled in its step of the severity ramp. */
.sevbar{display:block;width:100%;height:12px;border-radius:var(--r);overflow:hidden;margin:var(--s-3) 0 var(--s-3)}
.sevbar .sev-critical{fill:var(--sev-mark-critical)}.sevbar .sev-high{fill:var(--sev-mark-high)}
.sevbar .sev-medium{fill:var(--sev-mark-medium)}.sevbar .sev-low{fill:var(--sev-mark-low)}.sevbar .sev-info{fill:var(--sev-mark-info)}
.sevbar rect+rect{stroke:var(--bg-1);stroke-width:2px}
.sevkey{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:var(--s-2);font-size:var(--t-13);color:var(--fg-3)}
.sevkey b{display:block;font:var(--w-semibold) var(--t-15)/1.3 var(--sans);color:var(--fg-1);font-variant-numeric:tabular-nums}
.sevkey>div::before{content:"";display:block;width:16px;height:3px;margin:0 0 var(--s-1)}
.sevkey .sevkey-critical::before{background:var(--sev-mark-critical)}.sevkey .sevkey-high::before{background:var(--sev-mark-high)}
.sevkey .sevkey-medium::before{background:var(--sev-mark-medium)}.sevkey .sevkey-low::before{background:var(--sev-mark-low)}
.sevkey .sevkey-info::before{background:var(--sev-mark-info)}
.sevkey .sevkey-critical b{color:var(--sev-critical)}
/* The trend at one height for any number of runs: the bars stretch to the card's width, never its height. */
.chart.trend-chart svg{display:block;width:100%;height:140px}
.trend-ends{display:flex;justify-content:space-between;font-size:var(--t-13);color:var(--fg-3);margin:calc(var(--s-2) * -1) 0 var(--s-3)}
.legend .trend-max{margin-left:auto}.legend .trend-max::before{display:none}
/* The first run: its two numbers, and when the trend starts. */
.trend-first{display:flex;gap:var(--s-8);margin:var(--s-2) 0 var(--s-3)}
.trend-first>div{display:flex;flex-direction:column;gap:var(--s-1)}
.trend-first .n.sev-critical{color:var(--sev-critical)}
/* What the scan read: its status, each gap once with its link. */
.read-status{margin:0 0 var(--s-2)}
ul.read-gaps{margin:0 0 var(--s-3);padding:0 0 0 var(--s-5)}
ul.read-gaps li{margin:0 0 var(--s-1)}
.last-full{color:var(--fg-1)}
.own-checks{margin:0 0 var(--s-4);font-size:var(--t-13);color:var(--fg-3)}
ol.problems{margin:0 0 var(--s-2)}

/* tables: the screens that are genuinely tabular keep one, restyled to the ladder. The findings list is not one of
   them any more, so table.findings and its ten explicit column widths are gone. */
.scroll{overflow-x:auto;max-width:100%;margin:0 0 var(--s-4);scrollbar-width:thin}
main>.scroll,main>table{background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-2) var(--s-4)}
table{width:100%;border-collapse:collapse;background:transparent;font-variant-numeric:tabular-nums;font-size:var(--t-15)}
thead th{text-align:left;vertical-align:bottom;white-space:nowrap;padding:0 var(--s-3) var(--s-2) 0;
border-bottom:var(--hairline) solid var(--line-1);font:var(--w-semibold) var(--t-13)/1.4 var(--sans);
letter-spacing:var(--ls-12);color:var(--fg-3)}
td,th[scope=row]{text-align:left;vertical-align:top;padding:var(--s-15) var(--s-3) var(--s-15) 0;
border-bottom:var(--hairline) solid var(--line-2);line-height:var(--lh-row)}
tbody tr:last-child td,tbody tr:last-child th[scope=row]{border-bottom:0}
tbody tr:hover td,tbody tr:hover th[scope=row]{background:var(--bg-2)}
tbody tr:focus-within td,tbody tr:focus-within th[scope=row]{background:var(--bg-2)}
th[scope=row]{width:1%;white-space:nowrap;font:var(--w-semibold) var(--t-15)/var(--lh-row) var(--sans);color:var(--fg-1)}
.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
th.num{text-align:right}
td a,th a{color:var(--fg-1)}
td a:hover,th a:hover{color:var(--fg-1)}
table.decision td{font-size:var(--t-15)}
/* A sentence after a table is the table's footnote: one step of air, not set on its last line. */
table+p,.scroll+p{margin-top:var(--s-3)}

/* Rows and column headings share the same tracks. Names and state labels can use a second line. */
.list{--cols:3px 80px var(--state-col) minmax(0,1fr) 160px minmax(0,1fr) 44px 40px;--cols-t:3px minmax(0,1fr) var(--state-col) 160px minmax(0,1fr) 44px 40px;
--state-col:116px;display:flex;flex-direction:column;background:var(--bg-1)}
.list:not(:has(.row .c-state[data-look],.row[data-titled])){--state-col:0px}
.list:not(:has(.row .c-state[data-look])) .list-head:not([data-titled])>:nth-child(3){visibility:hidden}
.list:not(:has(.row[data-titled] .c-res:not(:empty))) .list-head[data-titled]>.c-res,.list:not(:has(.row[data-titled] .c-res:not(:empty))) .row[data-titled]>.c-res{visibility:hidden;width:0;padding:0;overflow:hidden}
@media (max-width:1240px){.list{--cols:3px 80px var(--state-col) minmax(0,1fr) 116px minmax(0,1fr) 44px 40px;--cols-t:3px minmax(0,1fr) var(--state-col) 116px minmax(0,1fr) 44px 40px}}
@media (max-width:1040px){.list{--cols:3px 80px var(--state-col) minmax(0,1fr) 100px minmax(0,1fr) 44px 40px;--cols-t:3px minmax(0,1fr) var(--state-col) 100px minmax(0,1fr) 44px 40px}}
@media (min-width:901px){
.list:not(:has(.row[data-titled]>.c-res:not(:empty))){--cols-t:3px minmax(0,1fr) var(--state-col) minmax(100px,25%) 0px 44px 40px}
}
@media (max-width:900px){.list .c-where{display:none}}
/* The heading row's State has no slot class, so it is dropped with the state column by its place. */
@media (max-width:900px){.list{--cols:3px 80px minmax(0,1fr) minmax(0,1fr) 44px 40px;--cols-t:3px minmax(0,1fr) minmax(0,1fr) 44px 40px}.list .c-state,.list-head>:nth-child(3){display:none}}
@media (max-width:760px){.list{--cols:3px 80px minmax(0,1fr) 40px;--cols-t:3px minmax(0,1fr) 40px}.list .c-age,.list .list-head>.c-res{display:none}}
/* On a phone a row gets its own lines: the title can wrap, and the account and
   region, then the age, sit under it in the muted face. Every cell is placed by hand so the second line lines up
   under the title whether or not the row carries a severity word. A rule heading wraps to two lines the same way. The
   selectors carry .list so they outrank the one-line rules further down. */
@media (max-width:760px){
.list .row{grid-template-columns:3px 80px minmax(0,1fr) auto 20px;height:auto;min-height:var(--h-row);padding-block:var(--s-2);row-gap:var(--s-05);align-items:start}
.list .row[data-titled]{grid-template-columns:3px minmax(0,1fr) auto 20px}
.list .row>.rail{grid-column:1;grid-row:1/4;height:auto;align-self:stretch}
.list .row>.sev{grid-column:2;grid-row:1}
.list .row>.title{grid-column:3/span 2;grid-row:1;white-space:normal;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;line-height:var(--lh-tight)}
.list .row>.c-held{grid-column:5;grid-row:1}
.list .row>.c-where{display:block;grid-column:3;grid-row:2;color:var(--fg-3)}
.list .row>.c-age{display:block;grid-column:4;grid-row:2;color:var(--fg-3);text-align:right}
.list .row[data-titled]>.title{grid-column:2/span 2}
.list .row[data-titled]>.c-held{grid-column:4}
.list .row[data-titled]>.c-where{grid-column:2}
.list .row[data-titled]>.c-age{grid-column:3}
.list .row>.title code.estate-name{white-space:normal}
.list .row>.c-res{grid-column:2/-1;grid-row:3;white-space:normal;line-height:var(--lh-row);overflow-wrap:anywhere}
.list .row>.c-res:empty{display:none}
.list .row[data-titled]>.title{display:block;overflow-wrap:anywhere}
.list .row>.c-res code.estate-name{white-space:normal;overflow-wrap:anywhere}
.list .rule{height:auto;min-height:var(--h-group);padding-block:var(--s-1)}
.list .rule .rule-t{white-space:normal;display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2}
}

/* Everything sticky in the list sticks under the same offset, and the offset is one variable so a filter bar that is
   only sometimes there cannot leave a header stuck at the wrong height. */
.flush{--stick:calc(var(--sticky-header) + var(--banner-h,0px))}
.flush:has(.filterbar){--stick:calc(var(--sticky-header) + var(--h-bar) + var(--banner-h,0px))}
.list-head{position:sticky;top:var(--stick,calc(var(--sticky-header) + var(--banner-h,0px)));z-index:2;
display:grid;grid-template-columns:var(--cols);align-items:center;gap:0 var(--s-3);
height:var(--h-group);padding:0 var(--s-4);
background:var(--bg-1);border-bottom:var(--hairline) solid var(--line-1);
font:var(--w-semibold) var(--t-13)/1 var(--sans);letter-spacing:var(--ls-12);color:var(--fg-3)}
.list-head>*{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* The Held column is fixed at 40 px so its heading stays visible over the column. */
.list-head>.c-held{text-align:center}
/* Over a grouped list the headings sit once above the groups, in the titled rows' columns, and scroll away with the
   page: each group's own header is the sticky one. */
.list-head[data-titled]{grid-template-columns:var(--cols-t)}
.list-head[data-static]{position:static}

/* A group header carries its count, so a collapsed group still says how much is behind it. */
.group{position:sticky;top:var(--stick,calc(var(--sticky-header) + var(--banner-h,0px)));z-index:2;display:flex;align-items:center;gap:var(--s-2);
width:100%;height:var(--h-group);padding:0 var(--s-4);text-align:left;
background:var(--bg-2);color:var(--fg-1);border:0;border-bottom:var(--hairline) solid var(--line-1);
border-radius:0;font:var(--w-semibold) var(--t-15)/1 var(--sans);letter-spacing:var(--ls-12);cursor:pointer}
.list .group{justify-content:flex-start}
.grouped-severity{background:var(--bg-2);border-bottom:var(--hairline) solid var(--line-1);padding-inline:var(--s-4)}
.grouped-severity a{display:flex;align-items:center;gap:var(--s-2);min-height:var(--h-bar);font-size:var(--t-13);text-decoration:none;color:var(--fg-3)}
.grouped-severity a span:last-child{text-decoration:underline;text-underline-offset:var(--s-05);margin-left:auto}
.grouped-severity .sev{font-weight:var(--w-semibold)}
.list .group .count::before,.list .rule .count::before{content:"("}
.list .group .count::after,.list .rule .count::after{content:")"}
.group .count{margin-inline-start:var(--s-1);color:var(--fg-4);font-variant-numeric:tabular-nums}
.group .chev{color:var(--fg-4)}
.group[aria-expanded=false]+.rows{display:none}
/* A rule heading inside a severity group. It carries the rule once and its count, so the rows beneath it can drop
   their title cell: fifty-three rows whose most prominent column is the same sentence is a wall, and what a reader
   needs to compare across them is the account and the resource. It is not sticky — the severity header above it
   already is, and two sticky bars eat the list. */
.rule{display:flex;align-items:center;gap:var(--s-2);width:100%;height:var(--h-group);padding:0 var(--s-4) 0 calc(var(--s-4) + var(--s-3));
background:var(--bg-1);color:var(--fg-2);border:0;border-bottom:var(--hairline) solid var(--line-2);border-radius:0;text-align:left;
font:var(--w-semibold) var(--t-15)/1 var(--sans);cursor:pointer}
.rule .rule-t{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;line-height:var(--lh-tight)}
.rule .count{margin-inline-start:var(--s-1);color:var(--fg-4);font-variant-numeric:tabular-nums}
/* A fold's heading is its whole sentence: it wraps, and the count beside it stays on one line. */
@media (min-width:761px){
.list summary.rule{height:auto;min-height:var(--h-group);padding-block:var(--s-1)}
.list summary.rule .rule-t{white-space:normal}
.list summary.rule .count{flex:none;white-space:nowrap}
}
.rule .chev{color:var(--fg-4)}
.rule[aria-expanded=false]+.rule-rows{display:none}
/* These two are buttons, and the button rule paints a hovered button accent: a full-width accent bar over the list
   every time the pointer crosses a heading. A heading lifts one step and no more. */
.group:hover{background:var(--bg-3);color:var(--fg-1)}
/* Under a rule heading the title cell holds the resource, in the resource column's face; the severity word is the
   heading's and the group's already, so the row keeps only its indent. The resource comes first, flush left under the
   heading's words, with the row's state after it: no empty severity slot pushes it toward the middle. */
.row[data-titled]{grid-template-columns:var(--cols-t)}
.row[data-titled] .sev{display:none}
.row[data-titled] .rail{order:-2;visibility:hidden}
.row[data-titled] .title{order:-1}
.row .title.t-res{font-size:var(--t-15);color:var(--fg-1)}
.list .row>.title.t-res{display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-2);align-items:center;white-space:normal;line-height:var(--lh-row)}
.row [data-resource]{min-width:0;max-width:100%;overflow-wrap:anywhere}
.list .row [data-resource] code.estate-name,.list .row .nm{white-space:normal;overflow-wrap:anywhere}
.list .row .pill[data-basis]{font-family:var(--sans);font-weight:var(--w-regular);white-space:nowrap;line-height:var(--lh-row)}
.list .row>.c-state{white-space:normal;line-height:var(--lh-row);overflow:visible}
.row[data-titled]>.c-state{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1)}
.row[data-titled]>.c-state .pill{color:var(--fg-3)}
.change-summary{margin-bottom:var(--s-2);font-size:var(--t-13);color:var(--fg-3)}
.change-summary>summary{display:inline-flex;align-items:center;gap:var(--s-2);padding-inline:var(--s-3);border-radius:var(--r);background:var(--bg-1)}
.change-summary>section{margin-top:var(--s-2)}
.list [data-coverage-notes]{margin-top:var(--s-2);background:var(--bg-0);font-size:var(--t-13)}
.list [data-coverage-notes]>summary{padding:var(--s-3) var(--s-4);border:var(--hairline) solid var(--line-1);border-radius:var(--r);color:var(--fg-3)}
.list [data-coverage-notes]>summary::before{margin-right:var(--s-1)}
.list [data-coverage-notes]>summary:hover{background:var(--bg-2);color:var(--fg-1)}
.list [data-coverage-notes]>.rows{background:var(--bg-1)}
@media(max-width:760px){
.list .list-head{display:none}
.list .row{column-gap:var(--s-2);row-gap:var(--s-1)}
.list .row>.c-state[data-look],.list .row[data-titled]>.c-state{display:flex;flex-wrap:wrap;gap:var(--s-1);grid-row:4;grid-column:2/-1;align-items:center}
.list .row[data-titled]>.c-state{grid-row:2;grid-column:2/4}
.list .row[data-titled]>.c-where{grid-row:3}
.list .row[data-titled]>.c-res{grid-row:4}
.list .row[data-titled]>.c-age{grid-row:3}
.list .row>.title{display:block;overflow-wrap:anywhere}
.list .row .lchip,.list .row .tri{white-space:normal}
.list .row>.title.t-res{grid-column:2/4}
.list .rule .rule-t{display:block;overflow-wrap:anywhere}
.list .rule .count{flex:none;font-variant-numeric:tabular-nums}
.list summary.rule .count{flex:0 1 auto}
.list .row>.c-res{min-width:0}
}
/* Why a setting is not changeable here, one click away rather than under every field. */
.field-why{padding:0 var(--s-4) var(--s-2);font-size:var(--t-13)}
.field-why>summary{cursor:pointer;color:var(--fg-3);padding:var(--s-1) 0;list-style:none}
.field-why>summary::-webkit-details-marker{display:none}
.field-why>summary::before{content:"› ";color:var(--fg-4)}
.field-why[open]>summary::before{content:"⌄ "}
.field-why .field-note{margin:var(--s-1) 0 0;color:var(--fg-3)}
.rows{display:flex;flex-direction:column}

.wizard-condition{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-3);padding:var(--s-3) 0;border-bottom:var(--hairline) solid var(--line-2)}
.wizard-condition>*{min-width:0;max-width:100%}
.wizard-condition code{overflow-wrap:anywhere;font-weight:var(--w-semibold)}
.wizard-condition>label{margin:0}
@media (min-width:761px){.wizard-condition>code{flex-basis:100%}.wizard-condition>select,.wizard-condition>input[type],.wizard-condition>textarea{width:auto;max-width:32ch}}
.finding-entry:has(>.finding-preview:not([hidden])){position:relative}
.withpanel .list:has(.finding-preview:not([hidden])) :is(.finding-entry>.row,.list-head){padding-right:calc(80px + var(--s-8))}
button.finding-preview{position:absolute;right:var(--s-4);top:50%;transform:translateY(-50%);width:80px;min-height:var(--h-button);padding:0;font-size:var(--t-13)}
button.finding-preview[hidden]{display:none}
button.finding-preview.secondary:not(:hover){background:transparent}
.row{display:grid;grid-template-columns:var(--cols);align-items:center;gap:0 var(--s-3);
height:var(--h-row);padding:0 var(--s-4);color:var(--fg-2);text-decoration:none;
font:var(--w-regular) var(--t-15)/1 var(--sans);letter-spacing:var(--ls-15)}
/* On wide screens, each slot truncates inside its own column. */
.row>*{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
/* Hover and the keyboard cursor are one object at two strengths, painted as a background. A border that appears on
   hover moves every row below it by a pixel, and no list survives that. */
.row{border-bottom:var(--hairline) solid var(--line-2)}
.row:hover{background:var(--bg-2);text-decoration:none;color:var(--fg-2)}
.row:hover .story-head,.row:focus-visible .story-head{text-decoration:underline;text-decoration-color:var(--line-3);text-underline-offset:3px}
/* Hover and the cursor share the Raised step; the cursor also draws a strong line inside its own box, so it can be
   told from the row under the pointer without a second ground. */
[data-moved] .row[aria-selected=true]{background:var(--bg-3);outline:var(--hairline) solid var(--line-3);outline-offset:-1px}
[data-moved] .row[aria-selected=true] .title{color:var(--fg-1)}
.row:focus-visible{outline:2px solid var(--focus);outline-offset:-2px;border-radius:var(--r)}
@media (prefers-reduced-motion:no-preference){.row{transition:background var(--t-hover) var(--ease)}}

/* Severity is a 3px rail in the row's own left edge plus one word. The word is hidden under a rule heading that already
   says it, so a group of 128 criticals is one caution outline in its header and 128 caution rails, not a column of
   blocks. The colour classes only ever set "color", so the rail and any marker take it together. */
.row .rail{height:16px;border-radius:var(--r);background:currentColor}
.row.sev-critical .rail,.chip.sev-critical .rail,.finding-entry>.row.sev-critical::before{background:var(--sev-mark-critical)}
.row.sev-high .rail,.chip.sev-high .rail,.finding-entry>.row.sev-high::before{background:var(--sev-mark-high)}
.row.sev-medium .rail,.chip.sev-medium .rail,.finding-entry>.row.sev-medium::before{background:var(--sev-mark-medium)}
.row.sev-low .rail,.chip.sev-low .rail,.finding-entry>.row.sev-low::before{background:var(--sev-mark-low)}
.row.sev-info .rail,.chip.sev-info .rail,.finding-entry>.row.sev-info::before{background:var(--sev-mark-info)}
/* Every finding's row starts with its bar, on Home and in a list, and the title of a page about one starts with it too. */
.finding-entry>.row{position:relative;padding-left:calc(var(--s-4) * 2)}
.finding-entry>.row::before,main .todo>.item[data-sev]::before{content:"";width:4px;height:20px;border-radius:var(--r)}
.finding-entry>.row::before{position:absolute;left:var(--s-4);top:var(--s-2);bottom:var(--s-2);height:auto}
.finding-entry>.row[data-unread]::before{background:none;border-left:4px dashed var(--fg-3);border-radius:0}
.now-now:has(>.fix-first) .now-state>.page-head>h1,.page-title:has(.row-promise>[class^="sev-"]) h1{position:relative;padding-left:var(--s-5)}
.now-now:has(>.fix-first) .now-state>.page-head>h1::before,.page-title:has(.row-promise>[class^="sev-"]) h1::before{content:"";position:absolute;left:0;top:var(--s-1);bottom:var(--s-1);width:6px;border-radius:var(--r)}
.page-title:has(.row-promise>[class^="sev-"]) .row-promise{padding:var(--s-1) 0 0 var(--s-5)}
main .todo>.item[data-sev=critical]::before,.now-now:has(>.fix-first) .now-state>.page-head>h1::before,.page-title:has(.row-promise>.sev-critical) h1::before{background:var(--sev-mark-critical)}
main .todo>.item[data-sev=high]::before,.page-title:has(.row-promise>.sev-high) h1::before{background:var(--sev-mark-high)}
.page-title:has(.row-promise>.sev-medium) h1::before{background:var(--sev-mark-medium)}
.page-title:has(.row-promise>.sev-low) h1::before{background:var(--sev-mark-low)}
.page-title:has(.row-promise>.sev-info) h1::before{background:var(--sev-mark-info)}
/* The word, sentence case, with its bar before it. The bar is the word's own left border, so the five are one shape
   and a column of them stays a column. */
.row .sev,.chip .sev,.group .sev,.sevshown .sev,.group-row .sev,.story-top .sev,.vcard .sev,.vtbl .sev,.theme-counts .sev,.lgroup .sev,.own-notes .sev,td>.sev,li>.sev,dd>.sev,p>.sev{display:inline-flex;align-items:center;height:16px;padding:0 0 0 var(--s-2);
border:solid transparent;border-width:0 0 0 4px;font:var(--w-semibold) var(--t-13)/1 var(--sans);white-space:nowrap}
.group .sev{font-size:var(--t-15)}
.row.sev-critical .sev,.sev.sev-critical{border-color:var(--sev-critical);color:var(--sev-critical)}
.row.sev-high .sev,.sev.sev-high{border-color:var(--sev-mark-high)}
.row.sev-medium .sev,.sev.sev-medium{border-color:var(--sev-mark-medium)}
.row.sev-low .sev,.sev.sev-low{border-color:var(--sev-mark-low)}
.row.sev-info .sev,.sev.sev-info{border-color:var(--sev-mark-info)}
.sev-critical{color:var(--sev-critical)}
.sev-high{color:var(--sev-high)}
.sev-medium{color:var(--sev-medium)}
.sev-low{color:var(--sev-low)}
.sev-info{color:var(--sev-info)}

/* Warden could not read this one. The rail keeps the severity it had, because an unread critical is still a critical
   thing you now know nothing about, and goes dashed — a shape, so it survives greyscale and colour blindness. The rest
   of the row steps down because none of it was measured in this run. */
.row[data-unread] .rail{background:none;border-left:3px dashed currentColor;border-radius:0;height:16px}
.row[data-unread]{color:var(--fg-4)}
.row[data-unread] .title{color:var(--fg-3)}
.row[data-unread] .c-age{color:var(--fg-4)}

/* The title is the only thing in the row a person reads as language, so it is the only proportional text here. */
.row .title{font-weight:var(--w-regular);color:var(--fg-1);letter-spacing:var(--ls-15)}
.row .story-head{font-weight:var(--w-regular);margin:0}
/* A state word appears only for the four states that need a look; the column keeps its width when it is empty so that
   every title in the list starts on the same x. */
.c-state{font-size:var(--t-13);color:var(--fg-3)}
.c-state[data-look]{color:var(--warn)}
.c-state[data-look=new]{color:var(--bad)}
/* The verifier contradicted the model's claim. This is the one marker that may sit ahead of the title, because it
   changes what the title means. A supported verdict renders nothing. */
.mark-contradicted{color:var(--bad);margin-right:var(--s-1)}
.mark-unsupported{color:var(--warn);margin-right:var(--s-1)}
.c-where,.c-res{font-size:var(--t-13);color:var(--fg-3)}
.c-res{font-family:var(--mono)}
/* Keep a wide row compact unless a resource needs the space to be read. */
@media (min-width:761px){
.row:has(>.c-res:not(:empty)),.row:has(>.c-where:not(:empty)){height:auto;min-height:var(--h-row);padding-block:var(--s-1)}
.row>.c-res,.row>.c-res bdi.untrusted code.estate-name,.row>.c-where{white-space:normal;overflow-wrap:anywhere;line-height:var(--lh-row)}
}
/* A heading is a word, so the Resource heading keeps the heading row's face; only the names under it are mono. */
.list-head>.c-res{font-family:inherit}
.c-res .more{color:var(--fg-4)}
.c-age{font-size:var(--t-13);color:var(--fg-3);text-align:right;font-variant-numeric:tabular-nums}
.c-held{color:var(--fg-4);text-align:center;font-size:var(--t-13)}

/* What the list could not see at all is a band above the list, never a row inside it: a findings list must not
   silently omit what was never read, and that is a different statement from any row in it. */
.coverage-gap{display:flex;align-items:center;gap:var(--s-2);min-height:var(--h-bar);margin:0;
padding:var(--s-1) var(--s-4);max-width:none;line-height:var(--lh-row);
background:var(--bg-1);border-bottom:var(--hairline) solid var(--line-1);font-size:var(--t-15);color:var(--fg-2)}
main .coverage-gap{font-size:var(--t-15)}
.coverage-gap>a{flex:0 0 auto;white-space:nowrap}

.coverage-gap::before{content:"";flex:0 0 auto;width:3px;height:16px;border-left:3px dashed var(--warn)}
@media (max-width:720px){main .coverage-gap{display:block;position:relative;padding:var(--s-2) var(--s-3) var(--s-2) var(--s-6);font-size:var(--t-13)}.coverage-gap>*{display:inline}.coverage-gap::before{position:absolute;left:var(--s-3);top:calc(var(--s-2) + 2px)}}

/* No-JS floor for the panel: the row a deep link landed on carries its sentence and its evidence pointer on a line of
   its own, rather than every row carrying one. */
.peek{display:none;padding:0 var(--s-4) var(--s-2) var(--s-6);background:var(--bg-2);
font-size:var(--t-13);color:var(--fg-2)}
.row:target{background:var(--bg-3)}
.row:target+.peek{display:block}
.peek .src{display:block;font:var(--t-13)/1.5 var(--mono);color:var(--fg-3)}

/* the filter bar */
.filterbar{position:sticky;top:calc(var(--sticky-header) + var(--banner-h,0px));z-index:3;display:flex;align-items:center;flex-wrap:wrap;
gap:var(--s-2) var(--s-3);min-height:var(--h-bar);padding:var(--s-1) var(--s-4);
background:var(--bg-1);border-bottom:var(--hairline) solid var(--line-1)}
.chips{display:flex;align-items:center;gap:var(--s-1);flex-wrap:wrap;min-width:0}
@media (max-width:720px){main [data-findings-chips]{flex-wrap:nowrap;overflow-x:auto}main [data-findings-chips] .chip{flex:none;padding-inline:var(--s-2)}}
/* A severity chip narrows an already-loaded list, so it is a button and not a link: one click to the criticals, no
   Apply, and no round trip. Without script it is still a link, and the server answers it. */
.chip{display:inline-flex;align-items:center;gap:var(--s-15);height:var(--h-control);padding:0 var(--s-3);
border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:var(--bg-1);color:var(--fg-2);
font:var(--w-semibold) var(--t-13)/1 var(--sans);letter-spacing:var(--ls-12);cursor:pointer;text-decoration:none}
.chip:hover{background:var(--bg-2);color:var(--fg-1);text-decoration:none}
.chip[aria-pressed=true]{background:var(--bg-2);border-color:var(--fg-1);color:var(--fg-1)}
.chip .count{color:var(--fg-4);font-variant-numeric:tabular-nums}
.chip[aria-pressed=true] .count{color:var(--fg-3)}
.chip .rail{width:4px;height:14px;border-radius:var(--r);background:currentColor}
.viewmeta{margin-left:auto;font-size:var(--t-13);color:var(--fg-3);font-variant-numeric:tabular-nums}
.control{display:inline-flex;align-items:center;gap:var(--s-15);height:var(--h-control);padding:0 var(--s-3);
border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:transparent;color:var(--fg-3);
font:var(--w-semibold) var(--t-13)/1 var(--sans);letter-spacing:var(--ls-12);cursor:pointer;text-decoration:none}
.control:hover{background:var(--bg-2);color:var(--fg-2);text-decoration:none}
.search{height:var(--h-control);width:220px;max-width:100%;padding:0 var(--s-3);border-radius:var(--r);
border:var(--hairline) solid var(--line-3);background:var(--bg-1);color:var(--fg-1);
font:var(--w-regular) var(--t-15)/1 var(--sans)}
.more-rows{display:flex;align-items:center;justify-content:center;height:var(--h-bar);
border-top:var(--hairline) solid var(--line-1);background:transparent;color:var(--fg-3);
font:var(--w-semibold) var(--t-13)/1 var(--sans);cursor:pointer;width:100%}
.more-rows:hover{background:var(--bg-2);color:var(--fg-2);text-decoration:none}

/* the detail panel. It follows the cursor row rather than a click, so arrowing down the list reads the evidence. */
.withpanel{display:grid;grid-template-columns:minmax(0,1fr) var(--w-panel);min-width:0}
.withpanel:has(>.panel[hidden]){grid-template-columns:minmax(0,1fr)}
.panel{position:sticky;top:calc(var(--sticky-header) + var(--banner-h,0px));align-self:start;max-height:calc(100vh - var(--sticky-header) - var(--banner-h,0px));overflow:auto;
padding:var(--s-4);background:var(--bg-1);border-left:var(--hairline) solid var(--line-3)}
.panel-title{font:var(--w-semibold) var(--t-20)/var(--lh-tight) var(--sans);letter-spacing:var(--ls-17);
color:var(--fg-1);margin:0 0 var(--s-3)}
.panel p{margin:0 0 var(--s-3)}
.panel-ev{margin:0 0 var(--s-3);padding:var(--s-2) var(--s-3);background:var(--bg-inset);border-radius:var(--r);
font:var(--t-13)/1.5 var(--mono);color:var(--fg-3);overflow-wrap:anywhere}
.panel-kv{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:var(--s-15) var(--s-3);margin:0 0 var(--s-4);
font-size:var(--t-15)}
.panel-kv dt{color:var(--fg-3)}
.panel-kv dd{margin:0;color:var(--fg-2);overflow-wrap:anywhere}
@media (pointer:coarse),(max-width:860px){.panel-hint{display:none}}
.panel .panel-hint{font-size:var(--t-13);color:var(--fg-3)}
.panel-fix{margin-bottom:var(--s-3);line-height:var(--lh-prose);overflow-wrap:anywhere}
/* Below 1440px the panel is an overlay from the right rather than a column, so the list keeps its columns. */
@media (max-width:1439px){.withpanel{grid-template-columns:minmax(0,1fr)}
.panel{position:fixed;top:calc(var(--sticky-header) + var(--banner-h,0px));right:0;bottom:0;width:min(var(--w-panel),100vw);z-index:5;max-height:none}}
.panel[hidden]{display:none}
/* Words about a separate checker (data-release="v1.1"): an install that binds none never shows them. */
[data-release="v1.1"]{display:none}
/* An open Change form reads left to right and wraps inside its row, though the Change button sits right. */
table.setting-rows td.change .policy-form{white-space:normal;text-align:left;min-width:min(22rem,calc(100vw - 6rem))}
/* A number typed in its row's unit: the unit sits beside the field ($ before, % or hours after). */
.with-unit{display:inline-flex;align-items:center;gap:var(--s-1)}
.with-unit .unit{color:var(--fg-2)}
/* A label a screen reader reads where the row's own heading already names the field for the eye. */
.sr-only,input[type=text].sr-only{position:absolute;width:1px;height:1px;min-height:0;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}

/* empty, and the state this product did not have. A dashed edge means the same thing here as on a row: the reading
   did not happen, so nothing below it is a health claim. */
.empty{padding:var(--s-12) var(--s-4);max-width:var(--w-prose)}
.empty h2{font:var(--w-semibold) var(--t-20)/1.25 var(--sans);letter-spacing:var(--ls-22);color:var(--fg-1);margin:0 0 var(--s-3)}
.empty.unread{margin:var(--s-5) var(--s-4);padding:var(--s-4);border:var(--hairline) dashed var(--warn);border-radius:var(--r)}
.empty.filtered{padding:var(--s-4);font-size:var(--t-13)}
.skel{height:var(--h-row);display:grid;grid-template-columns:var(--cols);align-items:center;gap:0 var(--s-3);padding:0 var(--s-4)}
.skel>span{height:10px;border-radius:var(--r);background:var(--bg-2)}

/* the command menu. Cmd/Ctrl+K is the keyboard front door, and its geometry is Linear's, measured from their shipped
   CommandMenu bundle. Its contents are not only navigation: the actions that administer Warden live here too. */
/* The scrim is the ground itself, most of the way opaque: no shadow under the box, and no colour that is not a token. */
.cmdk{position:fixed;inset:0;z-index:20;background:color-mix(in srgb,var(--bg-0) 80%,transparent);display:flex;justify-content:center;padding:0 var(--s-4)}
.cmdk[hidden]{display:none}
.cmdk-box{margin-top:13vh;width:min(720px,100vw - 32px);max-height:min(73vh,500px);display:flex;flex-direction:column;
background:var(--bg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);overflow:hidden}
@media (prefers-reduced-motion:no-preference){.cmdk-box{animation:scaleIn var(--t-dialog) var(--ease)}}
@keyframes scaleIn{from{opacity:0;transform:scale(.96)}to{opacity:1;transform:none}}
.cmdk-input{height:46px;padding:0 var(--s-4);border:0;border-bottom:var(--hairline) solid var(--line-1);background:transparent;
color:var(--fg-1);font:var(--w-regular) var(--t-15)/1 var(--sans);letter-spacing:var(--ls-15);caret-color:var(--fg-1)}
.cmdk-list{margin:0;padding:var(--s-1);list-style:none;overflow:auto;scrollbar-width:thin}
.cmdk-group{height:30px;display:flex;align-items:center;padding:0 var(--s-3);font-size:var(--t-13);color:var(--fg-3)}
.cmdk-item{display:flex;align-items:center;gap:var(--s-3);min-height:46px;padding:var(--s-2) var(--s-3);
border-radius:var(--r);color:var(--fg-2);font-size:var(--t-13);cursor:pointer}
.cmdk-item[aria-selected=true]{background:var(--bg-3);color:var(--fg-1)}
.cmdk-item .hint{margin-left:auto;color:var(--fg-4);font-size:var(--t-13)}
.cmdk-empty:not(:empty){overflow-wrap:anywhere;padding:var(--s-5) var(--s-3);font-size:var(--t-15);color:var(--fg-3)}
kbd,.kbd{display:inline-flex;align-items:center;justify-content:center;min-width:20px;height:20px;padding:0 var(--s-1);
border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:var(--bg-2);
font:var(--w-semibold) var(--t-13)/1 var(--sans);color:var(--fg-3)}
.sheet{position:fixed;inset:0;z-index:20;background:color-mix(in srgb,var(--bg-0) 80%,transparent);display:flex;justify-content:center;padding:0 var(--s-4);overflow:auto}
.sheet[hidden]{display:none}
.sheet-box{margin:13vh 0 auto;width:min(560px,100vw - 32px);padding:var(--s-5);background:var(--bg-1);
border:var(--hairline) solid var(--line-1);border-radius:var(--r)}
.sheet dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:var(--s-2) var(--s-4);margin:0 0 var(--s-4)}
.sheet dt{color:var(--fg-3)}
.sheet dd{margin:0;color:var(--fg-2)}
@media (max-width:640px){
.sheet dl{grid-template-columns:minmax(0,1fr);gap:var(--s-1);overflow-wrap:anywhere}
.sheet dd+dt{margin-top:var(--s-2)}
}

/* a setting is a field, and the field states its own provenance. Shared with the Settings and Passkeys
   screens, which are rewritten against these names. */
.fields{display:flex;flex-direction:column;margin:0 0 var(--s-4);border-top:var(--hairline) solid var(--line-1)}
.field{display:flex;align-items:center;gap:var(--s-3);min-height:var(--h-bar);padding:var(--s-1) 0;
border-bottom:var(--hairline) solid var(--line-2)}
.field-label{flex:0 0 240px;max-width:40%;font-size:var(--t-15);color:var(--fg-1)}
.field-value{flex:1 1 auto;min-width:0;font-size:var(--t-15);color:var(--fg-2);overflow-wrap:anywhere}
.field-value code{font-size:var(--t-13)}
.field-prov{flex:0 0 auto;margin-left:auto;font-size:var(--t-13);color:var(--fg-3);white-space:nowrap}
.field-actions{flex:0 0 auto;display:flex;align-items:center;gap:var(--s-2)}

/* A label names the value beside it: Mono, Muted, in capitals and tracked out. It is the one rule in this file allowed
   either, so a label is recognisable as a label and nothing else can borrow the look. */
.label{font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--mono);text-transform:uppercase;letter-spacing:.14em;color:var(--fg-3)}

/* state, verdict, identifiers */
.state{white-space:nowrap;font-size:var(--t-13);color:var(--fg-3)}
.st-NEW,.st-REOPENED,.st-FAILED,.st-ERROR,.st-DENIED,.st-STOPPED{color:var(--wd-caution);border-color:var(--tone-failing)}
.st-CHANGED,.st-UNOBSERVED,.st-PARTIAL,.st-THROTTLED{color:var(--wd-text);border-color:var(--tone-partly)}
.st-DEGRADED,.state-limits{color:var(--wd-text);border-color:var(--tone-limits)}
.st-NOT_YET,.state-not-yet{color:var(--tone-not-yet);border-color:var(--tone-not-yet)}
.st-RESOLVED,.st-COMPLETE,.st-OK{color:var(--ok)}
.verdict{white-space:nowrap;font-size:var(--t-13);color:var(--fg-3)}
.v-supported{color:var(--ok)}
.v-contradicted{color:var(--bad)}
.v-unsupported{color:var(--warn)}
.acct-id{font:var(--w-regular) var(--t-13)/var(--lh-row) var(--mono);font-variant-numeric:tabular-nums;color:var(--fg-3);user-select:all}
td .acct-id{display:block;white-space:nowrap;overflow-wrap:normal}
.name{font-weight:var(--w-semibold);color:var(--fg-1)}
td .res{display:block;white-space:normal;overflow-wrap:anywhere;
font:var(--t-13)/var(--lh-row) var(--mono)}
td .res .name,td .res .muted,td .name+.muted{user-select:all}
.nolink{color:var(--fg-3)}
/* A pill is a quiet tag now: an outline and sentence case. The filled severity block is gone with the wall of red. */
.pill{display:inline-block;padding:var(--s-05) var(--s-15);border:var(--hairline) solid var(--line-1);border-radius:var(--r);
background:transparent;color:var(--fg-3);font:var(--w-semibold) var(--t-13)/1.5 var(--sans);white-space:nowrap}
a.pill{display:inline-flex;align-items:center;min-height:var(--h-button);color:var(--fg-2);text-decoration:none}
.license-pill{display:inline-flex;align-items:center;min-height:24px}
a.pill:hover{color:var(--fg-1);border-color:var(--line-3);text-decoration:none}
.pill.ok{color:var(--ok)}
.pill.warn{color:var(--warn)}
/* Whether alerts reach a person (model/alert-delivery.ts): the same block on Alerts and Install. */
.delivery-state{margin:var(--s-2) 0 var(--s-3);padding:var(--s-2) var(--s-3);border:var(--hairline) solid var(--line-2);border-radius:var(--r);background:var(--bg-1)}
.delivery-state p{margin:0;max-width:var(--w-prose)}
.delivery-state p+p{margin-top:var(--s-1)}
.delivery-state .pill{margin-right:var(--s-1);padding:0;border:0;background:none;font-weight:var(--w-semibold)}
.delivery-warn{border-left:3px solid var(--warn)}
p.delivery-line{margin:var(--s-2) 0 0}
p.delivery-line-warn{border-inline-start:3px solid var(--warn);padding-inline-start:var(--s-2)}

/* colour. A state is its word first: these only set how loud the word is. */
.ok{color:var(--ok)}
.warn{color:var(--warn)}
.bad{color:var(--bad);font-weight:var(--w-semibold)}
.muted{color:var(--fg-3)}
/* A field's note (its id is what the field's aria-describedby names) sits at the label's size, under the field. */
form p.muted[id]{margin:var(--s-1) 0 var(--s-3);font-size:var(--t-13)}
/* Verified is a Paper word after a green check. */
.verified{color:var(--ok)}
.verified::before{content:"✓ ";color:var(--good)}
/* A notice that is a card's only content: the card is its box. */
section.card>p.warn:only-child,section.card>p.warn:first-child:has(+p:last-child){padding:0;border:0;background:none}
p.warn:not(.banner):not(.setup-banner){padding:var(--s-2) var(--s-3);border-radius:var(--r);background:var(--bg-1);border:var(--hairline) solid var(--line-3);color:var(--fg-1);max-width:var(--w-prose);font-size:var(--t-15);line-height:var(--lh-prose)}
p.bad:not(.banner){padding:var(--s-2) var(--s-3);border-radius:var(--r);background:var(--bg-1);border:var(--hairline) solid var(--fg-1);color:var(--fg-1);max-width:var(--w-prose);font-size:var(--t-15);line-height:var(--lh-prose)}

/* forms */
form.inline{display:inline}
/* A plain form's last field keeps one step from its button: beside it where both fit, above it where they do not. */
form:not([class])>input[type=text]:has(+button){margin:0 var(--s-2) var(--s-2) 0}
/* A field's name is Paper at 600 and its help text is Muted, so the two never read as one paragraph. A choice beside a
   check box is a sentence and keeps the regular weight. */
label{display:block;font-size:var(--t-13);font-weight:var(--w-semibold);color:var(--fg-1);margin:var(--s-3) 0 var(--s-1)}
label:has(input[type=radio]),label:has(input[type=checkbox]){display:flex;align-items:flex-start;gap:var(--s-2);
margin:var(--s-15) 0;font-size:var(--t-15);font-weight:var(--w-regular);color:var(--fg-2)}
input[type=text],input[type=email],input[type=time],input[type=number],input[type=password],input[type=date],input[type=datetime-local],input[type=search],select,textarea{width:100%;min-height:var(--h-input);padding:var(--s-15) var(--s-3);
border:var(--hairline) solid var(--line-3);border-radius:var(--r);background:var(--bg-1);color:var(--fg-1);
font:var(--w-regular) var(--t-15)/var(--lh-row) var(--sans)}
input[type=text]:focus-visible,input[type=email]:focus-visible,input[type=time]:focus-visible,input[type=number]:focus-visible,input[type=password]:focus-visible,input[type=date]:focus-visible,input[type=datetime-local]:focus-visible,input[type=search]:focus-visible,select:focus-visible,textarea:focus-visible,.search:focus-visible{
outline:2px solid var(--focus);outline-offset:0;border-color:var(--focus)}
/* A field that was refused keeps its caution edge, in focus and after it. */
main [aria-invalid=true],main [aria-invalid=true]:focus-visible{border-color:var(--warn)}
textarea{line-height:var(--lh-prose);resize:vertical}
input[type=text],input[type=email],input[type=number],input[type=password],input[type=date],input[type=datetime-local]{max-width:48ch}
input+.hint{display:block;margin-top:var(--s-1)}
input[type=time]{width:auto}
/* The browser puts 1px above and below a date, which would make its field taller than a text field. */
input::-webkit-datetime-edit-fields-wrapper{padding:0}
/* autofill: the field's own ground drawn back over the browser's fill (the one inset box-shadow; the stylesheet test names it) */
input:-webkit-autofill,input:-webkit-autofill:hover,input:-webkit-autofill:focus,textarea:-webkit-autofill,select:-webkit-autofill{
-webkit-text-fill-color:var(--fg-1);caret-color:var(--fg-1);box-shadow:0 0 0 1000px var(--bg-1) inset}
input:autofill,textarea:autofill,select:autofill{background-color:var(--bg-1);color:var(--fg-1)}
.grid input[type=text],.grid input[type=email],.grid input[type=number],.grid select{max-width:none}
input[type=radio],input[type=checkbox]{margin:var(--s-1) 0 0;accent-color:var(--fg-1)}
progress.fuse{accent-color:var(--fg-1)}
input::placeholder{color:var(--fg-4)}
fieldset{max-inline-size:100%;border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:0 var(--s-3) var(--s-3);margin:var(--s-4) 0}
legend{padding:0 var(--s-15);font-size:var(--t-13);color:var(--fg-3)}
/* A button is a quiet control: Paper on Surface inside a line. One action on a screen may be the primary one, and
   only that one is a Paper block, with Ink text. The class is the page's statement that this is the thing to do. */
button,.button{display:inline-flex;align-items:center;justify-content:center;min-height:var(--h-row);max-width:100%;padding:var(--s-1) var(--s-4);text-align:center;white-space:nowrap;overflow-wrap:normal;
border:var(--hairline) solid var(--line-3);border-radius:var(--r);background:var(--bg-1);color:var(--fg-1);
font:var(--w-semibold) var(--t-15)/var(--lh-tight) var(--sans);letter-spacing:var(--ls-15);text-decoration:none;cursor:pointer}
.grid[action="/chat"]>button[name=q]{min-width:0;white-space:normal;overflow-wrap:break-word}
button:hover,.button:hover{background:var(--bg-2);color:var(--fg-1);text-decoration:none}
button.primary,.button.primary,.now-ember .button.sign{background:var(--wd-action);border-color:var(--wd-action);color:var(--wd-on-action)}
.now-now:not(:has(.now-ember)) .fix-first .item:first-child>.button.act{background:var(--wd-action);border-color:var(--wd-action);color:var(--wd-on-action)}
.now-now:not(:has(.now-ember)) .fix-first .item:first-child:hover>.button.act{background:var(--wd-action-hover);border-color:var(--wd-action-hover)}
button.primary:hover,.button.primary:hover,.now-ember .button.sign:hover{background:var(--wd-action-hover);border-color:var(--wd-action-hover);color:var(--wd-on-action);text-decoration:underline}
button.secondary{background:var(--bg-1);border-color:var(--line-3);color:var(--fg-1)}
button.secondary:hover{background:var(--bg-2);color:var(--fg-1)}
/* Review of a destructive change is deliberately outlined. Red stays reserved for an attack. */
form[action="/authority/install.decommission/draft"] button.primary{background:var(--bg-1);border-color:var(--warn);color:var(--warn)}
form[action="/authority/install.decommission/draft"] button.primary:hover{background:var(--bg-2)}
button.danger,.button.danger,.setting-change.danger>summary.button{background:var(--bg-1);border-color:var(--warn);color:var(--warn)}
button.danger:hover,.button.danger:hover,.setting-change.danger>summary.button:hover{background:var(--bg-2);color:var(--warn)}
button.danger[disabled]{color:var(--fg-3);border-color:var(--line-3);border-style:dashed;cursor:not-allowed}
button[disabled]{color:var(--fg-3);border-style:dashed;cursor:not-allowed}
button.primary[disabled]{color:var(--fg-3);background:var(--bg-2);border-color:var(--line-3);text-decoration:none}
label:has(input:disabled){color:var(--fg-3)}
/* The chips, the group headers and the list's own controls are buttons that must not look like a control button. */
button.chip,button.control,button.group,button.rule,button.more-rows,button.panel-close{font-family:var(--sans);min-height:var(--h-control)}

/* code and data */
code{font:var(--t-13)/var(--lh-row) var(--mono);color:var(--fg-2);overflow-wrap:anywhere}
td code,th code,li code{white-space:nowrap;overflow-wrap:normal}
/* A runbook names whole commands and ARNs in its lists and tables, so they wrap; only a word wider than its column breaks. */
.runbook :is(td,th,li) code{white-space:normal;overflow-wrap:break-word}
.terminal-command code{white-space:normal;overflow-wrap:anywhere}
/* A command in a list can be longer than the space beside Copy. Keep the caption above inline commands. */
.command-snippet pre.panel-head,.terminal-command:has(>button[data-copy]){display:grid;grid-template-columns:minmax(0,1fr) max-content;align-items:center;gap:var(--s-2);white-space:normal}
.command-snippet pre.panel-head>code{white-space:pre-wrap;overflow-wrap:anywhere}
.terminal-command>strong,.terminal-command>.muted{grid-column:1/-1}
/* Install › Parameters: a signed value can be a list with no spaces or an ARN, so it wraps inside its column; on a wide
   screen the four columns share the card by fixed parts, so no column is pushed off its edge or squeezed to one word.
   A parameter's own name takes the line under its label, so it breaks only where the column is narrower than it. */
table.params code{white-space:normal;overflow-wrap:anywhere}
table.params th[scope=row] code{display:block}
/* A long one-word stack name breaks inside its column; each column keeps a gutter before the next. */
table.params td,table.params th{overflow-wrap:anywhere;padding-right:var(--s-4)}
.param-link{white-space:nowrap;overflow-wrap:normal;word-break:normal}
@media (min-width:641px){table td:has(>.param-link){width:1%;white-space:nowrap}}
@media (min-width:641px){table.params{table-layout:fixed}table.params thead th:nth-child(1){width:24%}table.params thead th:nth-child(2){width:14%}table.params thead th:nth-child(3){width:44%}table.params thead th:nth-child(4){width:18%}}
td>code{user-select:all}
h2 code,h3 code{font-size:inherit;color:inherit}
pre{margin:var(--s-2) 0 var(--s-4);padding:var(--s-3);background:var(--bg-inset);border-radius:var(--r);
color:var(--fg-2);font:var(--t-13)/var(--lh-prose) var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;overflow-x:auto}
pre code{font-size:inherit;color:inherit}

/* the trend */
svg{display:block;max-width:none}
.scroll>svg{margin:var(--s-15) 0 var(--s-1)}
.scroll>svg rect{stroke:var(--bg-0);stroke-width:.75}

/* footer */
footer.prov,.glossary{width:100%;max-width:var(--w-content);margin:0 auto;padding:0 var(--s-6) var(--s-3);font:var(--t-13)/var(--lh-row) var(--sans);color:var(--fg-3)}
footer.prov{padding-bottom:var(--s-6)}
footer.prov .support-fold{padding-top:var(--s-2);border-top:var(--hairline) solid var(--line-1)}
footer.prov .support-code{max-width:none}
footer.prov .support-code code{white-space:normal}
@media(max-width:720px){footer.prov,.glossary{padding-inline:var(--s-4)}}

/* the Config page's fields */
/* A setting is a row: its name, its value, and where the value came from. The row is the list's own height and the
   ladders are the list's own, so Settings and Findings read as one console rather than as two. The old tokens these
   were first written against (--ink, --muted, --line) went with the old stylesheet. */
.fields{display:flex;flex-direction:column}
/* A field is a grid: the name, the value and where it came from on one line, and any control to change it on the line
   beneath, indented to the value. The flex-wrap this replaced let a select, a note box, a button and the tag all
   jostle onto one line at whatever widths they came in. */
.field{display:grid;grid-template-columns:240px minmax(0,1fr) auto;column-gap:var(--s-4);row-gap:var(--s-2);
align-items:center;min-height:var(--h-row);padding:var(--s-3) 0;border-bottom:var(--hairline) solid var(--line-2)}
.fields>.field:last-child{border-bottom:0}
.field-name{grid-column:1;color:var(--fg-2)}
.field-value{grid-column:2;min-width:0;color:var(--fg-1)}
.field>.field-from{grid-column:3}
.field>select,.field>input[type=text],.field>input[type=number],.field>.field-note-input,.field>button{grid-column:2/-1}
.field>select,.field>input[type=text],.field>input[type=number]{max-width:360px}
.field>.field-note-input{max-width:520px}
.field>button{justify-self:start}
.field>input[type=hidden]{display:none}
@media (max-width:760px){.field{grid-template-columns:minmax(0,1fr) auto}.field-name{grid-column:1/-1}.field-value{grid-column:1}.field>.field-from{grid-column:2}.field>select,.field>input[type=text],.field>input[type=number],.field>.field-note-input,.field>button{grid-column:1/-1}}
.field-from{flex:0 0 auto;padding:0 var(--s-2);border-radius:var(--r);background:var(--bg-2);
font:var(--w-semibold) var(--t-13)/20px var(--sans);color:var(--fg-3);white-space:nowrap}
.field-note{margin:0 0 var(--s-3);padding-left:0;font-size:var(--t-13);color:var(--fg-3)}
.field-note-input{flex:1 1 220px;min-width:0}
input.copyline{font:var(--t-13)/var(--lh-row) var(--mono);min-width:0;width:auto;max-width:100%}
.copyrow{display:flex;flex-direction:column;gap:var(--s-2);align-items:flex-start}
textarea.prompt{font:var(--t-13)/1.5 var(--mono);width:100%;min-height:22em;resize:vertical;white-space:pre-wrap}
/* A finding's brief is read on the page before it is copied: text, wrapped, no taller than a screen of it. */
pre.prompt{font:var(--t-13)/1.5 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere;max-height:28em;overflow:auto;max-width:80ch}
pre.prompt-head{max-height:none;margin-bottom:0;color:var(--fg-3)}
details.brief>summary{cursor:pointer;color:var(--fg-2);margin:var(--s-2) 0;font-size:var(--t-13)}
details.brief[open]>summary{margin-bottom:0}
/* The records a finding rests on: the call, then each value it read, one per line. */
ul.records{list-style:none;margin:var(--s-2) 0;padding:0}
ul.records>li{padding:var(--s-2) 0;border-top:var(--hairline) solid var(--line-1)}
ul.records>li:first-child{border-top:0}
ul.records .values{display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-4);margin-top:var(--s-1);font-size:var(--t-13)}
ul.records .kv code{color:var(--fg-3);margin-right:var(--s-1)}
table.regions td:first-child{white-space:nowrap}
/* A rule's coverage: one row per place, one column per account, the columns as narrow as their words. */
main table.cover-grid{width:max-content;max-width:100%;min-width:min(100%,360px)}
table.cover-grid th[scope=row]{font-weight:var(--w-regular);color:var(--fg-2);padding-right:var(--s-6);white-space:nowrap;min-width:18ch}
table.cover-grid td{min-width:96px}
.pill.sev-critical{color:var(--sev-critical);border-color:var(--sev-critical)}
.pill.sev-high{color:var(--sev-high);border-color:var(--sev-high)}

/* the signer's own header, which reuses this stylesheet and renders no sidebar */
header.top{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-3);min-height:var(--h-header);padding:0 var(--s-4);
background:var(--bg-1);border-bottom:var(--hairline) solid var(--line-1)}
.brand{display:flex;align-items:baseline;gap:var(--s-2);font:var(--w-semibold) var(--t-20)/1 var(--sans);color:var(--fg-1)}
.brand small{font:var(--w-regular) var(--t-13)/1 var(--sans);color:var(--fg-3)}
.theme-toggle{display:none}
@media screen{
:root[data-theme] .theme-toggle{display:inline-flex;flex:none;width:var(--h-button);min-height:var(--h-button);padding:0;margin-right:calc(var(--s-2) * -1);border-color:transparent;background:transparent;color:var(--fg-3)}
:root[data-theme] .theme-toggle:hover{background:var(--bg-2);color:var(--fg-1)}
.theme-toggle>span{display:inline-flex}
.theme-toggle>.to-dark,:root[data-theme="light"] .theme-toggle>.to-light{display:none}
:root[data-theme="light"] .theme-toggle>.to-dark{display:inline-flex}
.theme-bar{display:none}
:root[data-theme] .theme-bar{display:flex;align-items:center;justify-content:flex-end;min-height:var(--h-header);padding:0 var(--s-4)}
body>.theme-bar+main.signin-page{min-height:calc(100vh - var(--h-header))}
}
/* A full row of page controls leaves room for the toggle beside it. */
@media (min-width:721px){.pagehead>.head-right{max-width:calc(100% - var(--h-button) - var(--s-3))}}
.who{margin-left:auto;min-width:0;overflow-wrap:anywhere;font-size:var(--t-13);color:var(--fg-3)}
body>main{max-width:960px;margin:0 auto;padding:var(--s-6) var(--s-4) var(--s-10)}

/* The command center (pages/now.ts). Calm Ink ground; the live header ticks; an attack is
   the one full-width red band on the screen, and nothing else is red. The severity component
   (pages/severity.ts) is the badge, its reason and its confidence on one line or a block. */
.livehead{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) .35em;font-size:var(--t-13);color:var(--fg-3);font-variant-numeric:tabular-nums}
.livehead time,.livehead b{margin-inline-start:.35em}
.livehead .beat{display:inline-block;width:8px;height:8px;border-radius:var(--r);background:var(--fg-3)}
.livehead .beat.quiet{background:var(--fg-3)}
.livehead .beat.stale{background:transparent;border:var(--hairline) dashed var(--line-3)}
.livehead .beat.off{background:transparent;border:var(--hairline) dashed var(--line-3)}
.livehead>*{max-width:100%;overflow-wrap:anywhere}
.livehead>*:not(.beat):not(.sep){min-height:var(--s-6);display:inline-flex;align-items:center}
.livehead b{font-weight:var(--w-semibold);color:var(--fg-1);font-variant-numeric:tabular-nums}
.livehead .sep{flex:none;width:0;height:var(--s-4);border-left:var(--hairline) solid var(--line-1)}
.livehead .clock{font:var(--w-regular) var(--t-13)/1 var(--sans);color:var(--fg-3);font-variant-numeric:tabular-nums;
padding-left:var(--s-3);border-left:var(--hairline) solid var(--line-1)}
.livehead .clock:first-child{padding-left:0;border-left:0}
.beat{display:none}
.segs-n{margin-left:var(--s-2);font-size:var(--t-13);color:var(--fg-1);font-variant-numeric:tabular-nums}
.livehead .stale-mark{color:var(--fg-1)}
${NOW_CSS}
${FIRST_CSS}
${INSTALL_CSS}
.beat-word{font:var(--w-semibold) var(--t-13)/1 var(--sans);color:var(--fg-3)}
.now-sect{background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-5);margin:0 0 var(--s-4);min-width:0}
.now-sect>h2:first-child,.now-sect>h1:first-child{margin-top:0}
/* A section of cards is not itself a card: the cards are the boxes, on the page's ground. */
.now-sect:has(.stories){background:none;border:0;padding:0}
.now-sect:has(.stories) .story{background:var(--bg-1)}
.now-sect h2{display:flex;align-items:baseline;gap:var(--s-2)}
.cnt{font:var(--w-regular) var(--t-15)/20px var(--sans);color:var(--fg-3);font-variant-numeric:tabular-nums}
.sub-h{margin:var(--s-5) 0 var(--s-2);font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);color:var(--fg-3)}
.empty-line{color:var(--fg-3)}
.now-sect>.empty-line.muted{max-width:var(--w-prose);line-height:var(--lh-prose)}
/* A short list of facts (the licence's plan, what it turns on, when it ends): names beside values, never indented. */
dl.kv{display:grid;grid-template-columns:minmax(120px,max-content) minmax(0,1fr);gap:var(--s-2) var(--s-5);margin:0 0 var(--s-3)}
dl.kv dt{color:var(--fg-3)}
dl.kv dd{margin:0;max-width:var(--w-prose)}
.agent-settings dl.kv{display:grid;grid-template-columns:minmax(160px,max-content) minmax(0,1fr);gap:var(--s-2) var(--s-5);margin:0}
.agent-settings dl.kv dt{color:var(--fg-3)}
.agent-settings dl.kv dd{margin:0;color:var(--fg-1);overflow-wrap:anywhere;line-height:var(--lh-prose)}
@media (max-width:720px){.agent-settings dl.kv{grid-template-columns:minmax(0,1fr)}.agent-settings dl.kv dt{margin-top:var(--s-2)}}
.more{margin:var(--s-3) 0 0;font-size:var(--t-13)}
main ol.items,main ol.feed,main ol.groups,main ol.features,main ol.cases{margin:0;padding:0;list-style:none;max-width:none}
main .item{display:grid;grid-template-columns:104px minmax(0,1fr) fit-content(35%);gap:var(--s-3);align-items:baseline;margin:0;padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)}
main .item:first-child{border-top:0;padding-top:0}
.item .when{font:var(--w-semibold) var(--t-13)/1.4 var(--sans);color:var(--fg-3)}
.item.urgency-now .when{color:var(--fg-1);font-weight:var(--w-semibold)}
.item .what p{margin:0;font-size:var(--t-15)}
.item .what>a{font-size:var(--t-15);line-height:var(--lh-row)}
.item .act{display:inline-flex;align-items:center;min-height:var(--h-button);font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);padding:var(--s-15) var(--s-3);border:var(--hairline) solid var(--line-3);border-radius:var(--r);text-decoration:none}
.item.urgency-now .act{border-color:var(--fg-1)}
/* A row that asks for something: its sentence, then the one button that does it. */
main .todo>.item{position:relative;grid-template-columns:minmax(0,1fr) auto;gap:var(--s-2) var(--s-4);align-items:center;margin:0 calc(-1 * var(--s-3));padding:var(--s-2) var(--s-3);border:0;border-radius:var(--r)}
main .todo>.item[data-sev]{grid-template-columns:4px minmax(0,1fr) auto}
main .todo>.item:has(.act):hover{background:var(--bg-2)}
main .todo>.item.fix:hover .what>p:first-child,main .todo>.item.fix:has(.act:focus-visible) .what>p:first-child{text-decoration:underline;text-decoration-color:var(--line-3);text-underline-offset:3px}
main .todo .act::after{content:"";position:absolute;inset:0;border-radius:var(--r)}
main .todo .what a{position:relative;z-index:1}
main .todo>.need{border-bottom:0}
main .todo>.need:not(.item){padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)}
main .todo>.need:not(.item):first-child{border-top:0;padding-top:0}
main .todo>.need:not(.item):last-child{padding-bottom:0}
main .todo>.item:last-child{margin-bottom:calc(-1 * var(--s-2))}
.todo>.need:not(.item)>p{margin:0 0 var(--s-1);max-width:88ch}
.todo .what>p{max-width:88ch;line-height:var(--lh-row)}
.todo .what>p.muted{font-size:var(--t-13)}
.todo .what a{text-decoration-color:var(--line-3)}
main .feed-item{display:grid;grid-template-columns:64px 104px minmax(0,1fr);gap:var(--s-3);align-items:baseline;margin:0;padding:var(--s-2) 0;border-top:var(--hairline) solid var(--line-1)}
main .feed-item:first-child{border-top:0}
.feed-item time{font:var(--w-regular) var(--t-13)/1.4 var(--mono);color:var(--fg-3);font-variant-numeric:tabular-nums}
.feed-item .job{font:var(--w-semibold) var(--t-13)/1.5 var(--sans);color:var(--fg-3)}
.feed-item.job-defend .job,.feed-item.job-investigate .job{color:var(--fg-1)}
.feed-item .what p{margin:0;font-size:var(--t-15)}
.now .is-new{background:var(--bg-2)}
.stories{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:var(--s-4);margin:0 0 var(--s-4)}
.story{padding:var(--s-4);border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:var(--bg-0);min-width:0}
.story-top{display:flex;align-items:center;gap:var(--s-2);margin:0 0 var(--s-2);max-width:none}
.story .rank{font:var(--w-semibold) var(--t-20)/1 var(--sans);color:var(--fg-1)}
.story-top .sev{margin-left:auto}
.story-head{font:var(--w-semibold) var(--t-15)/var(--lh-row) var(--sans);color:var(--fg-1);margin:0 0 var(--s-2);overflow-wrap:anywhere}
.story .fix,.now-ember .fix{margin:var(--s-3) 0 var(--s-2)}
.sevshown{display:flex;flex-direction:column;gap:var(--s-1);margin:0 0 var(--s-2);font-size:var(--t-13)}
.sevshown.inline{flex-direction:row;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3);margin:0}
.sevshown .sev{align-self:flex-start}
.sevshown.inline .sev{align-self:baseline}
.sevshown .because{color:inherit}
.sevshown .conf{font:var(--w-regular) var(--t-13)/var(--lh-row) var(--sans);color:var(--fg-3)}
.now-ember .sevshown .conf,.case-bar .sevshown .conf{color:inherit}
.board-groups .counts{font-size:var(--t-15);max-width:none}
.board-groups .counts b{color:var(--fg-1);font-variant-numeric:tabular-nums}
.trend{display:flex;align-items:flex-end;gap:var(--s-3);margin:0 0 var(--s-3)}
.trend .chart{margin:0}
.trend figcaption{font-size:var(--t-13);color:var(--fg-3)}
.theme-list,.changed-list{list-style:none;margin:0 0 var(--s-4);padding:0}
.theme-row{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-4);padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)}
.theme-row .label{min-width:11em}
main .theme-list,main .theme-list>.theme-row{max-width:none}
@media (min-width:1100px){main .theme-row{display:grid;grid-template-columns:15em 17em minmax(0,1fr) auto}}
.theme-row .trend{margin:0}
.theme-counts{display:inline-flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-2)}
.changed-list li{padding:var(--s-1) 0}
main .group-row{display:grid;grid-template-columns:80px minmax(0,1fr) auto;gap:var(--s-3);align-items:center;margin:0;padding:var(--s-15) 0;border-top:var(--hairline) solid var(--line-1);font-size:var(--t-15)}
.group-row .sev{justify-self:start}
.group-row>a{overflow-wrap:anywhere}
/* On a phone the rule's name takes the row beside its severity and the counts sit on their own line under it. */
@media (max-width:640px){main .group-row{grid-template-columns:80px minmax(0,1fr);row-gap:var(--s-1)}.group-row .cnt{grid-column:2;justify-self:start}}
.cost-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-4);margin:0 0 var(--s-3)}
.money{margin:0}
.money b{font:var(--w-semibold) var(--t-28)/1 var(--sans);color:var(--fg-1);font-variant-numeric:tabular-nums}
.spend{margin:0 0 var(--s-3)}
.spend p{margin:0;max-width:none}
.spend b{color:var(--fg-1);font-variant-numeric:tabular-nums}
.cost-lines td{padding:var(--s-15) var(--s-3) var(--s-15) 0;border-top:var(--hairline) solid var(--line-1)}
.cost-lines td .muted{display:block;font-size:var(--t-13)}
.cost-lines.full td p{margin:var(--s-05) 0 0;font-size:var(--t-13)}
main .feature{margin:0;padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)}
main .feature:first-child{border-top:0;padding-top:0}
/* At full width the advisor is two columns of features, not one long strip. */
.more-sect ol.features{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,420px),1fr));column-gap:var(--s-8)}
.more-sect ol.features>.feature:nth-child(2){border-top:0;padding-top:0}
@media (max-width:1000px){.more-sect ol.features>.feature:nth-child(2){border-top:var(--hairline) solid var(--line-1);padding-top:var(--s-3)}}
.feature p{margin:0 0 var(--s-1);font-size:var(--t-15)}
.f-top{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-2);max-width:none}
.f-top b{color:var(--fg-1);font-weight:var(--w-semibold)}
.f-top .price{margin-left:auto;font:var(--w-regular) var(--t-13)/1.4 var(--mono);color:var(--fg-2)}
.f-on .f-state{color:var(--fg-3)}
.f-off .f-state{color:var(--fg-1);border-color:var(--fg-1)}
main .case-row{margin:0 0 var(--s-4);padding:var(--s-5);border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:var(--bg-1)}
.case-row.status-active_attack{border-color:var(--fg-1);border-left-width:3px}
.models{max-width:480px;margin:var(--s-3) 0 0}
@media (max-width:1100px){.band-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
@media (max-width:640px){main .item,main .todo>.item{grid-template-columns:minmax(0,1fr);gap:var(--s-2)}main .todo>.item[data-sev]{gap:var(--s-2) var(--s-3)}main .todo>.item[data-sev]::before{align-self:stretch;height:auto}.item .act{justify-self:start}.band-grid{grid-template-columns:minmax(0,1fr)}.livehead .sep{display:none}main .feed-item{grid-template-columns:8ch minmax(0,1fr)}.feed-item .what{grid-column:1/-1}}
@media (prefers-reduced-motion:no-preference){
.now .is-new{animation:wd-in 120ms var(--ease)}
.now .item,.now .feed-item,.now .story,.segs i,.node{transition:background-color 120ms var(--ease),opacity 120ms var(--ease)}
}
@keyframes wd-in{from{opacity:0;transform:translateY(-6px)}to{opacity:1;transform:none}}
/* the chat: docked on Now and the full /chat page. The keeper's question in Paper, the answer in Paper prose,
   the console's own status line in Muted mono. A plan inline is a line-bordered box with its steps as rows; the single
   primary action in it is Sign, the one Paper block on the panel. Nothing here pulses: a step that changes flashes its row
   once, for 120ms, and the words say the rest. */
.chat{margin:var(--s-4) 0 var(--s-6);padding:var(--s-4);background:var(--bg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
.chat-head{display:flex;align-items:baseline;justify-content:space-between;gap:var(--s-3);margin:0 0 var(--s-3)}
.chat-head h2{margin:0;font:var(--w-semibold) var(--t-20)/1.15 var(--sans);letter-spacing:var(--ls-22)}
.chat-head a{font-size:var(--t-13)}
.chat-log{display:flex;flex-direction:column;gap:var(--s-3)}
/* On Now the dock keeps to its place: the answer scrolls inside it, and the page below does not move. */
.chat-dock .chat-log{max-height:min(70vh,640px);overflow-y:auto;overscroll-behavior:contain}
.chat-empty,.chat-off-words{margin:0 0 var(--s-3);color:var(--fg-2);max-width:var(--w-prose);line-height:var(--lh-prose)}
.chat-turn{padding:var(--s-3) 0 0;border-top:var(--hairline) solid var(--line-1)}
.chat-log>.chat-turn:first-child{border-top:0;padding-top:0}
.chat-q{display:flex;align-items:baseline;gap:var(--s-2);margin:0 0 var(--s-2);color:var(--fg-1);font-weight:var(--w-semibold)}
.chat-q .label,.chat-a>.label{font-size:var(--t-13)}
.chat-q-text{overflow-wrap:anywhere}
.chat-q time{margin-left:auto;font:var(--t-13)/1 var(--mono);color:var(--fg-3);white-space:nowrap}
.chat-a{padding-left:var(--s-3);border-left:var(--hairline) solid var(--line-3)}
.chat-status{margin:var(--s-1) 0 var(--s-2);font:var(--t-13)/var(--lh-row) var(--mono);color:var(--fg-3);overflow-wrap:anywhere}
.chat-working::after{content:" …"}
.chat-error .chat-status{color:var(--fg-1)}
.chat-words p{margin:0 0 var(--s-2);color:var(--fg-1);line-height:var(--lh-prose);max-width:var(--w-prose);overflow-wrap:anywhere}
.chat-gaps{margin:var(--s-2) 0;padding-left:var(--s-3);border-left:2px solid var(--line-3)}
.chat-gaps p{margin:var(--s-1) 0 0;color:var(--fg-2)}
.chat-cites{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-2);margin:var(--s-2) 0 0;font-size:var(--t-13)}
.chat-cites .label{font-size:var(--t-13)}
.chat-form{display:flex;gap:var(--s-2);margin:var(--s-4) 0 0}
.chat-form input[type=text]{flex:1;min-width:0;max-width:none;height:var(--h-input);background:var(--bg-0);border-color:var(--line-3)}
.chat-suggest{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-4);margin:var(--s-2) 0 0}
.demo-label{display:inline-block;vertical-align:middle;margin-left:var(--s-2);padding:0 var(--s-15);border:var(--hairline) solid var(--line-3);border-radius:var(--r);font:var(--t-13)/18px var(--mono);letter-spacing:0;color:var(--fg-3)}
.chat-plan{margin:var(--s-3) 0 0;padding:var(--s-3);background:var(--bg-0);border:var(--hairline) solid var(--line-3);border-radius:var(--r)}
.chat-plan .plan-head{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-3)}
.chat-plan .plan-state{padding:0 var(--s-15);border:var(--hairline) solid var(--line-3);border-radius:var(--r);font:var(--w-semibold) var(--t-13)/18px var(--mono);color:var(--fg-1)}
.chat-plan .plan-progress,.chat-plan .plan-expires{font:var(--t-13)/1 var(--mono);color:var(--fg-3);font-variant-numeric:tabular-nums}
.chat-plan .plan-expires{margin-left:auto}
.chat-plan .plan-title{margin:var(--s-2) 0;color:var(--fg-1)}
.chat-plan .plan-redraft{margin:var(--s-2) 0 0;font-size:var(--t-13);color:var(--fg-1)}
.chat-plan .plan-steps{list-style:none;margin:0;padding:0;border-top:var(--hairline) solid var(--line-1)}
.chat-plan .step{display:grid;grid-template-columns:24px minmax(0,1fr) auto;align-items:start;gap:var(--s-3);padding:var(--s-15) var(--s-1);border-bottom:var(--hairline) solid var(--line-1)}
.chat-plan .step-n{font:var(--t-13)/var(--lh-row) var(--mono);color:var(--fg-3);text-align:right;font-variant-numeric:tabular-nums}
.chat-plan .step-body{min-width:0}
.chat-plan .step-words{color:var(--fg-2);overflow-wrap:anywhere}
.chat-plan .step-words b{color:var(--fg-1);font-weight:var(--w-semibold)}
.chat-plan .step-target{display:block;font:var(--t-13)/var(--lh-row) var(--mono);color:var(--fg-3);overflow-wrap:anywhere}
.chat-plan .step-held{margin-left:var(--s-2);padding:0 var(--s-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);font:var(--t-13)/16px var(--mono);color:var(--fg-3)}
.chat-plan .step-result{display:block;font-size:var(--t-13);color:var(--fg-3)}
.chat-plan .step-more summary{font-size:var(--t-13);color:var(--fg-3);cursor:pointer}
.chat-plan .step-more ul{margin:var(--s-1) 0 0;padding-left:var(--s-4);font-size:var(--t-13);color:var(--fg-3)}
.chat-plan .step-status{min-width:8ch;text-align:right;font:var(--t-13)/var(--lh-row) var(--mono);color:var(--fg-3)}
.chat-plan .step-running{background:var(--bg-2)}
.chat-plan .step-running .step-words,.chat-plan .step-running .step-status{color:var(--fg-1)}
.chat-plan .step-done .step-status{color:var(--fg-1)}
.chat-plan .step-failed .step-status{color:var(--fg-1);font-weight:var(--w-semibold)}
.chat-plan .step-undone .step-words{text-decoration:line-through;text-decoration-color:var(--line-3)}
.chat-plan .plan-follow{margin:var(--s-2) 0 0;font-size:var(--t-13);color:var(--fg-2)}
.chat-plan .plan-tasks{margin:var(--s-2) 0 0}
.chat-plan .plan-tasks ul{margin:var(--s-1) 0 0;padding-left:var(--s-4);color:var(--fg-2)}
.chat-plan .plan-signed{margin:var(--s-2) 0 0;color:var(--fg-1)}
.chat-plan .plan-signed:empty{display:none}
.chat-plan .plan-sign{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-3);margin:var(--s-3) 0 0}
.chat-plan .plan-sign[hidden]{display:none}
.chat-plan .plan-sign-note,.chat-plan .plan-note{font-size:var(--t-13);color:var(--fg-3)}
.chat-plan .plan-note{margin:var(--s-2) 0 0}
@keyframes chatIn{from{opacity:0;transform:translateY(4px)}to{opacity:1;transform:none}}
@keyframes stepFlash{from{background:var(--bg-2)}to{background:transparent}}
@media (prefers-reduced-motion:no-preference){.chat-turn.fresh,.chat-plan.fresh{animation:chatIn var(--t-dialog) var(--ease)}.chat-plan .step.changed{animation:stepFlash var(--t-hover) var(--ease)}}

/* responsive. The sidebar becomes a strip of nav rows above the content; nothing scrolls sideways at any width. */
@media (max-width:860px){
.app{grid-template-columns:minmax(0,1fr)}
.sidebar{position:static;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;
border-right:0;border-bottom:var(--hairline) solid var(--line-1);padding:0 var(--s-2) var(--s-2)}
.nav{flex-direction:row;flex-wrap:wrap;padding:0}
.nav a{padding:0 var(--s-2)}
.nav .count{margin-left:var(--s-1)}
.nav-rule{display:none}
.sidebar-foot{flex-basis:100%;flex-direction:row;flex-wrap:wrap;gap:0 var(--s-3);margin:0;padding:var(--s-1) var(--s-2) 0;border-top:0}
.panel{width:100vw}
.chat{padding:var(--s-3)}
.chat-plan .plan-expires{margin-left:0}
}
@media screen and (max-width:860px){
.withpanel:has(>.panel:not([hidden]))::before{content:"";position:fixed;inset:0;z-index:4;pointer-events:none;
background:color-mix(in srgb,var(--bg-0) 72%,transparent)}
}
/* Keep the six destinations and the account status in the first two rows on a phone. */
@media (max-width:720px){
/* A thumb needs 44px under it: menu entries, buttons, selects, folds and the states in the header. */
:root{--sticky-header:0px;--h-nav:44px;--h-control:44px;--h-input:44px;--h-button:44px}
button,.button{min-height:var(--h-action)}
.sidebar-foot .rail-line{min-width:var(--h-action);min-height:var(--h-action)}
.sidebar{gap:var(--s-1) var(--s-2);padding:var(--s-1) var(--s-3)}
.sidebar:has(.nav-more){display:grid;grid-template-columns:repeat(6,minmax(0,1fr));column-gap:var(--s-05)}
.sidebar-brand{grid-column:1/3;grid-row:1;height:auto;padding:0}
.sidebar:has(.nav-more) .sidebar-brand small{display:none}
.sidebar:has(.nav-more) .nav{display:contents}
.sidebar:has(.nav-more) .nav a{grid-row:2;justify-content:center;gap:var(--s-05);padding:0 var(--s-05);font-size:var(--t-13)}
.sidebar .nav .count{margin:0;padding:0 var(--s-1)}
.sidebar .nav a::before{display:none}
.sidebar .nav a[aria-current]{text-decoration:underline;text-underline-offset:4px}
.sidebar-foot{grid-column:3/-1;grid-row:1;justify-self:end;min-width:0;max-width:100%;padding:0;background:transparent}
.rail-dock .sidebar-foot{grid-column:3/-1;grid-row:1}
.pill.health{white-space:normal}
.pagehead{padding:0 var(--s-4)}
main{--gutter:var(--s-4);padding:var(--s-4) var(--gutter) var(--s-8)}
}
@media (max-width:767px){
.livehead>.clock:not(.beat):not(.sep){display:none}
.pagehead .livehead:has(>.clock:only-child){display:none}
}
@media (max-width:499px){.sidebar:has(.nav-more) .sidebar-brand .wordmark{display:none}}
@media (max-width:359px){.sidebar .nav .count{display:none}}
@media (prefers-contrast:more){
:root{--line-1:var(--line-3);--fg-3:var(--fg-2);--fg-4:var(--fg-2)}
.pill{border-color:currentColor}
td:not(.num) a{text-decoration:underline}
}

@media (prefers-reduced-motion:reduce){*{transition:none !important;animation:none !important;scroll-behavior:auto !important}}

/* Print: black on white. The brand tokens are redefined for paper, so every rule above prints without a rule of its
   own: grounds go white, text and the strong line go black, the hairline becomes a light grey, and the roles (seal,
   attack, caution, light) become black, so a primary action still prints as a block with its text turned white. */
@media print{
:root{color-scheme:light;--wd-bg:#ffffff;--wd-surface:#ffffff;--wd-raised:#cccccc;--wd-line:#cccccc;--wd-line-strong:#000000;
--wd-text:#000000;--wd-text-muted:#000000;--wd-action-hover:#000000;--wd-mark-field:#ffffff;
--wd-light:#000000;--wd-seal:#000000;--wd-seal-strong:#000000;
--wd-attack:#000000;--wd-attack-fill:#ffffff;--wd-attack-line:#000000;--wd-caution:#000000;
--wd-critical:#000000;--wd-medium:#000000;--wd-good:#000000}
.sidebar,.pagehead,.filterbar,.cmdk,.sheet,.panel{display:none}
.app{display:block}
main{max-width:none;padding:0}
.scroll{overflow:visible}
a{text-decoration:none}
}
/* Settings: a section list beside the sections; on a phone the list is one row of links. */
.settings-find{margin:0 0 var(--s-5)}
.settings{display:grid;grid-template-columns:180px minmax(0,1fr);gap:var(--s-6);align-items:start}
.settings-sections{position:sticky;top:var(--s-4);display:flex;flex-direction:column;gap:var(--s-05)}
.settings-sections a{display:flex;align-items:center;min-height:var(--h-button);padding:var(--s-1) var(--s-3);border-radius:var(--r);color:var(--fg-2)}
.settings-sections a:hover{color:var(--fg-1);background:var(--bg-1)}
.settings-section{margin:0 0 var(--s-6);scroll-margin-top:var(--s-4)}
.setting{padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1)}
.setting-head{display:flex;justify-content:space-between;align-items:baseline;gap:var(--s-3)}
.setting-head h3{margin:0;font-size:var(--t-15);color:var(--fg-1)}
.setting-prov{font-size:var(--t-13);color:var(--fg-3);white-space:nowrap}
.setting-value{margin:var(--s-1) 0;color:var(--fg-1);overflow-wrap:anywhere}
.setting-states{display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-3);margin:var(--s-1) 0;padding:0;list-style:none;font-size:var(--t-15);max-width:var(--w-prose)}
.setting-state.warn{color:var(--warn)}
.setting-change,.setting-details{margin-top:var(--s-1);font-size:var(--t-13)}
.setting-details>summary{cursor:pointer;color:var(--fg-3);list-style:none;padding:var(--s-1) 0;width:max-content}
.setting-details>summary::-webkit-details-marker{display:none}
.setting-details>summary::before{content:"› ";color:var(--fg-4)}
.setting-details[open]>summary::before{content:"⌄ "}
.setting-details dl{display:grid;grid-template-columns:max-content minmax(0,1fr);gap:var(--s-1) var(--s-4);margin:var(--s-2) 0 0}
.setting-details dt{color:var(--fg-3)}.setting-details dd{margin:0;overflow-wrap:anywhere}
/* the section's second tier of rows sits under a heading, never inside a second disclosure. */
.settings-more{margin-top:var(--s-4)}
.settings-more>h3{margin:0 0 var(--s-1);font-size:var(--t-13);color:var(--fg-3)}
.setting-change>summary.button{list-style:none;cursor:pointer;width:max-content}
.setting-change>summary.button::-webkit-details-marker{display:none}
.setting-change[open]>summary.button{background:var(--bg-2);color:var(--fg-1)}
/* a folded row's Change form opens over the page, one disclosure deep. */
.setting-pop{max-width:min(600px,calc(100vw - 32px));margin:auto;padding:var(--s-4);background:var(--bg-1);color:var(--fg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);text-align:left;white-space:normal}
.setting-pop::backdrop{background:color-mix(in srgb,var(--bg-0) 80%,transparent)}
.setting-pop-head{margin:0 0 var(--s-2);font-weight:var(--w-semibold)}
.setting-pop-foot{display:flex;justify-content:space-between;align-items:center;gap:var(--s-3);margin:var(--s-3) 0 0}
.policy-form{display:grid;gap:var(--s-1);margin:var(--s-2) 0;max-width:560px}
.policy-form .hint{font-size:var(--t-13);color:var(--fg-3)}
.policy-form .ends-field>.hint{display:block;margin-top:var(--s-1)}
.policy-form>.button-row{margin-top:var(--s-4)}
.model-lane,.model-lane fieldset{display:grid;gap:var(--s-2);min-width:0}
.model-lane :is(select,input:not([type=checkbox])){width:100%;min-width:0}
.model-lane :is(code,p),.models code{overflow-wrap:anywhere}
@supports selector(:has(*)){
.model-lane:not(:has([name="v.choice"] option[value="custom"]:checked)) .model-custom,
.model-lane:has([name="v.choice"] :is(option[value=""],option[value="off"]):checked) fieldset{display:none}
}
@media (max-width:760px){.settings{grid-template-columns:minmax(0,1fr);gap:var(--s-3)}
.settings-sections{position:static;flex-direction:row;flex-wrap:wrap}.setting-head{flex-wrap:wrap}}
/* one page language. A list screen's title row sits inside the full-bleed list's own gutter; a footer's build
   hashes are one quiet disclosure; a page that owns pages off the rail names them in one line of links. */
.list-title{padding:var(--s-5) var(--s-4) var(--s-3);margin:0}
.flush>p[data-full-scan]{padding:0 var(--s-4);margin:0 0 var(--s-3)}
footer.prov .fold>summary{font-size:var(--t-13)}
.owned{display:flex;flex-wrap:wrap;align-items:baseline;gap:var(--s-1) var(--s-4);margin:0 0 var(--s-5);font-size:var(--t-13);color:var(--fg-3)}
.owned a{color:var(--fg-2)}
.rule{cursor:default}
/* the drill-down's arrangement links (Show every row is always one of them), the groups code linked, one line
   each, and a row's chips. A chip is quiet text, never a filled badge: the row's severity rail stays the loudest mark. */
.views{display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-3);margin-top:var(--s-2);font-size:var(--t-13)}
.views .view{color:var(--fg-3)}.views .view[aria-current]{color:var(--fg-1);font-weight:var(--w-semibold)}
.linked{border-bottom:var(--hairline) solid var(--line-1)}
.lgroup{display:flex;align-items:center;gap:var(--s-2);min-height:var(--h-group);padding:var(--s-1) var(--s-4);
border-bottom:var(--hairline) solid var(--line-2);color:var(--fg-1);font-size:var(--t-15);text-decoration:none;min-width:0}
.lgroup:hover{background:var(--bg-2)}
.lgroup .lg-kind{flex:none;font-family:var(--mono);font-size:var(--t-13);color:var(--fg-3)}
.lgroup .lg-what{flex:1 1 auto;min-width:0;overflow-wrap:anywhere}
.lgroup .count{flex:none;margin-left:auto;color:var(--fg-4);font-variant-numeric:tabular-nums}
.lg-note{margin:0;padding:var(--s-2) var(--s-4);font-size:var(--t-13);color:var(--fg-3)}
.row .lchip,.row .tri{margin-left:var(--s-2);font-size:var(--t-13);color:var(--fg-3);white-space:nowrap}
.row .lchip{font-family:var(--mono)}
@media (max-width:640px){.lgroup{flex-wrap:wrap}.lgroup .lg-what{flex-basis:100%;white-space:normal}}
/* Tables stack on a phone: each row is a block, each cell a line led by its column's heading (labelTables). */
@media (max-width:640px){
main table:not(.keep-grid) thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
main table:not(.keep-grid),main table:not(.keep-grid) tbody,main table:not(.keep-grid) tr{display:block;width:100%}
main table:not(.keep-grid) tr{padding:var(--s-2) 0;border-bottom:var(--hairline) solid var(--line-2)}
main table:not(.keep-grid) tbody tr:last-child{border-bottom:0}
main table:not(.keep-grid) td,main table:not(.keep-grid) th[scope=row]{display:block;width:auto;white-space:normal;border-bottom:0;padding:var(--s-05) 0}
main table:not(.keep-grid) td.num{text-align:left}
main table:not(.keep-grid) td[data-label]::before{content:attr(data-label);display:block;font-size:var(--t-13);color:var(--fg-3)}
/* A stacked table is a block, so its caption is a plain line above the rows, never a table caption squeezed to the
   width of its longest word. */
main table:not(.keep-grid) caption{display:block;text-align:left}
}
/* A runbook's cells hold identifiers that must stay whole, so its tables stack while the rail leaves them little room. */
@media (max-width:1000px){
.runbook table thead{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0)}
.runbook table,.runbook tbody,.runbook tr{display:block;width:100%}
.runbook tr{padding:var(--s-2) 0;border-bottom:var(--hairline) solid var(--line-2)}
.runbook tbody tr:last-child{border-bottom:0}
.runbook td{display:block;border-bottom:0;padding:var(--s-05) 0}
.runbook td[data-label]::before{content:attr(data-label);display:block;font-size:var(--t-13);color:var(--fg-3)}
.runbook td code{overflow-wrap:anywhere}
}
/* Vulnerabilities: the header strip, the cards, the filters. Tokens only; tables stack on a phone above. */
main .vstrip{max-width:none}
.vstrip{margin:0 0 var(--s-3);color:var(--fg-2);font-size:var(--t-13)}
.vstrip a{color:inherit;text-decoration:underline;text-underline-offset:2px}
.vsubnav{display:flex;width:fit-content;max-width:100%;flex-wrap:wrap;gap:var(--s-1);margin:0 0 var(--s-4);padding:var(--s-05);background:var(--bg-1);border:var(--hairline) solid var(--line-1);border-radius:var(--r);font-size:var(--t-13)}
main .vsubnav a{padding:0 var(--s-3);border-radius:var(--r);color:var(--fg-2);text-decoration:underline;text-decoration-color:var(--line-3);text-underline-offset:4px}
main .vsubnav a:hover{background:var(--bg-2);color:var(--fg-1)}
.vsearch{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-3);margin:0 0 var(--s-2)}
.vsearch label{display:flex;align-items:center;gap:var(--s-2);max-width:100%;margin:0;white-space:nowrap}
.vsearch input{flex:0 1 320px;width:320px;min-width:0}
.vcards{display:grid;gap:var(--s-3);margin-bottom:var(--s-4);grid-template-columns:repeat(auto-fill,minmax(min(100%,22rem),1fr))}
.vcard{display:flex;flex-direction:column;padding:var(--s-4);border:var(--hairline) solid var(--line-1);border-radius:var(--r);background:var(--bg-0);min-width:0}
.vcard h3{margin:0 0 var(--s-2);overflow-wrap:anywhere}
.vcard h4{margin:var(--s-3) 0 var(--s-1);font-size:var(--t-13);color:var(--fg-3);font-weight:var(--w-semibold)}
.vwhy{margin:0;padding-left:var(--s-4)}
.vactions{display:flex;flex-wrap:wrap;gap:var(--s-2);margin:var(--s-3) 0 0}
.vcard .vactions{margin-top:auto;padding-top:var(--s-3)}
.vfilters fieldset{border:var(--hairline) solid var(--line-2);border-radius:var(--r);padding:var(--s-3);display:flex;flex-wrap:wrap;gap:var(--s-3);align-items:end}
.vfilters label{display:flex;flex-direction:column;gap:var(--s-1);font-size:var(--t-13)}
.vtbl{width:100%;border-collapse:collapse}
.vtbl th,.vtbl td{text-align:left;padding:var(--s-2) var(--s-3);vertical-align:top;overflow-wrap:anywhere}
/* The row's own link (the cell with no heading) is one short word: it keeps its line, and the cell is only as wide as it,
   since a cell that may break anywhere would otherwise be squeezed to one letter. */
@media (min-width:641px){.vtbl td[data-label=""]{width:1%;white-space:nowrap;overflow-wrap:normal}}
/* The lower-priority table's short columns hold one word each and never break inside it; the table scrolls sideways
   inside its card when the window is narrower than it. */
.vscroll{overflow-x:auto;max-width:100%}
@media (min-width:641px){.vlong th,.vlong td:not([data-label="What"]):not([data-label="Advisory"]){white-space:nowrap;overflow-wrap:normal}}
/* Settings, Clusters: a cluster's name and its region are read whole, so on a wide screen they keep their line and the
   table scrolls inside its card when it must; on a phone the table stacks and they wrap like any cell. */
@media (min-width:641px){table.clusters td:nth-child(1),table.clusters td:nth-child(1) code.estate-name,table.clusters td:nth-child(3){white-space:nowrap}}
/* Rules: between a phone's stacked rows and a wide screen the table is wider than the window, so it scrolls sideways
   inside itself there instead of pushing the page. */
@media (min-width:641px) and (max-width:1100px){main table.rules{display:block;overflow-x:auto;max-width:100%}}
/* A rule id is one word: "LR-03" never breaks at its hyphen. On a phone a longer code wraps like any other. */
@media (min-width:641px){table.rules td>code{white-space:nowrap}}
table.rules td:nth-child(4){overflow-wrap:normal;word-break:normal}
@media (min-width:641px){main table.rules tbody th,main table.rules td{vertical-align:baseline;padding-block:var(--s-1)}}
.vbands{margin:0;padding-left:var(--s-4)}
/* Text copied from an account (bdi.untrusted) and mono hashes break anywhere rather than push the page sideways on a
   phone. */
bdi.untrusted,.mono{overflow-wrap:anywhere;min-width:0}
/* A name copied from an account wraps even where a cell or list keeps its code on one line. On a phone every
   code in a list or cell wraps, and a group heading (a rule's title in its severity chip, then its count) wraps under
   itself instead of running off the screen. */
bdi.untrusted code.estate-name{white-space:normal;overflow-wrap:anywhere}
/* Except in a findings row, whose every cell is one line cut with an ellipsis (the phone's two-line row lets it wrap). */
.row bdi.untrusted code.estate-name{white-space:nowrap}
@media (max-width:640px){
li code,td code,th code,.row bdi.untrusted code.estate-name{white-space:normal;overflow-wrap:anywhere}
.group{height:auto;min-height:var(--h-group);padding-top:var(--s-1);padding-bottom:var(--s-1);flex-wrap:wrap}
.group .sev{height:auto;min-height:20px;padding-top:var(--s-05);padding-bottom:var(--s-05);white-space:normal;overflow-wrap:anywhere;min-width:0;flex:0 1 auto;line-height:1.3}
}
/* A label is sans 12/600 in sentence case. Mono is for ids and times only; .label stays for the screens not yet moved. */
.cap{font:var(--w-semibold) var(--t-13)/var(--lh-tight) var(--sans);color:var(--fg-3)}
.now-ember .cap{color:inherit}
/* One page head: the h1 title, and the sentence that says what state the page is in beside it. */
.page-head{display:flex;align-items:baseline;flex-wrap:wrap;gap:var(--s-2) var(--s-4);margin:0 0 var(--s-5)}
.page-head h1{margin:0}
.page-head .sub{font-size:var(--t-13);color:var(--fg-3);max-width:var(--w-prose);margin:0}
/* One disclosure marker everywhere: "›" closed, "⌄" open, never the browser's triangle. */
details>summary{cursor:pointer;list-style:none;min-height:var(--h-button);padding-block:var(--s-15)}
details>summary::-webkit-details-marker{display:none}
details>summary:not(.button)::before{content:"› ";color:var(--fg-4)}
details[open]>summary:not(.button)::before{content:"⌄ "}
.now-ember details>summary::before{color:inherit}
/* A button and the link beside it keep a gap, and the link wraps under the button as a whole, never under its edge. */
.button-row,.defend-access,p:has(>a.button+a){display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-3)}
/* Focus is a Paper ring everywhere, the attack strip included. */
.attack-strip :focus-visible{outline-color:var(--wd-focus)}
/* A long page's section list stays in view and marks the section being read (client.ts). */
nav.toc{position:sticky;top:calc(var(--sticky-header) + var(--banner-h,0px) + var(--s-4));align-self:start;display:flex;flex-direction:column;gap:var(--s-05);
max-height:calc(100vh - var(--sticky-header) - var(--banner-h,0px) - var(--s-8));overflow-y:auto}
nav.toc a{display:flex;align-items:center;min-height:var(--h-button);padding:var(--s-1) var(--s-3);border-left:2px solid transparent;color:var(--fg-3);font-size:var(--t-13);text-decoration:none}
nav.toc a:hover{color:var(--fg-1);background:var(--bg-1)}
nav.toc a[aria-current]{color:var(--fg-1);border-left-color:var(--fg-1);font-weight:var(--w-semibold)}
@media (max-width:760px){nav.toc{position:static;flex-direction:row;flex-wrap:wrap;max-height:none}
nav.toc a{border-left:0;border-bottom:2px solid transparent}nav.toc a[aria-current]{border-bottom-color:var(--fg-1)}}
/* A section of settings as rows: the setting, its value, and Change. */
table.setting-rows{margin:0 0 var(--s-4)}
table.setting-rows th[scope=row]{width:38%;white-space:normal;font:var(--w-semibold) var(--t-15)/var(--lh-row) var(--sans);color:var(--fg-1)}
table.setting-rows td{color:var(--fg-2);overflow-wrap:anywhere}
table.setting-rows .setting-note{display:block;font-size:var(--t-13);color:var(--fg-3)}
table.setting-rows td.change{width:1%;white-space:nowrap;text-align:right}
/* The name, the value and Change stand on one line. On a phone they stack, and each says what it is without a heading. */
table.setting-rows th[scope=row],table.setting-rows td{vertical-align:baseline;padding-block:var(--s-1)}
table.setting-rows .setting-change{margin:0}
@media (max-width:640px){table.setting-rows th[scope=row],table.setting-rows td.change{width:auto;text-align:start}
main table.setting-rows td[data-label]::before{content:none}
main table.setting-rows tbody tr{padding:var(--s-3) 0;border-top:var(--hairline) solid var(--line-1);border-bottom:0}}
/* The glossary at the foot of every page. */
.glossary>summary,footer.prov .fold>summary{display:inline-flex;align-items:center;gap:var(--s-2);min-height:var(--h-button);cursor:pointer}
.content:has(.help-link) #console-help:not(:target)+.glossary:not([open]){display:none}
.glossary p{margin:var(--s-2) 0 0;max-width:var(--w-prose)}
.glossary b{color:var(--fg-2)}
.section-tabs{display:flex;flex-wrap:wrap;gap:var(--s-1) var(--s-2);padding:var(--s-2) var(--s-4);border-bottom:var(--hairline) solid var(--line-1)}
.section-tabs a{display:inline-flex;align-items:center;gap:var(--s-15);min-height:var(--h-button);padding:var(--s-1) var(--s-3);border-radius:var(--r);font-size:var(--t-13);text-decoration:none}
.section-tabs a:hover,.section-tabs a[aria-current]{background:var(--bg-2)}
.section-tabs a[aria-current]{font-weight:var(--w-semibold)}
main h1:has([data-count="needs_you"]){margin-bottom:var(--s-4)}
main ul.needs{max-width:none;padding:0}
main ul.needs>.need:has(>p+p:last-child>a:only-child){display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:var(--s-1) var(--s-3)}
main ul.needs>.need:has(>p+p:last-child>a:only-child)>p{margin:0}
/* Targets: every interactive control is at least 32px tall; a link inside a sentence keeps its line. */
.signout,.attack-strip a,.views .view,.window-switch a,.vsubnav a,.install-links a,.owned a,.actor-chip,.theme-row>a,.group-row>a,.vfilters fieldset>a,.chat-head a,.plan-review>a,.quiet-link,.button-row>a,.defend-access>a,.vactions>a,.sign-handoff p>a{display:inline-flex;align-items:center;min-height:var(--h-button)}
.button-row>a,.defend-access>a,.vactions>a{min-height:var(--h-row)}
section.card>a:not(.button),:is(.footprint-card,.settings-sections) p.more>a{display:inline-flex;align-items:center;min-height:var(--h-button)}
label:has(input[type=radio]),label:has(input[type=checkbox]){min-height:var(--h-button);align-items:center}
/* On a phone a finger needs 44px under it: a disclosure's summary, a tab or chip, and a link that is a list item's own get
   it from padding, never from a larger font. A link inside a sentence keeps its line. */
@media (max-width:720px){
summary,[role=tab],.chip,.tab,main li>a,main li>p>a:only-child{box-sizing:border-box;min-height:var(--h-button);padding-block:var(--s-1)}
main li>a,main li>p>a:only-child{display:inline-flex;align-items:center}
.chip,.tab,[role=tab]{display:inline-flex;align-items:center}
}
input[type=date],input[type=datetime-local],input[type=time],input[type=email]{min-height:var(--h-input)}
.rule .rule-t{min-width:0}
/* On a phone the page header wraps and scrolls away with the page. It keeps one shape on every page: the page's name and
   Sign out on the first row, and the page's own chips and controls wrapping on the rows under it, inside the width. */
@media (max-width:720px){
.pagehead{position:static;flex-wrap:wrap;padding-block:var(--s-1)}
.crumb{flex:0 1 auto;max-width:none;white-space:normal}
.head-right{display:contents}
.head-right>*{order:2;flex:1 1 100%}
.head-right>.help-link,.head-right>.shell-status-note{order:1;flex:none}
.head-right>.signout{order:1;flex:none;margin-left:auto}
.pagehead>.theme-toggle{order:1}
}
/* Unified shell notices, error card, empty state, support fold, dialog headers, and non-underlined structure. */
.notice{padding:var(--s-15) var(--s-3);margin:0 0 var(--s-3)}
.notice-info{border-left:3px solid var(--line-3)}
.notice-warn,.banner.warn[data-notice="warn"]{border-left:3px solid var(--tone-partly)}
.notice-bad{border-color:var(--tone-failing);border-left:3px solid var(--tone-failing)}
.notice-stale{border-left:3px dashed var(--tone-stale);color:var(--wd-text-muted)}
.stale-mark{color:var(--wd-text-muted);border-bottom:var(--hairline) dashed var(--tone-stale)}
.notice>p{margin:0;max-width:var(--w-prose)}
.notice-head{font-weight:var(--w-semibold);color:var(--fg-1)}
.notice-meta{font-size:var(--t-13);color:var(--fg-3)}
.notice-next{font-weight:var(--w-semibold);white-space:nowrap}
.error-card .error-cause,.empty-state p{max-width:var(--w-prose)}
.error-back a{display:inline-flex;align-items:center;min-height:var(--h-button);padding:0 var(--s-3);border:var(--hairline) solid var(--line-3);border-radius:var(--r);color:var(--fg-1);text-decoration:none}
@media (max-width:480px){.notice-next{white-space:normal}}
.support-fold .support-code{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2);margin:var(--s-2) 0 0}
.shell-status-note{font-size:var(--t-13);color:var(--fg-3)}
@media (min-width:481px){.shell-status-note{white-space:nowrap}}
/* What Warden says about itself: one line under Home's title and on Health, and a box elsewhere only while it is red. */
.state-line{position:relative;max-width:88ch;margin:0;padding-left:var(--s-5);line-height:var(--lh-row)}
.state-line::before{position:absolute;left:0;content:var(--mark-ok);color:var(--good)}
.state-line[data-shell-state=starting]::before{content:var(--mark-look);color:var(--fg-3)}
.state-line[data-shell-state=unknown]::before{content:var(--mark-unknown);color:var(--fg-3)}
.state-line[data-shell-state=gaps]::before{content:var(--mark-look);color:var(--warn)}
.state-line[data-shell-verdict=action_needed]::before{content:var(--mark-failing);color:var(--warn)}
.state-line b,.warden-alert b{font-weight:var(--w-semibold);color:var(--fg-1)}
.state-line>a,.gap-list a{white-space:nowrap}
.warden-alert{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:var(--s-2) var(--s-5);margin:0 0 var(--s-5);padding:var(--s-3) var(--s-4);background:var(--bg-1);border:var(--hairline) solid var(--tone-failing);border-left:6px solid var(--wd-caution);border-radius:var(--r)}
.warden-alert p{flex:1 1 20rem;margin:0;max-width:88ch;line-height:var(--lh-row)}
.warden-alert .button{flex:none}
.flush>.warden-alert{margin:var(--s-3)}
main .verdict-band[data-verdict]{padding:0;background:transparent;border:0;margin:0 0 var(--s-3)}
main .verdict-band[data-verdict]>.verdict-headline{margin-top:var(--s-3)}
@media (max-width:720px){.pagehead{gap:var(--s-05) var(--s-2);min-height:var(--h-button);padding-block:var(--s-05)}.warden-alert{margin:0 0 var(--s-4);padding:var(--s-3)}.warden-alert p{flex:1 1 100%}.flush>.warden-alert{margin:var(--s-2) var(--s-3)}.flush>.banner{margin:var(--s-05) var(--s-3)}.flush>p[data-full-scan]{margin:0 0 var(--s-05)}.flush .triage-detail{margin:0;padding-block:0}.flush .chips{gap:var(--s-05)}.filterbar{gap:var(--s-05) var(--s-15);padding:var(--s-05) var(--s-3);min-height:auto}.attack-strip{padding:var(--s-2) var(--s-4) var(--s-2) calc(var(--s-4) - var(--s-15))}.coverage-gap{min-height:auto;padding:var(--s-05) var(--s-3)}}
.help-link{display:inline-flex;align-items:center;min-height:var(--h-button);font-size:var(--t-13);color:var(--fg-3);text-decoration:none;white-space:nowrap}
.help-link:hover{text-decoration:underline}
.cmdk-head,.sheet-head,.panel-head{display:flex;align-items:center;justify-content:space-between;gap:var(--s-3)}
.cmdk-head{border-bottom:var(--hairline) solid var(--line-1);padding-right:var(--s-2)}
.cmdk-head .cmdk-input{flex:1;max-width:none;border-bottom:0}
.sheet-head{margin:0 0 var(--s-3)}
.sheet-head h2,.panel-head .panel-title{margin:0}
.panel-head{margin:0 0 var(--s-3)}
.panel-head>code,.support-code>code{flex:1 1 auto;min-width:0;overflow-wrap:anywhere}
.panel-head>button,.terminal-command>button,.support-code>button{flex:0 0 auto;white-space:nowrap;overflow-wrap:normal}
.vactions button,.vactions .button,.filterbar button,.filterbar .button,.chips button,.chips .button{flex-shrink:0}
.dialog-close,.panel-close{flex:none;min-height:var(--h-button);padding:0 var(--s-3);font-size:var(--t-13)}
h1,h2,h3,h4,h5,h6,h1 a,h2 a,h3 a,h4 a,.band-head a,.card-head a,.page-head a,.page-title a,.count,.cnt,.num,.num a,td.num a,.stat .n,a.stat .n,a.stat:hover .n,[data-count],[data-zero-count],.group-row>a,table.rules td a,table.estate td a{text-decoration:none}
/* A rule's title is a name; Turn off under a rule is a control, so it keeps its line. */
table.rules td .muted>a{text-decoration:underline;text-underline-offset:3px}
${CASE_CSS}
/* The dock's cascade, last on purpose: the generic nav, tab and sidebar rules above must not win over the dock. */
@media (min-width:861px){
.rail-dock{scroll-padding-block:var(--s-2)}
.rail-dock>.sidebar{scroll-padding-block:var(--s-2) calc(2*var(--s-10))}
/* On a short screen the menu closes up, and scrolls under Warden's own state, so an attack always shows. */
.rail-dock .sidebar-foot{position:sticky;bottom:0;z-index:2}
.rail-dock .nav .rail-item>a{padding-inline-start:var(--s-10);height:var(--h-bar)}
.rail-dock .rail-item>.wd-icon{z-index:1;pointer-events:none}
.rail-context a,.rail-dock .nav a,.sidebar .nav a{scroll-margin-block:var(--s-2)}
}
@media (min-width:861px) and (max-height:820px){.rail-dock .nav .rail-item>a{height:var(--h-nav)}.rail-dock .nav-rule{margin-block:var(--s-1)}}
@media (max-width:860px){
.rail-dock .nav-group-label{display:none}
.rail-dock .rail-shortcuts{display:none}
.rail-context:has(.section-tabs){display:flex;flex-wrap:wrap;align-items:center;overflow:visible}
.rail-context>.section-tabs{display:flex;flex-direction:row;flex-wrap:wrap;overflow:visible;gap:var(--s-1);padding:0;margin:0;border:0}
.rail-context>.section-tabs a{min-height:var(--h-nav);padding-inline:var(--s-1)}
.rail-context>.section-tabs a[aria-current]{background:transparent;text-decoration:underline;text-underline-offset:var(--s-1)}
}
/* The page title keeps its distance from what it heads. */
main>h1:has(+.card),main>h1:has(+table),main>h1:has(+section){margin-bottom:var(--s-4)}
/* A page of text and forms alone keeps a reading width, on the left edge every page shares. A page with a table, a list
   or a grid of cards takes the whole width. */
main.body:not(.flush,:has(table,svg,div.list,.dash,.kpis,.grid,.cards,.filterbar,[data-live-root],.install-section,.settings-sections,.settings-index,.response,.plan,.case-plan,.panel))>*{max-width:var(--w-text)}
/* A table cell that holds a sentence is never squeezed to one word a line. */
@media (min-width:641px){.vlong td[data-label="What"]{min-width:140px;overflow-wrap:break-word}}
/* The time left to sign and the plan's state are one line: a margin under the first alone set them on two baselines. */
.case-plan-act>.plan-review{margin:0}
@media (min-width:900px){
.case-plan-act>.plan-review{max-width:calc(100% - 20ch)}
.case-plan-act .plan-review>.case-decision{flex:1 1 0;min-width:28ch}
}
.band-grid dd+dt{margin-top:var(--s-3)}
.band-grid .segs-n{margin-left:0}
[data-left]{white-space:nowrap}
.rail-state[open]~.rail-scan{padding-inline-start:0}
.viewer-plan{display:inline-flex;flex-wrap:wrap;align-items:center;gap:var(--s-1) var(--s-2);font-size:var(--t-13)}
.error-back{display:flex;flex-wrap:wrap;gap:var(--s-2)}
/* The connection strip (client.ts): under the header while answers have stopped, in place of the status words. */
.connection-strip{max-width:none;margin:0;padding:var(--s-2) var(--s-6);border-bottom:var(--hairline) solid var(--line-1);border-left:3px solid var(--tone-partly);background:var(--bg-2);color:var(--fg-1);font-size:var(--t-13);line-height:var(--lh-row);font-variant-numeric:tabular-nums}
.connection-strip[hidden]{display:none}
.connection-strip a{color:inherit;font-weight:var(--w-semibold)}
.livehead.stale .beat{background:transparent;border:var(--hairline) dashed var(--line-3)}
[data-disconnected] :is(.rail-badge>*,.head-health,.livehead .sep){display:none}
[data-disconnected] .rail-badge::after{content:"Not connected";padding-inline:var(--s-1);font-weight:var(--w-semibold);color:var(--fg-2)}
/* One step of signing in: a card in the middle of the window, under the logo. */
body>main.signin-page{display:flex;flex-direction:column;align-items:center;justify-content:center;gap:var(--s-5);min-height:100vh;padding-block:var(--s-6)}
.signin-page .sidebar-brand{height:auto;padding:0}
.signin-card{box-sizing:border-box;width:100%;max-width:440px;margin:0}
.signin-card h1{margin-bottom:var(--s-3)}
.signin-card .button-row{margin:var(--s-5) 0 0}
/* A phone needs 44px under a finger, and the header there holds the page's name and controls, not a ticker. */
@media (max-width:720px){
:root{--h-button:44px;--h-control:44px;--h-input:44px;--h-group:44px}
button.finding-preview{min-height:44px}
/* A heading nobody taps stays short, and the four severities share a line: the first critical row is on the first screen. */
.list div.rule{min-height:var(--h-row)}
.findings-chips{column-gap:var(--s-1)}
.findings-chips .chip{padding-inline:var(--s-15)}
.sidebar .nav a,.signout,.signout button,.head-right a,.quiet-link,.button-row>a,.defend-access>a,.vactions>a,section.card>a,:is(.footprint-card,.settings-sections) p.more>a{min-height:44px}
.pagehead .livehead{display:none}
.connection-strip{padding-inline:var(--s-4)}
.sidebar .sidebar-foot .rail-line{width:44px;min-height:44px}
.sidebar-foot:has(>.rail-state){grid-template-columns:minmax(0,1fr) 44px}
.sidebar:has(.rail-state[open]) .sidebar-brand{align-self:start;min-height:44px}
/* In an attack two states stand side by side, so the page starts no lower; the second one breaks its line to fit. */
.rail-badge:has(.health-under-attack:not([hidden])){flex-flow:row wrap;align-items:center;gap:var(--s-05) var(--s-2)}
.rail-badge .health-under-attack{flex:none}
.rail-badge .health-under-attack:not([hidden])~.pill{flex:1 1 0;min-width:min-content}
}
@media (max-width:499px){
.sidebar:has(.health-under-attack:not([hidden]))>.sidebar-brand{grid-column:1}
.sidebar:has(.health-under-attack:not([hidden]))>.sidebar-foot{grid-column:2/-1}
}
@media print{
.rail-dock{display:none!important}
.rail-context{display:none!important}
}`;

// The tab icon: the kit's favicon (brand/kit/favicon.svg), URL-encoded into a data: URI so no file is served for it.
// Its own style block follows the browser theme. Both CSPs allow img-src data:.
export const FAVICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><style>.f{fill:#0E1320}.g{fill:#8CC8F5}@media (prefers-color-scheme:dark){.f{fill:#ECE8DF}.g{fill:#0E1320}}</style><path class="f" d="M2.335 44A32 32 0 1 1 61.665 44Z M4.287 48A32 32 0 0 0 59.713 48Z"/><path class="g" d="M20 44L20 20L24 20L24 16L40 16L40 20L44 20L44 44Z"/></svg>';
export const FAVICON_LINK = `<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,${encodeURIComponent(FAVICON_SVG)}">`;
