/** The light and dark choice. Dark unless the reader picked light here; the OS setting is never read. */
export const THEME_KEY = "wd-theme";
export const THEME_GROUND = { dark: "#0A0E14", light: "#F5F6F8" } as const;

// Runs in <head>, before <body> and before the stylesheet link, so the first frame is already the chosen theme.
export const THEME_JS = `(function(d){var r=d.documentElement,K='${THEME_KEY}';if(r.hasAttribute('data-theme'))return;
var m=function(n){return d.querySelector('meta[name="'+n+'"]')},bar=m('theme-color'),scheme=m('color-scheme');
var read=function(){try{return localStorage.getItem(K)==='light'?'light':'dark'}catch(e){return r.getAttribute('data-theme')||'dark'}};
var show=function(t){if(r.getAttribute('data-theme')===t)return;r.setAttribute('data-theme-switch','');r.setAttribute('data-theme',t);if(bar)bar.setAttribute('content',t==='light'?'${THEME_GROUND.light}':'${THEME_GROUND.dark}');if(scheme)scheme.setAttribute('content',t);if(d.body)void d.body.offsetWidth;r.removeAttribute('data-theme-switch')};
show(read());
d.addEventListener('click',function(e){if(!(e.target instanceof Element)||!e.target.closest('[data-theme-toggle]'))return;
var t=r.getAttribute('data-theme')==='light'?'dark':'light';show(t);try{localStorage.setItem(K,t)}catch(e){}});
addEventListener('storage',function(e){if(e.key===K||e.key===null)show(read())});
addEventListener('pageshow',function(e){if(e.persisted)show(read())});
d.addEventListener('prerenderingchange',function(){show(read())})})(document);`;

export const THEME_COLOR_META = `<meta name="theme-color" content="${THEME_GROUND.dark}">`;
const NONCE_SHAPE = /^[A-Za-z0-9+/_=-]{1,64}$/;

/** `data-wd-theme` stays the FIRST attribute: the demo export defers every `<script nonce=`. */
export function themeHead(nonce: string): string {
  if (!NONCE_SHAPE.test(nonce)) throw new Error("not a nonce");
  return `${THEME_COLOR_META}<script data-wd-theme nonce="${nonce}">${THEME_JS}</script>`;
}

export const THEME_TOGGLE_HTML =
  '<button class="theme-toggle" type="button" data-theme-toggle>' +
  '<span class="to-light"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false"><circle cx="8" cy="8" r="3" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 1v1.5M8 13.5V15M1 8h1.5M13.5 8H15M3.05 3.05l1.06 1.06M11.89 11.89l1.06 1.06M3.05 12.95l1.06-1.06M11.89 4.11l1.06-1.06" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/></svg><span class="sr-only">Switch to light theme</span></span>' +
  '<span class="to-dark"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true" focusable="false"><path d="M13.5 9.6A5.8 5.8 0 0 1 6.4 2.5a5.8 5.8 0 1 0 7.1 7.1Z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/></svg><span class="sr-only">Switch to dark theme</span></span>' +
  "</button>";
