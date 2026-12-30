import { escHtml } from "../../../render/html-escape.js";

// A form the console could not save goes back as the person left it: every field they could fill holds what they posted,
// and the reason stands under the field it is about. A secret is the one value that never comes back.

export const tagName = (tag: string): string => / name="([^"]*)"/.exec(tag)?.[1] ?? "";
export const tagValue = (tag: string): string => / value="([^"]*)"/.exec(tag)?.[1] ?? "";

/** A date field takes a time to the minute, so an end that another page sent in full is cut to that. */
const minuteIn = (value: string): string => /\d{4}-\d\d-\d\dT\d\d:\d\d/.exec(value)?.[0] ?? "";

/** One drawn form with every posted value in its fields. `intent` replaces the form's own when it has to last longer. */
export function typedAgain(form: string, posted: URLSearchParams, intent?: string): string {
  const typed = (tag: string) => posted.getAll(tagName(tag)).map(escHtml);
  const mark = (tag: string, word: string, on: boolean) =>
    tag.replace(` ${word}`, "").replace(/>$/, on ? ` ${word}>` : ">");
  return form
    .replace(/<input [^>]*>/g, (tag) => {
      if (tagName(tag) === "intent" && intent !== undefined)
        return `<input type="hidden" name="intent" value="${escHtml(intent)}">`;
      if (/ type="(?:hidden|password)"/.test(tag) || tagName(tag) === "") return tag;
      if (/ type="(?:radio|checkbox)"/.test(tag)) return mark(tag, "checked", typed(tag).includes(tagValue(tag)));
      const value = typed(tag)[0] ?? "";
      const shown = tag.includes(' type="datetime-local"') ? minuteIn(value) : value;
      return tag.replace(/ value="[^"]*"/, "").replace(/>$/, () => ` value="${shown}">`);
    })
    .replace(/(<textarea [^>]*>)[^<]*/g, (_, tag: string) => tag + (typed(tag)[0] ?? ""))
    .replace(
      /(<select [^>]*>)([\s\S]*?)<\/select>/g,
      (_, tag: string, options: string) =>
        `${tag}${options.replace(/<option [^>]*>/g, (o) => mark(o, "selected", typed(tag).includes(tagValue(o))))}</select>`,
    );
}

/**
 * The reason a form was not saved, in the part that holds it: under the field called `field`, under the question when
 * that field is a choice, and first when it is about no one field. The field gets the focus, so a browser scrolls to it.
 */
export function withReason(part: string, id: string, field: string | null, words: string): string {
  const reason = `<p class="banner warn" id="${id}" role="alert">${escHtml(words)}</p>`;
  const after = (text: string, mark: string, from = 0) => {
    const at = text.indexOf(mark, from) + mark.length;
    return text.slice(0, at) + reason + text.slice(at);
  };
  const control = (part.match(/<(?:input|select) [^>]*>/g) ?? []).find(
    (tag) => tagName(tag) === field && !tag.includes(' type="hidden"'),
  );
  if (control === undefined) return part.includes("</summary>") ? after(part, "</summary>") : reason + part;
  const marked = control.replace(/>$/, ` aria-invalid="true" aria-describedby="${id}" autofocus>`);
  const text = part.replace(control, () => marked);
  if (control.includes(' type="radio"')) return after(text, "</legend>");
  if (control.includes(' type="checkbox"')) return after(text, "</label>", text.indexOf(marked));
  return control.startsWith("<select") ? after(text, "</select>", text.indexOf(marked)) : after(text, marked);
}
