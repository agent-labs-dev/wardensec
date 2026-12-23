import {
  base64Bytes,
  checkAdditionalPageFlag,
  checkCount,
  checkInteger,
  checkNumber,
  checkString,
  emptyMap,
  epochSeconds,
  type Infer,
  isoTime,
  type Shape,
  ShapeError,
  type StructShape,
  type TimestampFormat,
  wireName,
} from "./shape.js";
import { hasControlCharacter } from "./sigv4.js";

// The one XML reader awslite has: query answers (STS, IAM, SNS, EC2 and the rest) and REST-XML answers (S3) are both
// read with it. Text mixed with elements is refused. Bytes that are not UTF-8 are refused.

export class XmlError extends Error {
  override readonly name = "XmlError";
}

export interface XmlElement {
  readonly name: string;
  readonly children: readonly XmlElement[];
  // The decoded text of a leaf. Empty for an element with children.
  readonly text: string;
}

export interface XmlLimits {
  readonly maxDepth: number;
  readonly maxElements: number;
  readonly maxTextChars: number;
}

export const XML_LIMITS: XmlLimits = Object.freeze({ maxDepth: 16, maxElements: 200_000, maxTextChars: 8192 });

const NAME = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}(:[A-Za-z_][A-Za-z0-9_.-]{0,63})?/;
const PREDEFINED: Readonly<Record<string, string>> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };

function isXmlChar(cp: number): boolean {
  return (
    cp === 0x9 ||
    cp === 0xa ||
    cp === 0xd ||
    (cp >= 0x20 && cp <= 0xd7ff) ||
    (cp >= 0xe000 && cp <= 0xfffd) ||
    (cp >= 0x10000 && cp <= 0x10ffff)
  );
}

function decodeText(raw: string): string {
  if (raw.includes("<")) throw new XmlError("a raw < in text");
  if (hasControlCharacter(raw.replace(/[\t\n\r]/g, ""))) throw new XmlError("a control character XML forbids");
  return raw.replace(/&([^;]{0,16});|&/g, (whole: string, ref: string | undefined) => {
    if (ref === undefined || whole === "&") throw new XmlError("a bare & in text");
    const named = PREDEFINED[ref];
    if (named !== undefined && Object.hasOwn(PREDEFINED, ref)) return named;
    const m = /^#(?:x([0-9A-Fa-f]{1,6})|([0-9]{1,7}))$/.exec(ref);
    if (m === null) throw new XmlError("an entity that is not predefined");
    const cp = m[1] !== undefined ? Number.parseInt(m[1], 16) : Number(m[2]);
    if (!isXmlChar(cp)) throw new XmlError("a character reference to a character XML forbids");
    return String.fromCodePoint(cp);
  });
}

interface Building {
  name: string;
  children: XmlElement[];
  text: string;
}

export function parseXml(src: string, limits: XmlLimits = XML_LIMITS): XmlElement {
  let i = 0;
  // One XML declaration, only at the very start.
  const decl = /^<\?xml[\x20\t\r\n][^?<>]{0,200}\?>/.exec(src);
  if (decl !== null) i = decl[0].length;
  const skipSpace = (): void => {
    while (i < src.length && /[\x20\t\r\n]/.test(src[i] ?? "")) i++;
  };
  skipSpace();
  const stack: Building[] = [];
  let root: XmlElement | null = null;
  let elements = 0;
  while (i < src.length) {
    if (root !== null) {
      skipSpace();
      if (i < src.length) throw new XmlError("content after the root element");
      break;
    }
    const lt = src.indexOf("<", i);
    if (lt === -1) throw new XmlError("unclosed element");
    if (lt > i) {
      const top = stack[stack.length - 1];
      const raw = src.slice(i, lt);
      if (top === undefined) {
        if (raw.trim() !== "") throw new XmlError("text outside the root element");
      } else if (top.children.length > 0) {
        // Between child elements only white space may appear, and it is not kept, so a long pretty-printed listing
        // never counts against the text bound.
        if (raw.trim() !== "") throw new XmlError("text mixed with elements");
      } else {
        top.text += decodeText(raw);
        // White space alone (before a first child) is bounded by the response cap, not by the text bound.
        if (top.text.length > limits.maxTextChars && top.text.trim() !== "") {
          throw new XmlError("text longer than the bound");
        }
      }
      i = lt;
    }
    const next = src[i + 1];
    if (next === "!" || next === "?") throw new XmlError("a declaration, comment, CDATA or instruction");
    if (next === "/") {
      const m = NAME.exec(src.slice(i + 2, i + 2 + 130));
      const top = stack.pop();
      if (m === null || top === undefined || m[0] !== top.name) throw new XmlError("mismatched end tag");
      i += 2 + m[0].length;
      skipSpace();
      if (src[i] !== ">") throw new XmlError("malformed end tag");
      i++;
      if (top.children.length > 0 && top.text.trim() !== "") throw new XmlError("text mixed with elements");
      const done: XmlElement = {
        name: top.name,
        children: top.children,
        text: top.children.length > 0 ? "" : top.text,
      };
      const parent = stack[stack.length - 1];
      if (parent === undefined) root = done;
      else parent.children.push(done);
      continue;
    }
    // A start tag.
    const m = NAME.exec(src.slice(i + 1, i + 1 + 130));
    if (m === null) throw new XmlError("malformed start tag");
    const name = m[0];
    i += 1 + name.length;
    elements++;
    if (elements > limits.maxElements) throw new XmlError("more elements than the bound");
    if (stack.length + 1 > limits.maxDepth) throw new XmlError("nesting deeper than the bound");
    // Attributes are checked for form and dropped: nothing AWS says in one is read.
    for (;;) {
      const before = i;
      skipSpace();
      const c = src[i];
      if (c === ">" || (c === "/" && src[i + 1] === ">")) break;
      if (i === before) throw new XmlError("malformed attribute");
      const a = /^[A-Za-z_][A-Za-z0-9_.:-]{0,127}[\x20\t\r\n]*=[\x20\t\r\n]*("[^"<]{0,2048}"|'[^'<]{0,2048}')/.exec(
        src.slice(i, i + 2300),
      );
      if (a === null) throw new XmlError("malformed attribute");
      decodeText((a[1] ?? "").slice(1, -1));
      i += a[0].length;
    }
    const top = stack[stack.length - 1];
    if (src[i] === "/") {
      i += 2;
      const done: XmlElement = { name, children: [], text: "" };
      if (top === undefined) root = done;
      else top.children.push(done);
      continue;
    }
    i++;
    stack.push({ name, children: [], text: "" });
  }
  if (root === null || stack.length > 0) throw new XmlError("unclosed element");
  return root;
}

// An answer's bytes, decoded as UTF-8 with no repair, then parsed.
export function parseXmlBody(body: Uint8Array, limits: XmlLimits = XML_LIMITS): XmlElement {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    throw new XmlError("the body is not UTF-8");
  }
  return parseXml(text, limits);
}

// ---------------------------------------------------------------------------------------------------------------
//
// Reading a tree through a declared shape.

const XML_INTEGER = /^-?\d{1,16}$/;
const XML_NUMBER = /^-?\d{1,32}(\.\d{1,32})?([eE][+-]?\d{1,4})?$/;

// The single child of `el` with this name, or undefined. Named twice is refused.
export function childNamed(el: XmlElement, name: string, at: string): XmlElement | undefined {
  let found: XmlElement | undefined;
  for (const c of el.children) {
    if (c.name !== name) continue;
    if (found !== undefined) throw new ShapeError(`${at} appears more than once`);
    found = c;
  }
  return found;
}

function leaf(el: XmlElement, at: string): string {
  if (el.children.length > 0) throw new ShapeError(`${at} is not a single value`);
  return el.text;
}

function container(el: XmlElement, at: string): void {
  if (el.children.length === 0 && el.text.trim() !== "") throw new ShapeError(`${at} holds text, not elements`);
}

function readStruct(el: XmlElement, shape: StructShape, format: TimestampFormat, at: string): Record<string, unknown> {
  container(el, at);
  const out: Record<string, unknown> = {};
  for (const [key, field] of Object.entries(shape.fields)) {
    const name = wireName(key, field);
    const where = `${at}.${key}`;
    let value: unknown = null;
    if (field.shape.type === "list" && field.shape.flattened) {
      const members = el.children.filter((c) => c.name === name);
      if (members.length > 0) {
        checkCount(members.length, field.shape.maxItems, where);
        const member = field.shape.member;
        value = members.map((m, n) => readValue(m, member, format, `${where}[${n}]`));
      }
    } else {
      const one = childNamed(el, name, where);
      if (one !== undefined) value = readValue(one, field.shape, format, where);
    }
    if (value === null && field.required) throw new ShapeError(`${where} is missing`);
    out[key] = value;
  }
  return out;
}

function readValue(el: XmlElement, shape: Shape, format: TimestampFormat, at: string): unknown {
  switch (shape.type) {
    case "structure":
      return readStruct(el, shape, format, at);
    case "list": {
      container(el, at);
      checkCount(el.children.length, shape.maxItems, at);
      return el.children.map((c, n) => {
        if (c.name !== shape.xmlMember) throw new ShapeError(`${at} holds an element that is not a member`);
        return readValue(c, shape.member, format, `${at}[${n}]`);
      });
    }
    case "map": {
      container(el, at);
      checkCount(el.children.length, shape.maxEntries, at);
      const out = emptyMap<unknown>();
      for (const entry of el.children) {
        if (entry.name !== shape.xmlEntry) throw new ShapeError(`${at} holds an element that is not an entry`);
        container(entry, at);
        const k = childNamed(entry, shape.xmlKey, `${at} key`);
        const v = childNamed(entry, shape.xmlValue, `${at} value`);
        if (k === undefined || v === undefined) throw new ShapeError(`${at} holds an entry without a key or value`);
        if (entry.children.length !== 2) throw new ShapeError(`${at} holds an entry with more than a key and value`);
        const key = checkString(leaf(k, `${at} key`), { type: "string", pattern: null, maxLength: 1024 }, `${at} key`);
        if (Object.hasOwn(out, key)) throw new ShapeError(`${at} names one key twice`);
        out[key] = readValue(v, shape.value, format, `${at} value`);
      }
      return out;
    }
    case "string":
      return checkString(leaf(el, at), shape, at);
    case "integer": {
      const t = leaf(el, at);
      if (!XML_INTEGER.test(t)) throw new ShapeError(`${at} is not a whole number`);
      return checkInteger(Number(t), at);
    }
    case "number": {
      const t = leaf(el, at);
      if (!XML_NUMBER.test(t)) throw new ShapeError(`${at} is not a number`);
      return checkNumber(Number(t), at);
    }
    case "boolean": {
      const t = leaf(el, at);
      if (t !== "true" && t !== "false") throw new ShapeError(`${at} is not a boolean`);
      return t === "true";
    }
    case "timestamp": {
      const t = leaf(el, at);
      if ((shape.format ?? format) === "iso8601") return isoTime(t, at);
      if (!XML_NUMBER.test(t)) throw new ShapeError(`${at} is not a time`);
      return epochSeconds(Number(t), at);
    }
    case "blob":
      return base64Bytes(leaf(el, at), shape, at);
    case "document":
      throw new ShapeError(`${at} is a JSON document, which no XML answer carries`);
  }
}

// Reads `el` through a structure shape. Times are ISO 8601 unless a field names another form.
export function readXml<S extends StructShape>(
  el: XmlElement,
  shape: S,
  format: TimestampFormat = "iso8601",
): Infer<S> {
  const flag = childNamed(el, "IsTruncated", "IsTruncated");
  if (flag && !Object.hasOwn(shape.fields, "IsTruncated")) {
    const value = leaf(flag, "IsTruncated");
    checkAdditionalPageFlag(
      shape,
      value === "true" ? true : value === "false" ? false : null,
      (name) => childNamed(el, name, name)?.text,
    );
  }
  return readStruct(el, shape, format, el.name) as unknown as Infer<S>;
}

// ---------------------------------------------------------------------------------------------------------------
//
// REST-XML.

// A REST-XML answer: the root must be the one named, and its children are read through the shape.
export function readRestXml<S extends StructShape>(
  body: Uint8Array,
  rootName: string,
  shape: S,
  limits: XmlLimits = XML_LIMITS,
): Infer<S> {
  const root = parseXmlBody(body, limits);
  if (root.name !== rootName) throw new XmlError("the root element is not the one asked for");
  try {
    return readStruct(root, shape, "iso8601", root.name) as unknown as Infer<S>;
  } catch (e) {
    if (e instanceof ShapeError) throw new XmlError(e.message);
    throw e;
  }
}

// The code and request id of a REST-XML error (<Error><Code>..</Code><RequestId>..</RequestId></Error>), or nulls when
// the body is not that envelope. The message AWS sent is never read.
export function restXmlError(body: Uint8Array): { code: string | null; requestId: string | null } {
  try {
    const root = parseXmlBody(body);
    if (root.name !== "Error") return { code: null, requestId: null };
    const code = childNamed(root, "Code", "Code");
    const id = childNamed(root, "RequestId", "RequestId");
    return {
      code: code === undefined || code.children.length > 0 ? null : code.text,
      requestId: id === undefined || id.children.length > 0 ? null : id.text,
    };
  } catch {
    return { code: null, requestId: null };
  }
}
