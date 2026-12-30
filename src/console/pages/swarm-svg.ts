import { DECOY, WITH_DECOY } from "../../model/decoy-words.js";
import { escHtml } from "../../render/dashboard.js";
import { type Actor, type Case, quarantineShown, SWARM_LINK_EDGES, type SwarmView } from "../model/cases.js";
import { CASE_PAGE_WORDS as W } from "../words/case-response.js";
import { CONTAINED_STATES } from "./case-words.js";

// the swarm's lineage tree as inline SVG, drawn on the server. It is quarantined in ‹›, cut, and
// escaped before it becomes the text of a <text> or <title> element; it never becomes an attribute, an id, a class or a
// URL.

const NODE_W = 172;
const NODE_H = 40;
const GAP = 10;
const ROW_H = 84;
const GUTTER = 120;
const TOP = 16;
const MAX_PER_ROW = 8;
const LABEL_CHARS = 18;
const MIN_W = 640;

const KIND_WORDS: Readonly<Record<Actor["kind"], string>> = Object.freeze({
  principal: "principal",
  session: "session",
  access_key: "access key",
  source_ip: "network",
  asn: "network owner",
  user_agent: "tool",
  workload: "workload",
});

/**
 * The node's kind in the words AWS users know ("user", "access key", "EC2 instance"): the model's own `what`, without
 * the "IAM " prefix, cut to fit; the closed kind word when there is none.
 */
function kindWords(a: Actor): string {
  const w = a.what.replace(/^IAM /, "").trim();
  if (w === "") return KIND_WORDS[a.kind];
  return w.length > 16 ? `${w.slice(0, 15)}…` : w;
}

const EDGE_WORDS: Readonly<Record<SwarmView["edges"][number]["how"], string>> = Object.freeze({
  created: "created",
  // The model keeps AWS's distinction (a key is minted, a user created); a reader sees one plain word for both.
  minted: "created",
  assumed: "assumed",
  launched: "launched",
  passed_role: "passed a role",
  coordinated: "acts alike",
  same_tooling: "same tooling",
  lockstep: "lockstep",
  overlapping_sessions: "overlapping sessions",
  same_origin_asn: "same network owner",
});
const LINK_EDGES: ReadonlySet<string> = new Set(SWARM_LINK_EDGES);
const LINKED_BAND_WORDS = W.linked_band;
/** The characters a cut name keeps at its end: an access key's last four tell two keys apart. */
const TAIL = 4;

const STATE_CLASSES: ReadonlySet<string> = new Set(["active", "quiet", "held", "isolated", "disabled", "contained"]);

/** The anchor an actor's row on the case page carries: from the validated id, never from its value. */
export function actorAnchor(actorId: string): string {
  return `actor-${actorId.replace(/^a\//, "").replace(/[^A-Za-z0-9_-]/g, "")}`;
}

/**
 * An estate name for a label: quarantined, cut in the middle to fit a node, escaped. The cut keeps the last four
 * characters, so two keys that share a prefix ("AKIAEXAMPLESWARM0002", "…0003") never look the same.
 */
export function label(raw: string, max = LABEL_CHARS): string {
  const q = quarantineShown(raw);
  // quarantineShown fences with ‹›; cut inside the fence so the fence always closes.
  const inner = [...q.replace(/^‹/, "").replace(/›$/, "")];
  const cut =
    inner.length > max ? `${inner.slice(0, max - 1 - TAIL).join("")}…${inner.slice(-TAIL).join("")}` : inner.join("");
  return escHtml(`‹${cut}›`);
}

function waveName(gen: number, origin: Actor | undefined): string {
  if (gen === 0) return origin?.kind === "access_key" ? W.wave_origin_key : W.wave_origin;
  if (gen === 1) return W.wave_1;
  // Every later row was made by the row above it, so each says the same: the gutter reads as one legend.
  return W.wave_2;
}

/** The state word a node carries: a contained one with its check, so it reads at full contrast without its colour. */
function markWords(state: string): string {
  if (CONTAINED_STATES.has(state)) return "✓ contained";
  return state === "active" ? "active" : state;
}

interface Placed {
  readonly id: string;
  readonly gen: number;
  readonly x: number;
  readonly y: number;
  readonly state: string;
  readonly actor: Actor | undefined;
  // " ln-linked" for an actor drawn apart in the linked band, else "".
  readonly cls: string;
}

/** The rows of the tree: each generation's nodes, children ordered under their parents so edges cross least. */
function rows(swarm: SwarmView, parentOf: ReadonlyMap<string, string>): string[][] {
  const byGen = new Map<number, SwarmView["nodes"]>();
  for (const n of swarm.nodes) byGen.set(n.generation, [...(byGen.get(n.generation) ?? []), n]);
  const gens = [...byGen.keys()].sort((a, b) => a - b);
  const out: string[][] = [];
  let prev: string[] = [];
  for (const g of gens) {
    const order = new Map(prev.map((id, i) => [id, i]));
    const here = [...(byGen.get(g) ?? [])].sort((a, b) => {
      const pa = order.get(parentOf.get(a.actor_id) ?? "") ?? Number.MAX_SAFE_INTEGER;
      const pb = order.get(parentOf.get(b.actor_id) ?? "") ?? Number.MAX_SAFE_INTEGER;
      return pa - pb || a.appeared_at.localeCompare(b.appeared_at) || a.actor_id.localeCompare(b.actor_id);
    });
    const ids = here.map((n) => n.actor_id);
    out.push(ids);
    prev = ids;
  }
  return out;
}

/** The characters of 13 px type a node's top line holds, kind word and state mark together, with a visible gap. */
const NODE_CHARS = 19;

/** The kind word cut to share the top line with the mark: whole words dropped first ("Lambda function" → "Lambda"). */
function fitKind(kind: string, mark: string): string {
  const room = NODE_CHARS - [...mark].length - 1;
  let k = kind;
  while ([...k].length > room && k.includes(" ")) k = k.slice(0, k.lastIndexOf(" "));
  return [...k].length > room ? `${[...k].slice(0, room - 1).join("")}…` : k;
}

function nodeSvg(p: Placed, extra: string): string {
  const a = p.actor;
  const state = STATE_CLASSES.has(p.state) ? p.state : "active";
  const held = CONTAINED_STATES.has(state);
  const mark = markWords(state);
  const kind = fitKind(a === undefined ? "actor" : kindWords(a), mark);
  const value = a === undefined ? "" : a.value.estate;
  const title = `${a?.what ?? kind} ${quarantineShown(value)}: ${held ? "contained" : mark}`;
  const workload = a?.kind === "workload" ? " ln-workload" : "";
  return `<a href="#${actorAnchor(p.id)}" class="ln-node ln-${state}${held ? " ln-held" : ""}${workload}${extra}" data-k="${escHtml(p.id)}" data-s="${state}"><title>${escHtml(title)}</title><rect x="${r(p.x)}" y="${r(p.y)}" width="${NODE_W}" height="${NODE_H}" rx="2"/><text class="ln-kind" x="${r(p.x + 8)}" y="${r(p.y + 15)}">${escHtml(kind)}<tspan class="ln-mark" x="${r(p.x + NODE_W - 8)}" text-anchor="end">${escHtml(mark)}</tspan></text><text class="ln-value" x="${r(p.x + 8)}" y="${r(p.y + 31)}">${label(value === WITH_DECOY ? DECOY : value)}</text></a>`;
}

interface Tree {
  readonly swarm: SwarmView;
  readonly actors: ReadonlyMap<string, Actor>;
  readonly lineageNodes: SwarmView["nodes"];
  readonly nodeState: ReadonlyMap<string, SwarmView["nodes"][number]>;
  readonly parentOf: ReadonlyMap<string, string>;
  readonly layout: string[][];
  readonly linkedIds: string[];
}

function treeOf(c: Case): Tree | null {
  const swarm = c.swarm;
  if (swarm === null || swarm.nodes.length === 0) return null;
  const actors = new Map(c.actors.map((a) => [a.actor_id, a]));
  const isLinked = (id: string) => actors.get(id)?.entry === "linked";
  // The tree is the lineage alone: a node whose actor is linked goes to the band below, whatever the swarm
  // handed in as its generation.
  const lineageNodes = swarm.nodes.filter((n) => actors.has(n.actor_id) && !isLinked(n.actor_id));
  if (lineageNodes.length === 0) return null;
  const lineage: SwarmView = { ...swarm, nodes: lineageNodes };
  const nodeState = new Map(swarm.nodes.map((n) => [n.actor_id, n]));
  const parentOf = new Map<string, string>();
  for (const e of swarm.edges) if (!LINK_EDGES.has(e.how) && !parentOf.has(e.to)) parentOf.set(e.to, e.from);
  for (const n of lineageNodes) {
    const p = actors.get(n.actor_id)?.parent;
    if (p !== null && p !== undefined && !parentOf.has(n.actor_id)) parentOf.set(n.actor_id, p);
  }
  const layout = rows(lineage, parentOf);
  const linkedIds = [
    ...new Set([
      ...c.actors.filter((a) => a.entry === "linked" && a.role_in_case !== "infrastructure").map((a) => a.actor_id),
      ...swarm.nodes.filter((n) => isLinked(n.actor_id)).map((n) => n.actor_id),
    ]),
  ].sort();
  return { swarm, actors, lineageNodes, nodeState, parentOf, layout, linkedIds };
}

export function drawnLineage(c: Case) {
  const tree = treeOf(c);
  return { waves: tree?.layout.length ?? 0, count: tree?.lineageNodes.length ?? 0 };
}

export function swarmSvg(c: Case): string {
  const tree = treeOf(c);
  if (tree === null) return "";
  const { swarm, actors, lineageNodes, nodeState, layout, linkedIds } = tree;
  const widest = Math.min(MAX_PER_ROW, Math.max(1, linkedIds.length, ...layout.map((row) => row.length)));
  const width = Math.max(MIN_W, GUTTER + widest * (NODE_W + GAP) + GAP);
  const lane = width - GUTTER;
  const placed = new Map<string, Placed>();
  const more: { n: number; y: number }[] = [];
  const placeRow = (ids: readonly string[], y: number, gen: (id: string) => number, cls: string) => {
    const shown = ids.length > MAX_PER_ROW ? ids.slice(0, MAX_PER_ROW - 1) : ids;
    const slots = shown.length + (shown.length < ids.length ? 1 : 0);
    const step = lane / slots;
    shown.forEach((id, i) => {
      const x = GUTTER + step * i + (step - NODE_W) / 2;
      const state = nodeState.get(id)?.state ?? actors.get(id)?.state ?? "active";
      placed.set(id, { id, gen: gen(id), x, y, state, actor: actors.get(id), cls });
    });
    if (shown.length < ids.length) more.push({ n: ids.length - shown.length, y });
  };
  layout.forEach((ids, row) => {
    placeRow(ids, TOP + row * ROW_H, (id) => nodeState.get(id)?.generation ?? row, "");
  });

  const generations = layout.length;
  const treeBottom = TOP + generations * ROW_H + (swarm.still_growing ? 34 : 0);
  const bandTop = treeBottom + 20;
  if (linkedIds.length > 0) placeRow(linkedIds, bandTop + 28, () => -1, " ln-linked");
  const height = linkedIds.length === 0 ? treeBottom : bandTop + 28 + ROW_H - 20;

  const gutter = layout
    .map((ids, row) => {
      const held = ids.filter((id) => CONTAINED_STATES.has(nodeState.get(id)?.state ?? "")).length;
      const gen = nodeState.get(ids[0] ?? "")?.generation ?? row;
      const y = TOP + row * ROW_H + 16;
      const name = waveName(gen, actors.get(ids[0] ?? ""));
      const workloads = ids.filter((id) => actors.get(id)?.kind === "workload").length;
      // One fact a line, so the gutter never runs under the row's first node.
      const lines = [
        `${ids.length} ${ids.length === 1 ? "thing" : "things"}`,
        held === 0 ? "" : held === ids.length ? "all contained" : `${held} contained`,
        workloads === 0 ? "" : `${workloads} ${workloads === 1 ? "workload" : "workloads"}`,
      ].filter((l) => l !== "");
      const facts = lines
        .map(
          (l, i) =>
            `<text class="ln-count${i === 1 && held === ids.length ? " ln-count-held" : ""}" x="0" y="${y + 15 + i * 14}">${escHtml(l)}</text>`,
        )
        .join("");
      return `<text class="ln-gen" x="0" y="${y}">${escHtml(name)}</text>${facts}`;
    })
    .join("");

  const showLabel = swarm.edges.length <= 24;
  const edges = swarm.edges
    .map((e) => {
      const a = placed.get(e.from);
      const b = placed.get(e.to);
      if (a === undefined || b === undefined) return "";
      const linking = LINK_EDGES.has(e.how) || a.cls !== "" || b.cls !== "";
      const x1 = a.x + NODE_W / 2;
      const y1 = a.y + NODE_H;
      const x2 = b.x + NODE_W / 2;
      const y2 = b.y;
      const mid = (y1 + y2) / 2;
      // The curve's own midpoint (t = 0.5 of this cubic), so the word sits on the edge it names, haloed by the card.
      const held = CONTAINED_STATES.has(b.state) ? " ln-edge-held" : "";
      const how = EDGE_WORDS[e.how];
      return `<g class="ln-edge ln-edge-${e.how}${linking ? " ln-edge-linked" : held}"><title>${escHtml(how)}</title><path d="M${r(x1)} ${r(y1)} C${r(x1)} ${r(mid)} ${r(x2)} ${r(mid)} ${r(x2)} ${r(y2)}"/>${
        showLabel
          ? `<text class="ln-how" x="${r((x1 + x2) / 2)}" y="${r(mid + 4)}" text-anchor="middle">${escHtml(how)}</text>`
          : ""
      }</g>`;
    })
    .join("");

  const nodes = [...placed.values()]
    .map((p) => nodeSvg(p, p.gen === 0 && p.cls === "" ? " ln-origin" : p.cls))
    .join("");

  const overflow = more
    .map(
      (m) =>
        `<text class="ln-more" x="${r(width - GAP)}" y="${r(m.y + NODE_H / 2 + 4)}" text-anchor="end">+${m.n} more in the table</text>`,
    )
    .join("");

  const growY = TOP + generations * ROW_H + 34;
  const growing = swarm.still_growing
    ? `<g class="ln-growing"><line x1="${GUTTER}" y1="${growY - 22}" x2="${width - GAP}" y2="${growY - 22}"/><text x="${GUTTER}" y="${growY - 6}">Still growing: new ones are appearing</text></g>`
    : "";

  const band =
    linkedIds.length === 0
      ? ""
      : `<g class="ln-linked-band"><line x1="0" y1="${bandTop}" x2="${r(width - GAP)}" y2="${bandTop}"/><text class="ln-gen" x="0" y="${bandTop + 16}">${escHtml(LINKED_BAND_WORDS)}</text></g>`;

  const held = lineageNodes.filter((n) => CONTAINED_STATES.has(n.state)).length;
  const linkedWords = linkedIds.length === 0 ? "" : ` ${linkedIds.length} more linked by behavior, drawn apart.`;
  const summary = `How it spread: ${lineageNodes.length} things over ${generations} ${generations === 1 ? "wave" : "waves"}, ${held} contained${swarm.still_growing ? ", still growing" : ""}.${linkedWords}`;
  return `<svg class="lineage" viewBox="0 0 ${r(width)} ${r(height)}" width="${r(width)}" role="img" aria-labelledby="lineage-title" preserveAspectRatio="xMidYMin meet" xmlns="http://www.w3.org/2000/svg"><title id="lineage-title">${escHtml(summary)}</title>${gutter}${band}${edges}${nodes}${overflow}${growing}</svg>`;
}

/**
 * The same tree as an indented list for a narrow screen. Every node is listed and nothing cut, so a phone reads the
 * whole lineage; names are quarantined and escaped as in the drawing.
 */
export function lineageList(c: Case): string {
  const tree = treeOf(c);
  if (tree === null) return "";
  const { actors, nodeState, parentOf, layout, linkedIds } = tree;
  const item = (id: string): string => {
    const a = actors.get(id);
    const n = nodeState.get(id);
    const raw = n?.state ?? a?.state ?? "active";
    const state = STATE_CLASSES.has(raw) ? raw : "active";
    const held = CONTAINED_STATES.has(state);
    const kind = a === undefined ? "actor" : kindWords(a);
    const parent = parentOf.get(id);
    const from = parent === undefined ? undefined : actors.get(parent);
    const by =
      from === undefined
        ? ""
        : `<span class="ll-from">${escHtml(W.created_by)} ${escHtml(quarantineShown(from.value.estate))}</span>`;
    return `<li class="ll-item ll-${state}${held ? " ll-held" : ""}"><a href="#${actorAnchor(id)}"><span class="ll-kind">${escHtml(kind)}</span><span class="ll-mark">${escHtml(markWords(state))}</span><span class="ll-name">${escHtml(quarantineShown(a?.value.estate ?? ""))}</span></a>${by}</li>`;
  };
  const wave = (name: string, ids: readonly string[], depth: number, cls = ""): string => {
    const held = ids.filter((id) =>
      CONTAINED_STATES.has(nodeState.get(id)?.state ?? actors.get(id)?.state ?? ""),
    ).length;
    const count = `${ids.length} ${ids.length === 1 ? "thing" : "things"}${held > 0 ? `, ${held} contained` : ""}`;
    return `<li class="ll-wave ll-d${Math.min(depth, 4)}${cls}"><p class="ll-head"><span class="ll-gen">${escHtml(name)}</span> <span class="count">${escHtml(count)}</span></p><ul class="ll-items">${ids.map(item).join("")}</ul></li>`;
  };
  const waves = layout
    .map((ids, row) => {
      const gen = nodeState.get(ids[0] ?? "")?.generation ?? row;
      return wave(waveName(gen, actors.get(ids[0] ?? "")), ids, row);
    })
    .join("");
  const linked = linkedIds.length === 0 ? "" : wave(LINKED_BAND_WORDS, linkedIds, 0, " ll-linked");
  return `<ol class="lineage-list" aria-label="${escHtml(W.list_label)}">${waves}${linked}</ol>`;
}

function r(n: number): string {
  return String(Math.round(n * 10) / 10);
}
