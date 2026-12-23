import { randomBytes } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { connect, isIP, type Socket } from "node:net";
import { z } from "zod";
import type { AuthorityTable } from "./contract.js";
import { encodeFrame, FrameReader } from "./ipc.js";

// The relay holds no credential and reads no environment. It takes one bounded authority id from the broker, looks
// it up in the signed table, resolves that name, refuses every special-use address, dials the address it validated
// with no second lookup, checks the actual peer, answers once and then only copies bytes: TLS runs end to end between
// the broker and AWS, so the relay never sees a request, a header or a signature.

type Authority = AuthorityTable["authorities"][number];

export type RelayRefusal = "frame" | "authority" | "resolve" | "address" | "dial" | "peer";

const REQUEST_BYTES = 1024;
const id = z.string().regex(/^[a-z][a-z0-9.-]{0,127}$/);
export const relayRequestSchema = z.strictObject({
  v: z.literal(1),
  authority: id,
  partition: z.enum(["aws", "aws-cn", "aws-us-gov"]),
  region: z
    .string()
    .regex(/^[a-z]{2}(?:-[a-z0-9]+)+-\d{1,2}$/)
    .nullable(),
});
export type RelayRequest = z.infer<typeof relayRequestSchema>;
const NONCE = /^[A-Za-z0-9_-]{22}$/;
const answerSchema = z.union([
  z.strictObject({ v: z.literal(1), open: z.literal(true), nonce: z.string().regex(NONCE) }),
  z.strictObject({
    v: z.literal(1),
    open: z.literal(false),
    reason: z.enum(["frame", "authority", "resolve", "address", "dial", "peer"]),
  }),
]);

function ipv4Bytes(address: string): number[] | null {
  const parts = address.split(".");
  if (parts.length !== 4 || parts.some((part) => !/^(0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) return null;
  return parts.map(Number);
}

function ipv6Bytes(address: string): number[] | null {
  if (isIP(address) !== 6 || address.includes("%")) return null;
  let text = address.toLowerCase();
  const tail = /:(\d+\.\d+\.\d+\.\d+)$/.exec(text);
  let embedded: number[] = [];
  if (tail?.[1]) {
    const v4 = ipv4Bytes(tail[1]);
    if (!v4) return null;
    embedded = v4;
    text = `${text.slice(0, -tail[1].length)}0:0`;
  }
  const [head = "", rest] = text.split("::");
  const groups = (part: string) => (part === "" ? [] : part.split(":"));
  const left = groups(head);
  const right = rest === undefined ? [] : groups(rest);
  const fill = 8 - left.length - right.length;
  if (rest === undefined ? left.length !== 8 : fill < 1) return null;
  const words = [...left, ...Array<string>(rest === undefined ? 0 : fill).fill("0"), ...right];
  const bytes = words.flatMap((word) => {
    const value = Number.parseInt(word, 16);
    return [value >> 8, value & 0xff];
  });
  if (embedded.length === 4) bytes.splice(12, 4, ...embedded);
  return bytes;
}

const v4Special: readonly [number[], number][] = [
  [[0, 0, 0, 0], 8],
  [[10, 0, 0, 0], 8],
  [[100, 64, 0, 0], 10],
  [[127, 0, 0, 0], 8],
  [[169, 254, 0, 0], 16],
  [[172, 16, 0, 0], 12],
  [[192, 0, 0, 0], 24],
  [[192, 0, 2, 0], 24],
  [[192, 31, 196, 0], 24],
  [[192, 52, 193, 0], 24],
  [[192, 88, 99, 0], 24],
  [[192, 168, 0, 0], 16],
  [[192, 175, 48, 0], 24],
  [[198, 18, 0, 0], 15],
  [[198, 51, 100, 0], 24],
  [[203, 0, 113, 0], 24],
  [[224, 0, 0, 0], 4],
  [[240, 0, 0, 0], 4],
];
function block(text: string): [number[], number] {
  const [address = "", bits = ""] = text.split("/");
  const bytes = ipv6Bytes(address);
  if (!bytes || !/^\d{1,3}$/.test(bits)) throw new Error(`bad IPv6 block ${text}`);
  return [bytes, Number(bits)];
}

// IPv6 is an allowlist: only the global unicast blocks IANA has allocated to the regional registries (its IPv6
// global unicast address assignments registry). Space IANA holds in reserve inside 2000::/3 (3000::/4, 2d00::/8 and the
// rest), the returned 6bone block 3ffe::/16, SRv6 SIDs (5f00::/16), NAT64, ULA, link-local and multicast are refused
// without being named. 2001::/23 (Teredo, benchmarking, AMT, AS112, ORCHID, ORCHIDv2, DRIP) and 6to4 (2002::/16) are
// not in the list. Inside the allocated blocks the documentation and AS112 blocks are refused, and so is any address
// whose interface identifier carries an IPv4 address (ISATAP).
const v6Allocated: readonly [number[], number][] = [
  "2001:200::/23",
  "2001:400::/23",
  "2001:600::/23",
  "2001:800::/22",
  "2001:c00::/23",
  "2001:e00::/23",
  "2001:1200::/23",
  "2001:1400::/22",
  "2001:1800::/23",
  "2001:1a00::/23",
  "2001:1c00::/22",
  "2001:2000::/19",
  "2001:4000::/23",
  "2001:4200::/23",
  "2001:4400::/23",
  "2001:4600::/23",
  "2001:4800::/23",
  "2001:4a00::/23",
  "2001:4c00::/23",
  "2001:5000::/20",
  "2001:8000::/19",
  "2001:a000::/20",
  "2001:b000::/20",
  "2003::/18",
  "2400::/12",
  "2410::/12",
  "2600::/12",
  "2610::/23",
  "2620::/23",
  "2630::/12",
  "2800::/12",
  "2a00::/12",
  "2a10::/12",
  "2c00::/12",
].map(block);
const v6Special: readonly [number[], number][] = ["2001:db8::/32", "2620:4f:8000::/48"].map(block);

function within(bytes: readonly number[], [prefix, bits]: readonly [number[], number]): boolean {
  for (let bit = 0; bit < bits; bit++) {
    const index = bit >> 3;
    const mask = 0x80 >> (bit & 7);
    if (((bytes[index] ?? 0) & mask) !== ((prefix[index] ?? 0) & mask)) return false;
  }
  return true;
}

// An ISATAP interface identifier (::0:5efe:a.b.c.d or ::200:5efe:a.b.c.d) carries an IPv4 address in any prefix.
function isatap(bytes: readonly number[]): boolean {
  return (bytes[8] === 0x00 || bytes[8] === 0x02) && bytes[9] === 0x00 && bytes[10] === 0x5e && bytes[11] === 0xfe;
}

// True only for a well-formed global unicast address. Malformed text, zone ids, loopback, private, link-local (the
// metadata address 169.254.169.254 among them), shared, documentation, multicast and reserved ranges are all false.
export function publicAddress(address: string): boolean {
  const v4 = ipv4Bytes(address);
  if (v4) return !v4Special.some((range) => within(v4, range));
  const v6 = ipv6Bytes(address);
  if (!v6) return false;
  return v6Allocated.some((range) => within(v6, range)) && !v6Special.some((range) => within(v6, range)) && !isatap(v6);
}

export interface ResolvedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

// Both ports take the connection's signal: when the broker's channel closes or times out, a pending lookup's
// continuation and a pending TCP connect are dropped, never completed into an unused upstream socket.
export interface RelayPorts {
  readonly table: AuthorityTable;
  resolve(name: string, signal: AbortSignal): Promise<readonly ResolvedAddress[]>;
  dial(target: ResolvedAddress, signal: AbortSignal): Promise<Socket>;
  admit(address: string): boolean;
  readonly idleMs: number;
  readonly maxBytes: number;
}

// One lookup-and-connect at a time per relay: a connection's resolution and dial, through their cancellation and the
// close of any socket they opened, end before the next connection's begin. Keyed by the ports a relay serves with.
const flights = new WeakMap<RelayPorts, Promise<void>>();

function claimFlight(ports: RelayPorts): { readonly ready: Promise<void>; readonly done: () => void } {
  const previous = flights.get(ports) ?? Promise.resolve();
  let done: () => void = () => undefined;
  const mine = new Promise<void>((resolve) => {
    done = resolve;
  });
  const chained = previous.then(() => mine);
  flights.set(ports, chained);
  return { ready: previous, done };
}

function socketClosed(socket: Socket): Promise<void> {
  if (socket.closed) return Promise.resolve();
  return new Promise((resolve) => {
    socket.once("close", () => resolve());
    socket.destroy();
  });
}

function canonicalAddress(address: string): string {
  const v6 = ipv6Bytes(address);
  if (!v6) return address;
  return Array.from({ length: 8 }, (_, word) => (((v6[word * 2] ?? 0) << 8) | (v6[word * 2 + 1] ?? 0)).toString(16))
    .join(":")
    .toLowerCase();
}

export function lookupAuthority(table: AuthorityTable, request: RelayRequest): Authority | undefined {
  return table.authorities.find(
    (row) => row.id === request.authority && row.partition === request.partition && row.region === request.region,
  );
}

export interface RelayEvent {
  readonly authority: string | null;
  readonly outcome: "open" | RelayRefusal;
}

// One broker connection, one admission: at most one upstream socket, opened only for a signed table row. Until the
// answer is written, every byte after the request frame is refused and the pending lookup or dial is abandoned.
// The open answer carries a fresh nonce, and nothing is forwarded until the broker echoes it in one acknowledgment
// frame: bytes written before the answer was read cannot carry it, so they are refused wherever they arrive. After
// that, each chunk is counted before it is written, so a chunk that crosses the bound never reaches the peer.
export function serveRelay(client: Socket, ports: RelayPorts, record: (event: RelayEvent) => void = () => undefined) {
  const reader = new FrameReader(REQUEST_BYTES);
  const abandon = new AbortController();
  let state: "request" | "opening" | "answered" | "open" | "closed" = "request";
  const refuse = (reason: RelayRefusal, authority: string | null) => {
    abandon.abort();
    if (state === "closed") return;
    state = "closed";
    record({ authority, outcome: reason });
    client.end(encodeFrame({ v: 1, open: false, reason }, REQUEST_BYTES), () => client.destroy());
  };
  client.setTimeout(ports.idleMs, () => {
    abandon.abort();
    client.destroy();
  });
  client.on("error", () => client.destroy());
  client.on("close", () => {
    abandon.abort();
    if (state !== "open") state = "closed";
  });
  const onData = (chunk: Buffer) => {
    if (state !== "request") {
      refuse("frame", null);
      return;
    }
    let frames: unknown[];
    try {
      frames = reader.push(chunk);
    } catch {
      refuse("frame", null);
      return;
    }
    if (frames.length === 0) return;
    const parsed = relayRequestSchema.safeParse(frames[0]);
    if (frames.length !== 1 || reader.pending !== 0 || !parsed.success) {
      refuse("frame", null);
      return;
    }
    state = "opening";
    void open(parsed.data);
  };
  client.on("data", onData);
  // Resolution and dial under the relay's one flight; whatever they leave open is closed before the flight ends.
  const reach = async (authority: Authority): Promise<Socket | RelayRefusal> => {
    const { signal } = abandon;
    const flight = claimFlight(ports);
    let upstream: Socket | null = null;
    try {
      await flight.ready;
      if (signal.aborted) return "dial";
      let addresses: readonly ResolvedAddress[];
      try {
        addresses = await ports.resolve(authority.tlsName, signal);
      } catch {
        return "resolve";
      }
      if (signal.aborted || addresses.length === 0 || addresses.length > 64) return "resolve";
      if (addresses.some(({ address }) => !ports.admit(address))) return "address";
      const target = addresses[0];
      if (!target) return "resolve";
      try {
        upstream = await ports.dial(target, signal);
      } catch {
        return "dial";
      }
      if (
        signal.aborted ||
        upstream.remoteAddress === undefined ||
        canonicalAddress(upstream.remoteAddress) !== canonicalAddress(target.address)
      )
        return "peer";
      const kept = upstream;
      upstream = null;
      return kept;
    } finally {
      if (upstream) await socketClosed(upstream);
      flight.done();
    }
  };
  const open = async (request: RelayRequest) => {
    const authority = lookupAuthority(ports.table, request);
    if (!authority) return refuse("authority", request.authority);
    const reached = await reach(authority);
    if (typeof reached === "string") return refuse(reached, authority.id);
    if (state !== "opening") {
      reached.destroy();
      return;
    }
    const upstream = reached;
    const nonce = randomBytes(16).toString("base64url");
    state = "answered";
    upstream.setTimeout(ports.idleMs, () => upstream.destroy());
    upstream.on("error", () => client.destroy());
    upstream.on("close", () => client.destroy());
    client.on("close", () => upstream.destroy());
    client.off("data", onData);
    let carried = 0;
    const stop = () => {
      upstream.destroy();
      client.destroy();
    };
    const forward = (from: Socket, to: Socket) => (chunk: Buffer) => {
      carried += chunk.length;
      if (carried > ports.maxBytes) {
        stop();
        return;
      }
      if (!to.write(chunk)) {
        from.pause();
        to.once("drain", () => from.resume());
      }
    };
    const toUpstream = forward(client, upstream);
    // The acknowledgment is read by hand: its 4-byte length, then exactly that frame; bytes after it are the first
    // forwarded bytes.
    let pending = Buffer.alloc(0);
    const onAck = (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk]);
      if (pending.length < 4) return;
      const length = pending.readUInt32BE(0);
      if (length > REQUEST_BYTES) return refuse("frame", authority.id);
      if (pending.length < 4 + length) return;
      let ack: unknown;
      try {
        ack = new FrameReader(REQUEST_BYTES).push(pending.subarray(0, 4 + length))[0];
      } catch {
        return refuse("frame", authority.id);
      }
      const parsed = ackSchema.safeParse(ack);
      if (!parsed.success || parsed.data.ack !== nonce) return refuse("frame", authority.id);
      const rest = pending.subarray(4 + length);
      pending = Buffer.alloc(0);
      state = "open";
      record({ authority: authority.id, outcome: "open" });
      client.off("data", onAck);
      client.on("data", toUpstream);
      upstream.on("data", forward(upstream, client));
      if (rest.length > 0) toUpstream(rest);
    };
    client.on("data", onAck);
    client.write(encodeFrame({ v: 1, open: true, nonce }, REQUEST_BYTES));
  };
}

const ackSchema = z.strictObject({ v: z.literal(1), ack: z.string().regex(NONCE) });

export class RelayRefused extends Error {
  override readonly name = "RelayRefused";
  constructor(readonly reason: RelayRefusal) {
    super(`the relay refused the connection: ${reason}`);
  }
}

// The broker's side: ask for one authority, wait for the single answer frame, and echo its nonce before any TLS byte
// is sent. The signal is the attempt's one deadline: when it fires the socket is destroyed, which also abandons the
// relay's dial. A refused or failed admission settles only after the local socket has closed.
export function openRelayChannel(socket: Socket, request: RelayRequest, signal: AbortSignal): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const reader = new FrameReader(REQUEST_BYTES);
    let failed = false;
    const done = () => {
      signal.removeEventListener("abort", onAbort);
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("close", onClose);
    };
    const fail = (error: Error) => {
      if (failed) return;
      failed = true;
      done();
      socket.on("error", () => undefined);
      void socketClosed(socket).then(() => reject(error));
    };
    const onAbort = () => fail(new RelayRefused("dial"));
    const onError = () => fail(new RelayRefused("dial"));
    const onClose = () => fail(new RelayRefused("dial"));
    const onData = (chunk: Buffer) => {
      let frames: unknown[];
      try {
        frames = reader.push(chunk);
      } catch {
        fail(new RelayRefused("frame"));
        return;
      }
      if (frames.length === 0) return;
      const answer = answerSchema.safeParse(frames[0]);
      if (frames.length !== 1 || reader.pending !== 0 || !answer.success) {
        fail(new RelayRefused("frame"));
        return;
      }
      if (!answer.data.open) {
        fail(new RelayRefused(answer.data.reason));
        return;
      }
      done();
      socket.write(encodeFrame({ v: 1, ack: answer.data.nonce }, REQUEST_BYTES));
      resolve(socket);
    };
    if (signal.aborted) {
      fail(new RelayRefused("dial"));
      return;
    }
    signal.addEventListener("abort", onAbort, { once: true });
    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("close", onClose);
    socket.write(encodeFrame(relayRequestSchema.parse(request), REQUEST_BYTES));
  });
}

// The relay's production wiring: a resolver bounded by the relay's idle time and cancelled with the connection, a
// direct socket to the validated address on 443, and the public-address rule. There is no proxy, no port and no address
// a caller can choose. The resolver asks for A and AAAA records with no fallback to the host's other name sources, and
// a cancelled query is stopped, not left to finish in the background. `servers` exists for tests only.
export function productionRelayPorts(
  table: AuthorityTable,
  idleMs: number,
  maxBytes: number,
  servers?: readonly string[],
): RelayPorts {
  return {
    table,
    idleMs,
    maxBytes,
    admit: publicAddress,
    async resolve(name, signal) {
      if (signal.aborted) throw new RelayRefused("resolve");
      const resolver = new Resolver({ timeout: Math.max(1, Math.min(idleMs, 5_000)), tries: 1 });
      if (servers) resolver.setServers([...servers]);
      const cancel = () => resolver.cancel();
      signal.addEventListener("abort", cancel, { once: true });
      try {
        const [v4, v6] = await Promise.allSettled([resolver.resolve4(name), resolver.resolve6(name)]);
        if (signal.aborted) throw new RelayRefused("resolve");
        const addresses = (outcome: PromiseSettledResult<string[]>, family: 4 | 6) =>
          outcome.status === "fulfilled" ? outcome.value.map((address) => ({ address, family })) : [];
        const rows = [...addresses(v4, 4), ...addresses(v6, 6)];
        if (rows.length === 0) throw new RelayRefused("resolve");
        return rows;
      } finally {
        signal.removeEventListener("abort", cancel);
      }
    },
    dial: (target, signal) =>
      new Promise((resolve, reject) => {
        if (signal.aborted) {
          reject(new RelayRefused("dial"));
          return;
        }
        const socket = connect({ host: target.address, port: 443, family: target.family, timeout: idleMs });
        const drop = () => {
          signal.removeEventListener("abort", drop);
          void socketClosed(socket).then(() => reject(new RelayRefused("dial")));
        };
        signal.addEventListener("abort", drop, { once: true });
        socket.once("timeout", drop);
        socket.once("connect", () => {
          signal.removeEventListener("abort", drop);
          socket.off("timeout", drop);
          socket.setTimeout(0);
          if (socket.remotePort !== 443) {
            void socketClosed(socket).then(() => reject(new RelayRefused("peer")));
            return;
          }
          resolve(socket);
        });
        socket.once("error", (error) => {
          signal.removeEventListener("abort", drop);
          void socketClosed(socket).then(() => reject(error));
        });
      }),
  };
}
