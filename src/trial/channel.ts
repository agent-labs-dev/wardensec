import { randomBytes } from "node:crypto";
import { chmod, link, lstat, mkdir, realpath, unlink } from "node:fs/promises";
import { createServer, type Server, type Socket } from "node:net";
import { join, resolve } from "node:path";

// A run-private Unix socket between the host and the broker or relay. The directory is created by this run (a path
// that already exists is refused), owned by the run's user and mode 0700, before the socket is bound in it; the socket
// is then set to mode 0600 and read back before the channel is handed out. Until then only the run's user (and the
// superuser) can search the directory, so the moments the socket's mode follows the umask are out of anyone else's
// reach. The kernel lets a process connect to a Unix socket only with search permission on its directory and write
// permission on the socket file. Every connection is held back until the directory and the socket file are read again
// (the same inode, owner and mode as when they were made) and the peer's user id is read; a peer of another user id, a
// peer whose id cannot be read, and a socket or directory that changed are refused before any byte reaches the handler.
// What this cannot tell apart: the superuser, or a process with the capability to override file permissions, passes
// the kernel's check as anyone. A platform peer credential read closes that where one exists.

export type ChannelProblem = "directory" | "socket" | "peer";

export class ChannelRefused extends Error {
  override readonly name = "ChannelRefused";
  constructor(readonly problem: ChannelProblem) {
    super(`TRIAL_CHANNEL_${problem.toUpperCase()}`);
  }
}

// The user id of a connection's peer, or null when it cannot be read. A platform peer credential read (SO_PEERCRED,
// LOCAL_PEERCRED) answers it directly where the runtime exposes one; Node's net module exposes none, so the production
// reader is `connectPermission` below.
export type PeerReader = (socket: Socket, bound: BoundSocket) => Promise<number | null>;

interface Pinned {
  readonly path: string;
  readonly dev: number;
  readonly ino: number;
}

export interface BoundSocket extends Pinned {
  readonly uid: number;
  readonly directory: Pinned;
}

export interface ChannelEvent {
  readonly kind: "admitted" | "refused";
  readonly problem?: ChannelProblem;
}

export interface PrivateChannel {
  readonly path: string;
  readonly server: Server;
  // Ends every connection, stops listening and removes the socket this channel bound. A file found in its place is
  // kept and reported, never removed.
  close(): Promise<void>;
  // What is left of the channel once it is closed: the listener and the socket file. A read that fails is "unread",
  // never "unlinked"; a socket path that was replaced is "present".
  readback(): Promise<{ listening: boolean; socket: "unlinked" | "present" | "unread" }>;
}

const SOCKET = /^[a-z][a-z0-9-]{0,31}\.sock$/;

function currentUid(): number {
  const uid = process.getuid?.();
  if (uid === undefined) throw new ChannelRefused("directory");
  return uid;
}

function code(error: unknown): string | undefined {
  return error instanceof Error && "code" in error && typeof error.code === "string" ? error.code : undefined;
}

function sameInode(info: { dev: number; ino: number }, pinned: Pinned): boolean {
  const { dev: device } = info;
  const { dev: pinnedDevice } = pinned;
  return device === pinnedDevice && info.ino === pinned.ino;
}

async function checkDirectory(directory: string, uid: number, pinned?: Pinned): Promise<Pinned> {
  const info = await lstat(directory).catch(() => null);
  if (
    info === null ||
    !info.isDirectory() ||
    info.uid !== uid ||
    (info.mode & 0o7777) !== 0o700 ||
    (pinned !== undefined && !sameInode(info, pinned)) ||
    (await realpath(directory).catch(() => "")) !== directory
  )
    throw new ChannelRefused("directory");
  const { dev: device, ino } = info;
  return { path: directory, dev: device, ino };
}

async function checkSocket(bound: BoundSocket): Promise<void> {
  const info = await lstat(bound.path).catch(() => null);
  if (
    info === null ||
    !info.isSocket() ||
    info.uid !== bound.uid ||
    (info.mode & 0o7777) !== 0o600 ||
    !sameInode(info, bound)
  )
    throw new ChannelRefused("socket");
}

// The kernel's own answer where no credential read exists: a peer reached this socket, so it had write permission on
// a mode 0600 file owned by the run's user inside a mode 0700 directory owned by that user. Read again here, the file
// and its directory are the ones this run made and name that user; anything else is unread.
export const connectPermission: PeerReader = async (_socket, bound) => {
  try {
    await checkDirectory(bound.directory.path, bound.uid, bound.directory);
    await checkSocket(bound);
    return bound.uid;
  } catch {
    return null;
  }
};

// A directory the caller keeps across runs (the trial's own folder): created mode 0700 when absent, and refused when
// it is not a real directory of the run's user with mode 0700.
export async function privateSocketDirectory(directory: string, uid = currentUid()): Promise<string> {
  const absolute = resolve(directory);
  await mkdir(absolute, { mode: 0o700 }).catch((error: unknown) => {
    if (code(error) !== "EEXIST") throw new ChannelRefused("directory");
  });
  await checkDirectory(absolute, uid);
  return absolute;
}

// A directory one run makes for itself: it must not exist yet, so nothing another process prepared can stand in for
// it. Set to mode 0700 whatever the umask, then read back and pinned.
export async function freshPrivateDirectory(directory: string, uid = currentUid()): Promise<Pinned> {
  const absolute = resolve(directory);
  await mkdir(absolute, { mode: 0o700 }).catch(() => {
    throw new ChannelRefused("directory");
  });
  await chmod(absolute, 0o700);
  return checkDirectory(absolute, uid);
}

export async function openPrivateChannel(options: {
  readonly directory: string;
  readonly name: string;
  readonly peer: PeerReader;
  readonly onConnection: (socket: Socket) => void;
  readonly record?: (event: ChannelEvent) => void;
  readonly uid?: number;
}): Promise<PrivateChannel> {
  if (!SOCKET.test(options.name)) throw new ChannelRefused("socket");
  const uid = options.uid ?? currentUid();
  const folder = await freshPrivateDirectory(options.directory, uid);
  const directory = folder.path;
  const path = join(directory, options.name);
  const record = options.record ?? (() => undefined);
  let bound: BoundSocket | undefined;
  const sockets = new Set<Socket>();
  const server = createServer({ pauseOnConnect: true });
  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => socket.destroy());
    void (async () => {
      if (bound === undefined) throw new ChannelRefused("socket");
      await checkDirectory(directory, uid, folder);
      await checkSocket(bound);
      const peer = await options.peer(socket, bound).catch(() => null);
      if (peer !== uid) throw new ChannelRefused("peer");
      // The directory or the socket may have been swapped while the peer was read.
      await checkDirectory(directory, uid, folder);
      await checkSocket(bound);
    })().then(
      () => {
        if (socket.destroyed) return;
        record({ kind: "admitted" });
        options.onConnection(socket);
        socket.resume();
      },
      (error: unknown) => {
        record({ kind: "refused", problem: error instanceof ChannelRefused ? error.problem : "socket" });
        socket.destroy();
      },
    );
  });
  const stop = () =>
    new Promise<void>((done) => {
      for (const socket of sockets) socket.destroy();
      server.close(() => done());
    });
  await new Promise<void>((done, fail) => {
    server.once("error", fail);
    server.listen({ path, exclusive: true }, () => {
      server.off("error", fail);
      done();
    });
  });
  try {
    await chmod(path, 0o600);
    const info = await lstat(path);
    if (!info.isSocket() || info.uid !== uid || (info.mode & 0o7777) !== 0o600) throw new ChannelRefused("socket");
    const { dev: device, ino } = info;
    bound = { path, uid, dev: device, ino, directory: folder };
    await checkDirectory(directory, uid, folder);
  } catch (error) {
    await stop();
    throw error instanceof ChannelRefused ? error : new ChannelRefused("socket");
  }
  let closing: Promise<void> | undefined;
  // Set when close() found another file at the socket's path: the readback reports it whatever happens to the name.
  let replaced = false;
  return {
    path,
    server,
    close() {
      closing ??= (async () => {
        // Closing the listener removes whatever is at its path, so a file put in place of the bound socket is linked
        // aside first and put back after.
        const found = await lstat(path).catch(() => null);
        replaced = found !== null && bound !== undefined && !sameInode(found, bound);
        const aside = replaced ? join(directory, `.replaced-${randomBytes(8).toString("hex")}`) : undefined;
        const kept =
          aside !== undefined &&
          (await link(path, aside).then(
            () => true,
            () => false,
          ));
        await stop();
        if (kept && aside !== undefined) {
          await link(aside, path).catch(() => undefined);
          await unlink(aside).catch(() => undefined);
        }
      })();
      return closing;
    },
    async readback() {
      const socket = await lstat(path).then(
        () => "present" as const,
        (error: unknown) => (code(error) === "ENOENT" ? ("unlinked" as const) : ("unread" as const)),
      );
      return { listening: server.listening, socket: replaced ? "present" : socket };
    },
  };
}
