import "../authority/kernel/intrinsics.js";
import "../obs/boot.js";
import * as applier from "./handler.js";
import { answered } from "./log.js";

// The applier zip's entry: the functions of handler.ts under their own names, each invocation answered with one log line.

type Context = Parameters<typeof applier.handler>[1];

export const handler = (request: unknown, context?: Context) =>
  answered("apply", request, () => applier.handler(request, context));
export const handlerEks = (request: unknown, context?: Context) =>
  answered("apply", request, () => applier.handlerEks(request, context));
export const handlerEcs = (request: unknown, context?: Context) =>
  answered("apply", request, () => applier.handlerEcs(request, context));
export const fuseHandlerEks = (request: unknown) => answered("fuse", request, () => applier.fuseHandlerEks(request));
export const fuseHandlerEcs = (request: unknown) => answered("fuse", request, () => applier.fuseHandlerEcs(request));
