import type { Obj } from "./common.js";

export interface KubeApi {
  getObject(path: string): Promise<Obj | null>;
  write(method: "PATCH" | "POST" | "DELETE", path: string, body: Obj): Promise<void>;
}
