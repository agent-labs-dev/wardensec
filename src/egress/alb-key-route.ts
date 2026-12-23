import { albKeyHost } from "../console/alb.js";
import { formatEgressConfig } from "./config.js";

export const ECS_ALB_KEY_PROXY_ENV = "WARDEN_ECS_ALB_KEY_PROXY";
export const ECS_ALB_KEY_TUNNEL_REGION_ENV = "WARDEN_ECS_ALB_KEY_TUNNEL_REGION";

export function ecsAlbKeyProxyHost(installId: string, generation: string): string {
  if (!/^[a-z2-7]{8}$/.test(installId) || !/^[1-9][0-9]{0,8}$/.test(generation))
    throw new Error("invalid installation scope for the ALB key proxy");
  return `alb-keys.wardensec-${installId}-g${generation}.internal`;
}

export function albKeyTunnelConfig(region: string): string {
  return formatEgressConfig([{ host: albKeyHost(region), class: "regional_api" }]);
}
