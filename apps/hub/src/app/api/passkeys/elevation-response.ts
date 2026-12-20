import type { AdminSecurityElevationStart } from "@virki/auth/administration";

export function passkeyElevationResponse(result: AdminSecurityElevationStart) {
  if (result.status === "active") return { status: result.status };
  return { status: result.status, requestKey: result.requestKey };
}
