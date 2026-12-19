export function passkeyManagerProofPayload(adminElevationOnly: boolean, password: string, totpCode: string): Record<string, string> {
  return adminElevationOnly ? {} : { password, totpCode };
}
