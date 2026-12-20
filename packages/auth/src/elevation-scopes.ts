export const ELEVATION_SCOPES = [
  "ACCOUNT_STATE_CHANGE",
  "PROJECT_ACCESS_CHANGE",
  "PROJECT_CONNECTION_MANAGE",
  "ADMIN_CREDENTIAL_CHANGE"
] as const;

// Increment when the step-up proof policy changes so previously granted
// elevations stop authorizing sensitive mutations.
export const ELEVATION_PROTOCOL_VERSION = 2;

export type ElevationScope = (typeof ELEVATION_SCOPES)[number];

export const SUPER_ELEVATION_SCOPE = "ADMIN_SUPER_ELEVATION";

export const ELEVATION_SCOPE_ACTIONS = {
  ACCOUNT_STATE_CHANGE: { label: "Account state change", ui: true },
  PROJECT_ACCESS_CHANGE: { label: "Project access change", ui: true },
  PROJECT_CONNECTION_MANAGE: { label: "Project connection change", ui: true },
  ADMIN_CREDENTIAL_CHANGE: { label: "Admin credential change", ui: true }
} as const satisfies Record<ElevationScope, { label: string; ui: boolean }>;

export const UI_ELEVATION_SCOPES = ELEVATION_SCOPES;
