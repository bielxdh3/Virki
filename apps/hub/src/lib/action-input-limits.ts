export const PASSWORD_INPUT_MAX_LENGTH = 256;
export const EMAIL_INPUT_MAX_LENGTH = 320;
export const ACTION_FIELD_MAX_LENGTH = 24_576;

export function readBoundedFormString(formData: FormData, key: string, maxLength: number): string | null {
  const value = formData.get(key);
  // JavaScript string length uses UTF-16 code units, matching HTML maxlength.
  return typeof value === "string" && value.length <= maxLength ? value : null;
}

export function readActionFormString(formData: FormData, key: string): string {
  return readBoundedFormString(formData, key, ACTION_FIELD_MAX_LENGTH)?.trim() ?? "";
}

export function readActionFormRawString(formData: FormData, key: string): string {
  return readBoundedFormString(formData, key, ACTION_FIELD_MAX_LENGTH) ?? "";
}

export function readActionDraftString(formData: FormData, key: string): string {
  return String(formData.get(key) ?? "").slice(0, ACTION_FIELD_MAX_LENGTH);
}

export function readBoundedFormBoolean(formData: FormData, key: string): boolean | null {
  const value = readActionFormString(formData, key);
  if (value === "true") return true;
  if (value === "false") return false;
  return null;
}
