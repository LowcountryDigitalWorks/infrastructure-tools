import { bytesToHex } from "./crypto.js";

export const OPERATION_KEY_PREFIX = "LDW-OP-V1-";
export const OPERATION_KEY_DOMAIN = "LDW-FORMALOO-CREATE-V1";
export const OPERATION_KEY_PATTERN = /^LDW-OP-V1-[0-9A-F]{64}$/;
export const LAB_OPERATION_FIELD_SLUG = "Shq0yQ48";
export const LAB_OPERATION_FIELD_ALIAS = "operation_ref";
export const LAB_OPERATION_FIELD_MAX_LENGTH = 128;

const encoder = new TextEncoder();

function u32be(length: number): Uint8Array {
  const out = new Uint8Array(4);
  out[0] = (length >>> 24) & 0xff;
  out[1] = (length >>> 16) & 0xff;
  out[2] = (length >>> 8) & 0xff;
  out[3] = length & 0xff;
  return out;
}

function concatBytes(parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function lengthPrefixed(value: string): Uint8Array {
  const bytes = encoder.encode(value);
  return concatBytes([u32be(bytes.length), bytes]);
}

export interface OperationKeyInput {
  workspace: string;
  form: string;
  operationKind: string;
  logicalIdentity: string;
}

export async function deriveOperationKey(
  input: OperationKeyInput,
): Promise<string> {
  const material = concatBytes([
    encoder.encode(OPERATION_KEY_DOMAIN),
    new Uint8Array([0x00]),
    lengthPrefixed(input.workspace),
    lengthPrefixed(input.form),
    lengthPrefixed(input.operationKind),
    lengthPrefixed(input.logicalIdentity),
  ]);
  const digest = await crypto.subtle.digest("SHA-256", material);
  return `${OPERATION_KEY_PREFIX}${bytesToHex(digest).toUpperCase()}`;
}

export function isOperationKey(value: string): boolean {
  return OPERATION_KEY_PATTERN.test(value) && value.length === 74;
}
