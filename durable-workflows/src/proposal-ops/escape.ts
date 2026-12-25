import { escapeHtml } from "../core/approvalUi.js";

const CONTROL_CHARS = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;

export { escapeHtml };

export function sanitizePlainText(value: string): string {
  return value.replaceAll(CONTROL_CHARS, "").trim();
}

export function markdownPlain(value: string): string {
  return sanitizePlainText(value).replaceAll("\\", "\\\\");
}

export function htmlText(value: string): string {
  return escapeHtml(sanitizePlainText(value));
}
