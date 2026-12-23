/** Decoders for Volatility 2 clipboard, shellbag and LSA values. */
import type { AccountRow, ClipboardRow, ConsoleTextRow } from "../api";


export function clipboardShown(row: ClipboardRow) {
  const format = (row.format ?? "").toLowerCase();
  if (format.includes("locale")) return localeLabel(row.text) ?? row.text;
  const text = format.includes("unicode") ? decodeUtf16Hex(row.text) ?? row.text : row.text;
  return decodeBase32Text(text) ?? text;
}

export function clipboardRaw(row: ClipboardRow) {
  const shown = clipboardShown(row);
  return shown !== row.text && row.text.trim() ? row.text : null;
}

function localeLabel(text: string) {
  const compact = text.replace(/\s+/g, "");
  if (!/^[0-9a-fA-F]{8}$/.test(compact)) return null;
  const lcid = Number.parseInt(compact.slice(0, 2), 16) + Number.parseInt(compact.slice(2, 4), 16) * 256;
  if (lcid === 0x0409) return "0x0409 (English, United States)";
  return `Locale 0x${lcid.toString(16)}`;
}
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function decodeBase32Text(text: string) {
  const compact = text.replace(/\s+/g, "").toUpperCase();
  if (!compact.includes("=") || compact.length < 8 || compact.length % 8 !== 0) return null;
  const pad = compact.match(/=*$/)?.[0].length ?? 0;
  if (pad < 1 || pad > 6) return null;
  const body = compact.slice(0, compact.length - pad);
  if (!/^[A-Z2-7]+$/.test(body)) return null;
  const bytes: number[] = [];
  let bits = 0;
  let count = 0;
  for (const char of body) {
    bits = (bits << 5) | BASE32.indexOf(char);
    count += 5;
    if (count >= 8) {
      count -= 8;
      bytes.push((bits >> count) & 0xff);
    }
  }
  let decoded = "";
  try {
    decoded = new TextDecoder("utf-8", { fatal: true }).decode(new Uint8Array(bytes));
  } catch {
    return null;
  }
  if (!decoded.trim() || /[\u0000-\u001f\u007f]/.test(decoded)) return null;
  return decoded;
}

function decodeUtf16Hex(text: string) {
  const compact = text.replace(/\s+/g, "");
  if (compact.length < 4 || compact.length % 4 !== 0 || !/^[0-9a-fA-F]+$/.test(compact)) return null;
  const units: number[] = [];
  for (let index = 0; index < compact.length; index += 4) {
    const lo = Number.parseInt(compact.slice(index, index + 2), 16);
    const hi = Number.parseInt(compact.slice(index + 2, index + 4), 16);
    units.push(lo + hi * 256);
  }
  while (units.length > 0 && units[units.length - 1] === 0) units.pop();
  if (units.length === 0) return null;
  return String.fromCharCode(...units);
}

export function lsaDecoded(row: AccountRow) {
  if (row.kind !== "lsa" || !row.value) return null;
  const bytes = hexBytes(row.value);
  if (!bytes) return null;
  const candidates = [bytes, dropLeadingNulls(bytes)];
  const prefixed = lengthPrefixed(bytes);
  if (prefixed) candidates.push(prefixed);
  const prefixedAfterNulls = lengthPrefixed(dropLeadingNulls(bytes));
  if (prefixedAfterNulls) candidates.push(prefixedAfterNulls);
  for (const candidate of candidates) {
    const utf16 = printableSecret(utf16le(candidate));
    if (utf16) return utf16;
    const ascii = printableSecret(asciiText(candidate));
    if (ascii) return ascii;
  }
  return null;
}

function hexBytes(text: string) {
  const compact = text.replace(/[^0-9a-fA-F]/g, "");
  if (compact.length < 2 || compact.length % 2 !== 0) return null;
  const bytes: number[] = [];
  for (let index = 0; index < compact.length; index += 2) {
    bytes.push(Number.parseInt(compact.slice(index, index + 2), 16));
  }
  return bytes;
}

function dropLeadingNulls(bytes: number[]) {
  let start = 0;
  while (start < bytes.length && bytes[start] === 0) start += 1;
  return bytes.slice(start);
}

function lengthPrefixed(bytes: number[]) {
  if (bytes.length < 6) return null;
  const length = bytes[0] + bytes[1] * 256 + bytes[2] * 65536 + bytes[3] * 16777216;
  if (length < 2 || length > bytes.length - 4) return null;
  return bytes.slice(4, 4 + length);
}

function utf16le(bytes: number[]) {
  if (bytes.length < 2 || bytes.length % 2 !== 0) return null;
  const units: number[] = [];
  for (let index = 0; index < bytes.length; index += 2) {
    units.push(bytes[index] + bytes[index + 1] * 256);
  }
  while (units.length > 0 && units[units.length - 1] === 0) units.pop();
  if (units.length === 0) return null;
  return String.fromCharCode(...units);
}

function asciiText(bytes: number[]) {
  let end = bytes.length;
  while (end > 0 && bytes[end - 1] === 0) end -= 1;
  if (end === 0) return null;
  return String.fromCharCode(...bytes.slice(0, end));
}

function printableSecret(text: string | null) {
  if (!text || text.includes("\u0000")) return null;
  const trimmed = text.trim();
  if (!trimmed || !/[A-Za-z0-9]/.test(trimmed)) return null;
  const chars = [...trimmed];
  const printable = chars.filter((char) => {
    const code = char.codePointAt(0) ?? 0;
    return code === 9 || code === 10 || code === 13 || (code >= 32 && code !== 127);
  }).length;
  if (printable / chars.length < 0.8) return null;
  return trimmed;
}

export function hashdumpLine(row: AccountRow) {
  if (row.kind !== "sam") return null;
  const name = row.name?.trim() ?? "";
  const rid = row.detail?.trim() ?? "";
  const parts = (row.value ?? "").split(" / ").map((part) => part.trim());
  const lm = parts[0] ?? "";
  const nt = parts.slice(1).join(" / ").trim();
  if (!name || !rid || !lm || !nt) return null;
  return `${name}:${rid}:${lm}:${nt}:::`;
}

export type ConsoleBlock = { text: string; first: ConsoleTextRow };

/** Group console screens with the lines that belong to them. */
export function consoleBlocks(rows: ConsoleTextRow[]): ConsoleBlock[] {
  const blocks: { lines: string[]; first: ConsoleTextRow }[] = [];
  for (const row of rows) {
    const open = blocks.at(-1);
    const samePid = open && (row.pid == null || open.first.pid == null || row.pid === open.first.pid);
    if (!open || !samePid || row.kind === "console") {
      blocks.push({ lines: [row.text], first: row });
    } else {
      open.lines.push(row.text);
    }
  }
  return blocks.map(({ lines, first }) => ({ text: lines.join("\n"), first }));
}
