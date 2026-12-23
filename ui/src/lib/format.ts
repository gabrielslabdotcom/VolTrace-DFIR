/** Times are stored in UTC. Text without a clear offset is shown as recorded. */
export function time(value: string | null | undefined): string {
  if (!value) return "";
  if (!/(Z|[+-]\d\d:?\d\d)$/.test(value)) return value;
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toISOString().slice(0, 19).replace("T", " ");
}

export function ago(value: string | null | undefined): string {
  const at = value ? Date.parse(value) : Number.NaN;
  if (Number.isNaN(at)) return "";
  const minutes = Math.round((Date.now() - at) / 60_000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 48 * 60) return `${Math.round(minutes / 60)} h ago`;
  return `${Math.round(minutes / 1440)} days ago`;
}

export function duration(ms: number | null | undefined): string {
  if (ms == null) return "";
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  return `${Math.floor(ms / 60_000)} min ${Math.round((ms % 60_000) / 1000)} s`;
}

export function bytes(size: number): string {
  const units = ["bytes", "KB", "MB", "GB", "TB"];
  let value = size;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${unit === 0 ? value : value.toFixed(1)} ${units[unit]}`;
}

export function endpoint(addr: string | null, port: number | null): string {
  if (!addr && port == null) return "";
  const host = addr?.includes(":") ? `[${addr}]` : addr || "*";
  return port == null ? host : `${host}:${port}`;
}

export function fileName(path: string): string {
  return path.split(/[\\/]/).filter(Boolean).at(-1) ?? path;
}

export function count(value: number, one: string, many = `${one}s`): string {
  return `${value.toLocaleString("en-US")} ${value === 1 ? one : many}`;
}

export function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function pretty(json: string): string {
  try {
    return JSON.stringify(JSON.parse(json), null, 2);
  } catch {
    return json;
  }
}

/** Volatility writes this text where the command line should be. */
export function readableCommand(args: string | null | undefined): string {
  if (!args?.trim() || /required memory.*is not valid/i.test(args)) return "";
  return args;
}
