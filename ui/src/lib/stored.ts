import { useEffect, useState } from "react";

/** State remembered on this computer. Falls back quietly if storage is off. */
export function useStored<T extends string | number>(key: string, fallback: T) {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = localStorage.getItem(`voltrace.${key}`);
      if (raw == null) return fallback;
      const parsed = typeof fallback === "number" ? Number(raw) : raw;
      return Number.isNaN(parsed) ? fallback : (parsed as T);
    } catch {
      return fallback;
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem(`voltrace.${key}`, String(value));
    } catch {
      /* The setting lasts for this session only. */
    }
  }, [key, value]);
  return [value, setValue] as const;
}
