/** One text index for the table filter and the search across all evidence. */
import type { Cell } from "../components/DataTable";
import { suspicious, tableFor, type AnySpec, type EvidenceIndex } from "../views/tables";
import { NAV } from "./catalog";

export type Field = { label: string; text: string };

/** Everything known about a row, also what its table has no column for. */
export function fieldsOf(spec: AnySpec, row: unknown): Field[] {
  const fields: Field[] = [];
  const add = (label: string, cell: Cell) => {
    if (cell != null && cell !== "") fields.push({ label, text: String(cell) });
  };
  for (const column of spec.columns) {
    const shown = column.value(row);
    const full = column.export?.(row);
    add(column.label, shown);
    if (full !== shown) add(column.label, full);
  }
  for (const [label, value] of spec.extra ?? []) add(label, value(row));
  return fields;
}

const cache = new WeakMap<object, string>();

export function rowText(spec: AnySpec, row: unknown): string {
  const known = cache.get(row as object);
  if (known != null) return known;
  const made = `\n${fieldsOf(spec, row).map((field) => field.text).join("\n").toLowerCase()}\n`;
  cache.set(row as object, made);
  return made;
}

export const termsOf = (query: string) => query.toLowerCase().split(/\s+/).filter(Boolean);

export type SearchGroup = { spec: AnySpec; label: string; hits: { id: string; row: unknown }[] };

export function searchAll(index: EvidenceIndex, query: string): SearchGroup[] {
  const terms = termsOf(query);
  if (!terms.length) return [];
  const whole = query.trim().toLowerCase();
  // A cell or file name that is exactly the query comes first, then flagged rows.
  const exact = (text: string) => text.includes(`\n${whole}\n`) || text.includes(`\\${whole}\n`);
  return NAV.flatMap((group) => group.items).flatMap((item) => {
    const spec = tableFor(item.id);
    if (!spec) return [];
    const matching = (index.entries.get(item.id) ?? []).filter(({ row }) => {
      const text = rowText(spec, row);
      return terms.every((term) => text.includes(term));
    });
    if (!matching.length) return [];
    const rank = (row: unknown) => (exact(rowText(spec, row)) ? 2 : 0) + (suspicious(spec.flags?.(row) ?? []) ? 1 : 0);
    const hits = matching.map((hit) => ({ hit, rank: rank(hit.row) })).sort((a, b) => b.rank - a.rank).map(({ hit }) => hit);
    return [{ spec, label: item.label, hits }];
  });
}

/** The field that explains a match the row's own title does not show. */
export function matchedField(spec: AnySpec, row: unknown, title: string, terms: string[]): Field | null {
  const missing = terms.filter((term) => !title.toLowerCase().includes(term));
  if (!missing.length) return null;
  const fields = fieldsOf(spec, row);
  const found = fields.find(({ text }) => missing.every((term) => text.toLowerCase().includes(term)))
    ?? fields.find(({ text }) => text.toLowerCase().includes(missing[0]));
  return found ? { label: found.label, text: around(found.text, missing[0]) } : null;
}

function around(text: string, term: string): string {
  const flat = text.replace(/\s+/g, " ");
  const at = Math.max(0, flat.toLowerCase().indexOf(term));
  const from = at > 100 ? at - 40 : 0;
  return `${from ? "…" : ""}${flat.slice(from, from + 220)}${flat.length > from + 220 ? "…" : ""}`;
}
