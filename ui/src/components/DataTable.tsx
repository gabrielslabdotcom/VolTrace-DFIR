import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type MutableRefObject, type ReactNode } from "react";
import { copyText } from "./ui";

export type Cell = string | number | null | undefined;

export type Column<T> = {
  key: string;
  label: string;
  /** A grid track, such as "90px" or "minmax(160px, 2fr)". */
  width: string;
  /** Used for sorting, filtering and copying. */
  value: (row: T) => Cell;
  render?: (row: T) => ReactNode;
  /** The full value, for a saved file and for search, when the table shortens it. */
  export?: (row: T) => Cell;
  mono?: boolean;
  numeric?: boolean;
  /** Sort largest first on the first click. */
  descending?: boolean;
};

export type Entry<T> = { id: string; row: T; depth?: number };
type Sort = { key: string; down: boolean } | null;

const words = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

/** Addresses become fixed-width text, so they sort by value without parsing. */
function sortKey(cell: Cell): string | number | null {
  if (cell == null || cell === "") return null;
  const hex = typeof cell === "string" && /^0x0*([0-9a-f]+)$/i.exec(cell);
  return hex ? `0x${hex[1].toLowerCase().padStart(16, "0")}` : cell;
}

/** Blank cells stay at the end in both directions. */
function compareKeys(a: string | number | null, b: string | number | null, down: boolean): number {
  if (a == null || b == null) return Number(a == null) - Number(b == null);
  let order: number;
  if (typeof a === "number" && typeof b === "number") order = a - b;
  else if (typeof a === "string" && typeof b === "string" && a.startsWith("0x") && b.startsWith("0x")) order = a < b ? -1 : a > b ? 1 : 0;
  else order = words.compare(String(a), String(b));
  return down ? -order : order;
}

export function DataTable<T>({ label, columns, entries, selected, onSelect, rowHeight, sortable = true, initialSort = null, order: shownOrder }: {
  label: string;
  columns: Column<T>[];
  entries: Entry<T>[];
  selected: string | null;
  onSelect: (id: string) => void;
  rowHeight: number;
  /** Off for trees, where order carries meaning. */
  sortable?: boolean;
  initialSort?: Sort;
  /** Receives the rows in the order they are shown. */
  order?: MutableRefObject<Entry<T>[]>;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [sort, setSort] = useState<Sort>(initialSort);
  const [top, setTop] = useState(0);
  const [height, setHeight] = useState(600);

  const rows = useMemo(() => {
    const column = sortable ? columns.find((item) => item.key === sort?.key) : undefined;
    if (!column || !sort) return entries;
    return entries
      .map((entry) => ({ entry, key: sortKey(column.value(entry.row)) }))
      .sort((a, b) => compareKeys(a.key, b.key, sort.down))
      .map((item) => item.entry);
  }, [entries, columns, sort, sortable]);
  useEffect(() => { if (shownOrder) shownOrder.current = rows; }, [rows, shownOrder]);

  useEffect(() => {
    const element = scroller.current;
    if (!element) return;
    const observer = new ResizeObserver(() => setHeight(element.clientHeight));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const index = useMemo(() => rows.findIndex((entry) => entry.id === selected), [rows, selected]);

  function reveal(target: number) {
    const element = scroller.current;
    if (!element) return;
    const start = target * rowHeight;
    const room = element.clientHeight - rowHeight; // The header covers one row.
    if (start < element.scrollTop) element.scrollTop = start;
    else if (start + rowHeight > element.scrollTop + room) element.scrollTop = start + rowHeight - room;
  }

  // Bring the selected row into view when it was chosen elsewhere or re-sorted.
  const order = `${selected}|${sort?.key}|${sort?.down}|${rowHeight}`;
  useEffect(() => {
    if (index >= 0) reveal(index);
    // Rows refresh in the background, and that must not move the page.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [order]);

  function onKeyDown(event: KeyboardEvent) {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "c") {
      if (index < 0 || window.getSelection()?.toString()) return;
      event.preventDefault();
      void copyText(columns.map((column) => String(column.value(rows[index].row) ?? "")).join("\t"));
      return;
    }
    const page = Math.max(1, Math.floor(height / rowHeight) - 2);
    const steps: Record<string, number> = {
      ArrowDown: index + 1, ArrowUp: index < 0 ? 0 : index - 1, PageDown: index + page, PageUp: index - page,
      Home: 0, End: rows.length - 1,
    };
    if (!(event.key in steps) || !rows.length || event.altKey) return;
    event.preventDefault();
    const next = Math.min(rows.length - 1, Math.max(0, steps[event.key]));
    onSelect(rows[next].id);
    reveal(next);
  }

  function toggle(column: Column<T>) {
    const first = Boolean(column.descending);
    setSort((old) => {
      if (old?.key !== column.key) return { key: column.key, down: first };
      return old.down === first ? { key: column.key, down: !first } : null;
    });
  }

  const tracks = { gridTemplateColumns: columns.map((column) => column.width).join(" ") };
  const from = Math.max(0, Math.floor(top / rowHeight) - 8);
  const to = Math.min(rows.length, Math.ceil((top + height) / rowHeight) + 8);

  return (
    <div
      ref={scroller} className="table" role="grid" aria-label={label} tabIndex={0}
      aria-rowcount={rows.length + 1} aria-colcount={columns.length}
      aria-activedescendant={index >= from && index < to ? `row-${index}` : undefined}
      onKeyDown={onKeyDown} onScroll={(event) => setTop(event.currentTarget.scrollTop)}
    >
      <div className="table-inner">
        <div className="table-head" role="row" aria-rowindex={1} style={{ ...tracks, height: rowHeight }}>
          {columns.map((column) => {
            const active = sortable && sort?.key === column.key;
            return (
              <div
                key={column.key} role="columnheader" data-numeric={column.numeric}
                aria-sort={active ? (sort!.down ? "descending" : "ascending") : undefined}
              >
                {sortable ? (
                  <button type="button" tabIndex={-1} onClick={() => toggle(column)} title={`Sort by ${column.label.toLowerCase()}`}>
                    {column.label}<span aria-hidden="true">{active ? (sort!.down ? "↓" : "↑") : ""}</span>
                  </button>
                ) : column.label}
              </div>
            );
          })}
        </div>
        <div role="presentation" style={{ height: rows.length * rowHeight, position: "relative" }}>
          {rows.slice(from, to).map((entry, offset) => {
            const at = from + offset;
            return (
              <div
                key={entry.id} id={`row-${at}`} role="row" className="table-row"
                aria-rowindex={at + 2} aria-selected={entry.id === selected}
                style={{ ...tracks, height: rowHeight, transform: `translateY(${at * rowHeight}px)` }}
                onClick={() => onSelect(entry.id)}
              >
                {columns.map((column, position) => {
                  const text = column.value(entry.row);
                  return (
                    <div
                      key={column.key} role="gridcell" className={column.mono ? "mono" : undefined}
                      data-numeric={column.numeric} title={text == null ? undefined : String(text)}
                      style={position === 0 && entry.depth ? { paddingLeft: 10 + entry.depth * 18 } : undefined}
                    >
                      {column.render ? column.render(entry.row) : text}
                    </div>
                  );
                })}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
