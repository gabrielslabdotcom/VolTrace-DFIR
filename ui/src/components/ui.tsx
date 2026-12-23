import { useEffect, useRef, useState, type ReactNode } from "react";
import type { Flag, Severity } from "../api";

const PATHS: Record<string, string> = {
  search: "M7 12a5 5 0 1 0 0-10 5 5 0 0 0 0 10Zm3.6-1.4L14 14",
  gear: "M8 10.2a2.2 2.2 0 1 0 0-4.4 2.2 2.2 0 0 0 0 4.4ZM8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.4 3.4l1.4 1.4M11.2 11.2l1.4 1.4M3.4 12.6l1.4-1.4M11.2 4.8l1.4-1.4",
  close: "M4 4l8 8M12 4l-8 8",
  copy: "M5.5 5.5v-3h8v8h-3M2.5 5.5h8v8h-8z",
  play: "M5 3l8 5-8 5z",
  alert: "M8 2l6.5 11.5h-13zM8 6.5v3.2M8 11.4v.3",
  folder: "M1.5 4v9h13V5.5h-7L6 4z",
  chevron: "M6 4l4 4-4 4",
};

export function Icon({ name }: { name: keyof typeof PATHS }) {
  return (
    <svg className="icon" viewBox="0 0 16 16" aria-hidden="true">
      <path d={PATHS[name]} />
    </svg>
  );
}

const RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1, info: 0 };

export function worst(flags: Flag[]): Severity | null {
  return flags.reduce<Severity | null>(
    (top, flag) => (top == null || RANK[flag.severity] > RANK[top] ? flag.severity : top), null);
}

const NAMES: Record<Severity, string> = { high: "High", medium: "Medium", low: "Low", info: "Info" };

/** Severity is spelled out in the tooltip and shape, never by colour alone. */
export function FlagChip({ flag }: { flag: Flag }) {
  return (
    <span className="chip" data-severity={flag.severity} title={`${NAMES[flag.severity]}: ${flag.reason}`}>
      {sentence(flag.label)}
    </span>
  );
}

export function sentence(label: string): string {
  return label === "WOW64" ? label : label.charAt(0) + label.slice(1).toLowerCase();
}

export function Reasons({ flags }: { flags: Flag[] }) {
  return (
    <ul className="reasons">
      {flags.map((flag) => (
        <li key={`${flag.label}${flag.reason}`} data-severity={flag.severity}>
          <strong>{sentence(flag.label)}</strong> <span className="severity">{NAMES[flag.severity]}</span>
          <p>{flag.reason}</p>
        </li>
      ))}
    </ul>
  );
}

export function Empty({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="empty">
      <h2>{title}</h2>
      {children}
    </div>
  );
}

export function Section({ title, count, children, open = true }: {
  title: string; count?: number; children: ReactNode; open?: boolean;
}) {
  return (
    <details className="section" open={open}>
      <summary><Icon name="chevron" />{title}{count != null && <span className="count">{count.toLocaleString("en-US")}</span>}</summary>
      <div className="section-body">{children}</div>
    </details>
  );
}

export type Fact = [label: string, value: ReactNode, mono?: "mono"];

/** Empty values are left out, so a missing field never reads as a finding. */
export function Facts({ rows }: { rows: Fact[] }) {
  const shown = rows.filter(([, value]) => value != null && value !== "" && value !== false);
  return (
    <dl className="facts">
      {shown.map(([label, value, mono]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd className={mono}>
            {value}
            {mono && typeof value === "string" && <CopyButton text={value} label={label} />}
          </dd>
        </div>
      ))}
    </dl>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "done" | "failed">("idle");
  const note = state === "done" ? "Copied" : state === "failed" ? "Could not copy" : `Copy ${label.toLowerCase()}`;
  return (
    <button
      type="button" className="icon-button copy" title={note} aria-label={note} data-state={state}
      onClick={() => copyText(text).then(() => setState("done"), () => setState("failed"))
        .then(() => window.setTimeout(() => setState("idle"), 1500))}
    >
      <Icon name="copy" />
    </button>
  );
}

export async function copyText(text: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    // Some webviews block the clipboard API but still allow a copy command.
    const area = document.createElement("textarea");
    area.value = text;
    (document.querySelector("dialog[open]") ?? document.body).append(area);
    area.select();
    const copied = document.execCommand("copy");
    area.remove();
    if (!copied) throw new Error("copy failed");
  }
}

export function Dialog({ title, onClose, children, footer, wide }: {
  title: string; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const dialog = ref.current;
    if (dialog && !dialog.open) dialog.showModal();
    return () => dialog?.close();
  }, []);
  return (
    <dialog
      ref={ref} className="dialog" data-wide={wide} aria-label={title}
      onCancel={(event) => { event.preventDefault(); onClose(); }}
      onMouseDown={(event) => { if (event.target === ref.current) onClose(); }}
    >
      <div className="dialog-frame">
        <header>
          <h2>{title}</h2>
          <button type="button" className="icon-button" onClick={onClose} aria-label="Close" title="Close"><Icon name="close" /></button>
        </header>
        <div className="dialog-body">{children}</div>
        {footer && <footer>{footer}</footer>}
      </div>
    </dialog>
  );
}

export function Choice<T extends string>({ label, value, options, onChange }: {
  label: string; value: T; options: { id: T; label: string; count?: number }[]; onChange: (value: T) => void;
}) {
  return (
    <div className="choice" role="group" aria-label={label}>
      {options.map((option) => (
        <button key={option.id} type="button" aria-pressed={value === option.id} onClick={() => onChange(option.id)}>
          {option.label}
          {option.count != null && <span className="count">{option.count.toLocaleString("en-US")}</span>}
        </button>
      ))}
    </div>
  );
}

/** A draggable edge that also moves with the arrow keys. */
export function Splitter({ width, min, max, onWidth }: {
  width: number; min: number; max: number; onWidth: (width: number) => void;
}) {
  const clamp = (value: number) => Math.round(Math.min(max, Math.max(min, value)));
  return (
    <div
      className="splitter" role="separator" aria-orientation="vertical" aria-label="Resize details"
      aria-valuenow={width} aria-valuemin={min} aria-valuemax={max} tabIndex={0}
      onKeyDown={(event) => {
        if (event.key === "ArrowLeft") onWidth(clamp(width + 24));
        if (event.key === "ArrowRight") onWidth(clamp(width - 24));
      }}
      onPointerDown={(event) => {
        event.preventDefault();
        const handle = event.currentTarget;
        const start = event.clientX;
        handle.setPointerCapture(event.pointerId);
        const move = (next: PointerEvent) => onWidth(clamp(width + start - next.clientX));
        const stop = () => {
          handle.removeEventListener("pointermove", move);
          handle.removeEventListener("lostpointercapture", stop);
        };
        handle.addEventListener("pointermove", move);
        handle.addEventListener("lostpointercapture", stop);
      }}
    />
  );
}
