import { useEffect, useState, type FormEvent } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { api } from "../api";
import { message } from "../lib/format";
import { VolatilitySetup } from "../panels/VolatilitySetup";

export function Welcome({ onOpen, needsVolatility, volatility, onChanged }: {
  onOpen: (dir: string) => void; needsVolatility: boolean; volatility: string | null; onChanged: () => Promise<void>;
}) {
  const [parent, setParent] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const attempt = async (work: () => Promise<string | null>) => {
    setError("");
    try {
      const dir = await work();
      if (dir) onOpen(dir);
    } catch (reason) {
      setError(message(reason));
    }
  };
  useEffect(() => { api.casesDir().then(setParent, (reason: unknown) => setError(message(reason))); }, []);
  const create = (event: FormEvent) => {
    event.preventDefault();
    void attempt(() => api.createCase(parent, name));
  };
  return (
    <div className="welcome">
      <main>
        <h1><img src="/logo.png" alt="" width={56} height={56} />VolTrace</h1>
        <p>Examine a Windows memory image and trace each finding back to the plugin output it came from.</p>
        <form onSubmit={create}>
          <label>New case<input value={name} placeholder="Case name" onChange={(event) => setName(event.target.value)} /></label>
          <button type="submit" className="primary" disabled={!parent || !name.trim()}>Create case</button>
        </form>
        {parent && <p className="hint">Saved in <span className="mono">{parent}</span></p>}
        <button type="button" onClick={() => attempt(async () => {
          const picked = await open({ directory: true, multiple: false, defaultPath: parent || undefined });
          return typeof picked === "string" ? picked : null;
        })}>Open existing case</button>
        {needsVolatility && (
          <section className="first-setup">
            <h2>{volatility ? "Volatility 3" : "Set up Volatility 3"}</h2>
            <VolatilitySetup executable={volatility} onChanged={onChanged} />
          </section>
        )}
        {error && <p className="caution" role="alert">{error}</p>}
      </main>
    </div>
  );
}
