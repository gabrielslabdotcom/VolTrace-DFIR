import { useEffect, useState } from "react";
import { open } from "@tauri-apps/plugin-dialog";
import { api, type VolatilityCheck } from "../api";
import { CopyButton } from "../components/ui";
import { message } from "../lib/format";

const windows = /Windows/.test(navigator.userAgent);
const INSTALL = "pipx install volatility3==2.28.2 && pipx inject volatility3 pycryptodome yara-python capstone";
const RELEASES = "https://github.com/volatilityfoundation/volatility3/releases";

/** Choose Volatility 3: the copy in use, copies found here, or how to get one. */
export function VolatilitySetup({ executable, onChanged }: { executable: string | null; onChanged: () => Promise<void> }) {
  const [found, setFound] = useState<string[] | null>(null);
  const [error, setError] = useState("");
  const look = () => {
    setFound(null);
    api.findVolatility().then(setFound, (reason) => { setFound([]); setError(message(reason)); });
  };
  useEffect(look, []);
  const use = async (path: string) => {
    setError("");
    try {
      await api.setVolatilityPath(path);
      await onChanged();
    } catch (reason) {
      setError(message(reason));
    }
  };
  const browse = async () => {
    const picked = await open({ directory: false, multiple: false });
    if (typeof picked === "string") await use(picked);
  };
  const others = (found ?? []).filter((path) => path !== executable);
  return (
    <>
      {executable && <p className="mono path">{executable}</p>}
      {executable && <FeatureCheck executable={executable} />}
      {others.length > 0 && (
        <div className="found">
          <p>{executable ? "Other copies on this computer:" : "Found on this computer:"}</p>
          {others.map((path) => (
            <div key={path} className="setting">
              <span className="mono path">{path}</span>
              <button type="button" className={executable ? undefined : "primary"} onClick={() => use(path)}>Use this copy</button>
            </div>
          ))}
        </div>
      )}
      {!executable && found?.length === 0 && (
        <div className="steps">
          <p>Volatility 3 reads the memory image. It is a separate, free program, and none was found on this computer.</p>
          {windows ? (
            <ol>
              <li>Download <strong>volatility3-win-exes</strong> from <span className="mono path">{RELEASES}</span></li>
              <li>Unzip it into a folder you will keep</li>
              <li>Press <strong>Choose executable</strong> and select <strong>vol.exe</strong></li>
            </ol>
          ) : (
            <ol>
              <li>Install pipx, for example with Homebrew: <span className="mono">brew install pipx</span></li>
              <li>Run this in Terminal:
                <div className="command"><code>{INSTALL}</code><CopyButton text={INSTALL} label="Command" /></div></li>
              <li>Press <strong>Look again</strong></li>
            </ol>
          )}
        </div>
      )}
      <div className="actions">
        <button type="button" onClick={browse}>Choose executable</button>
        <button type="button" disabled={found == null} onClick={look}>{found == null ? "Looking" : "Look again"}</button>
      </div>
      {error && <p className="caution" role="alert">{error}</p>}
    </>
  );
}

/** Lists only what is missing, so a complete install takes one line. */
function FeatureCheck({ executable }: { executable: string }) {
  const [result, setResult] = useState<VolatilityCheck | string | null>(null);
  useEffect(() => {
    let current = true;
    setResult(null);
    api.checkVolatility().then((found) => current && setResult(found), (error) => current && setResult(message(error)));
    return () => { current = false; };
  }, [executable]);
  if (result == null) return <p className="hint" role="status">Checking which features it has</p>;
  if (typeof result === "string") return <p className="caution" role="status">{result}</p>;
  const missing = result.features.filter((feature) => !feature.available);
  return (
    <div className="features" role="status">
      <p>{result.version}. {missing.length ? `${result.features.length - missing.length} of ${result.features.length} features available.` : "All features available."}</p>
      {result.tested && <p className="hint">VolTrace was tested with {result.tested}. Other versions usually work.</p>}
      {missing.length > 0 && <dl>{missing.map((feature) => <div key={feature.label}><dt>{feature.label}</dt><dd>{feature.note}</dd></div>)}</dl>}
    </div>
  );
}
