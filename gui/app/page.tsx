"use client";

import React, { useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";

/* ---------- types ---------- */
type Finding = { location: string; carrier: string; severity: "High" | "Medium" | "Low" | "Info"; detail: string };
type Report = { target: string; findings: Finding[] };
type View = "howto" | "keys" | "hide" | "reveal" | "scan";

/* ---------- icons ---------- */
const I = {
  eye: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /></svg>,
  hide: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /><path d="M4 4l16 16" /></svg>,
  key: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="8" cy="15" r="4" /><path d="M10.8 12.2 20 3m-3 3 2 2" /></svg>,
  search: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="7" /><path d="m21 21-4.3-4.3" /></svg>,
  book: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20" /><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2Z" /></svg>,
  file: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" /><path d="M13 2v7h7" /></svg>,
  folder: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /></svg>,
};

/* ---------- toast ---------- */
let pushToast: (m: string, k?: "ok" | "err") => void = () => {};

/* ---------- crash guard ---------- */
class ErrorBoundary extends React.Component<{ children: ReactNode }, { err: string | null }> {
  constructor(p: { children: ReactNode }) { super(p); this.state = { err: null }; }
  static getDerivedStateFromError(e: unknown) { return { err: String(e) }; }
  render() {
    if (this.state.err)
      return <div className="card" style={{ margin: 28 }}><div className="head"><h2>Something went wrong</h2><p>The view hit an error but the app is still running — switch tabs to continue.</p></div><div className="msg err">{this.state.err}</div></div>;
    return this.props.children;
  }
}

export default function App() {
  const [view, setView] = useState<View>("howto");
  const [toasts, setToasts] = useState<{ id: number; m: string; k: string }[]>([]);
  React.useEffect(() => {
    pushToast = (m, k = "ok") => {
      const id = Date.now() + Math.random();
      setToasts((t) => [...t, { id, m, k }]);
      setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3400);
    };
  }, []);

  const nav: { v: View; label: string; icon: ReactNode }[] = [
    { v: "howto", label: "How to use", icon: I.book },
    { v: "keys", label: "Create keys", icon: I.key },
    { v: "hide", label: "Hide", icon: I.hide },
    { v: "reveal", label: "Reveal", icon: I.eye },
    { v: "scan", label: "Scan", icon: I.search },
  ];

  return (
    <div className="app">
      <aside className="side">
        <div className="brand">
          <div className="mark"><svg viewBox="0 0 24 24" fill="none"><path d="M12 3C7 3 3 7 3 12h3a6 6 0 0 1 12 0h3c0-5-4-9-9-9Z" fill="#04120a" /><circle cx="12" cy="13" r="3.2" fill="#04120a" /></svg></div>
          <div><h1>umbra</h1><div className="sub">hidden in the gaps</div></div>
        </div>
        {nav.map((n) => <div key={n.v} className={"nav" + (view === n.v ? " on" : "")} onClick={() => setView(n.v)}>{n.icon}{n.label}</div>)}
        <div className="sp" />
        <div className="note"><b>umbra</b> · post-quantum<br />3-holder · multi-carrier<br />research use only</div>
      </aside>

      <main className="main">
        <ErrorBoundary key={view}>
          {view === "howto" && <HowTo go={setView} />}
          {view === "keys" && <Keys />}
          {view === "hide" && <Hide />}
          {view === "reveal" && <Reveal />}
          {view === "scan" && <Scan />}
        </ErrorBoundary>
      </main>

      <div className="toasts">{toasts.map((t) => <div key={t.id} className={"toast " + t.k}>{t.m}</div>)}</div>
    </div>
  );
}

/* ---------- helpers ---------- */
function Head({ title, sub }: { title: string; sub: string }) {
  return <div className="head"><h2>{title}</h2>{sub && <p>{sub}</p>}</div>;
}
function Sect({ n, children }: { n: ReactNode; children: ReactNode }) {
  return <div className="sect"><span className="b">{n}</span>{children}</div>;
}
async function pickPath(kind: "file" | "dir" | "save"): Promise<string | null> {
  try {
    if (kind === "save") return (await saveDialog()) as string | null;
    const r = await openDialog({ directory: kind === "dir", multiple: false });
    return Array.isArray(r) ? r[0] : (r as string | null);
  } catch (e) { pushToast(String(e), "err"); return null; }
}
function PathField({ value, onChange, placeholder, pick }: { value: string; onChange: (v: string) => void; placeholder: string; pick: "file" | "dir" | "save" }) {
  return (
    <div className="ig">
      <input value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
      <button className="browse" type="button" onClick={async () => { const p = await pickPath(pick); if (p) onChange(p); }}>
        {pick === "dir" ? I.folder : I.file}{pick === "save" ? "Save as" : pick === "dir" ? "Folder" : "File"}
      </button>
    </div>
  );
}
type Opt = { value: string; label: string; hint?: string };
function SearchSelect({ value, onChange, options, placeholder }: { value: string; onChange: (v: string) => void; options: Opt[]; placeholder?: string }) {
  const [open, setOpen] = useState(false);
  const [q, setQ] = useState("");
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    function onDoc(e: MouseEvent) { if (ref.current && !ref.current.contains(e.target as Node)) setOpen(false); }
    document.addEventListener("mousedown", onDoc);
    return () => document.removeEventListener("mousedown", onDoc);
  }, []);
  const cur = options.find((o) => o.value === value);
  const filtered = options.filter((o) => (o.label + " " + (o.hint || "")).toLowerCase().includes(q.toLowerCase()));
  return (
    <div className="sselect" ref={ref}>
      <button type="button" className={"sselect-field" + (open ? " open" : "")} onClick={() => setOpen((o) => !o)}>
        <span className="cv">
          <span className="cl">{cur ? cur.label : (placeholder || "Select…")}</span>
          {cur?.hint && <span className="ch">{cur.hint}</span>}
        </span>
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="m6 9 6 6 6-6" /></svg>
      </button>
      {open && (
        <div className="sselect-pop">
          <input className="sselect-search" autoFocus placeholder="search carriers…" value={q} onChange={(e) => setQ(e.target.value)} />
          <div className="sselect-list">
            {filtered.length === 0 && <div className="sselect-empty">no match</div>}
            {filtered.map((o) => (
              <div key={o.value} className={"sselect-opt" + (o.value === value ? " on" : "")} onClick={() => { onChange(o.value); setOpen(false); setQ(""); }}>
                <div className="ol">{o.label}</div>{o.hint && <div className="oh">{o.hint}</div>}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
const CARRIERS: Opt[] = [
  { value: "unicode", label: "Unicode — invisible text", hint: "easiest · self-contained · survives copy/paste" },
  { value: "eof-append", label: "EOF append — after a file's end", hint: "robust · survives copy & email" },
  { value: "png", label: "PNG — inside a PNG image", hint: "robust · image stays valid · needs a host .png" },
  { value: "zip", label: "ZIP — inside a ZIP archive", hint: "robust · archive still opens · needs a host .zip" },
  { value: "pdf", label: "PDF — inside a PDF", hint: "robust · renders normally · needs a host .pdf" },
  { value: "xattr", label: "Xattr — file attributes", hint: "stealthy · mac/linux · stripped by email" },
  { value: "timestamps", label: "Timestamps — file times", hint: "stealthiest · fragile · local only" },
  { value: "ntfs-ads", label: "NTFS ADS — data streams", hint: "windows only · local" },
];
function VaultFields({ path, setPath, master, setMaster }: { path: string; setPath: (v: string) => void; master: string; setMaster: (v: string) => void }) {
  return (
    <>
      <label>Key vault file</label>
      <PathField value={path} onChange={setPath} placeholder="choose your vault.umbra…" pick="file" />
      <label>Master passphrase</label>
      <input type="password" value={master} onChange={(e) => setMaster(e.target.value)} placeholder="unlocks your 3 keys" />
    </>
  );
}
function GoBtn({ loading, label, busy, onClick }: { loading: boolean; label: string; busy: string; onClick: () => void }) {
  return <button className="btn" disabled={loading} type="button" onClick={onClick}>{loading ? <><span className="spin" />{busy}</> : <>{I.hide}{label}</>}</button>;
}
async function copyText(t: string) { try { await navigator.clipboard.writeText(t); return true; } catch { return false; } }
function deriveMeta(path: string) {
  const base = path.split(/[\\/]/).pop() || "payload";
  const dot = base.lastIndexOf(".");
  return dot > 0 ? { name: base.slice(0, dot), type: base.slice(dot + 1).toLowerCase() } : { name: base, type: "bin" };
}
const FILE_CARRIERS = ["eof-append", "png", "zip", "pdf"];
const FS_CARRIERS = ["xattr", "timestamps", "ntfs-ads"];
function warnFor(scheme: string): ReactNode {
  if (FS_CARRIERS.includes(scheme)) return <>Spreads data across the <b>files in the folder</b>. Deleting, moving, or editing <b>any</b> file there destroys the hidden data.</>;
  if (FILE_CARRIERS.includes(scheme)) return <>Data lives in the <b>host file</b>. Deleting, moving, or re-saving it destroys the hidden data.</>;
  return <>A note file is created in the folder. Deleting or editing it destroys the hidden data.</>;
}

/* ---------- HOW TO ---------- */
function HowTo({ go }: { go: (v: View) => void }) {
  return (
    <div className="view">
      <Head title="How to use umbra" sub="Three steps. Make a vault once, then hide and reveal." />
      <div className="card">
        <div className="steps">
          <div className="step"><div className="n">1</div><h3>Create your keys</h3><p>Open <b>Create keys</b>, set a master passphrase, and press the button. umbra makes 3 keys and locks them in one <code>vault.umbra</code> file.</p></div>
          <div className="step"><div className="n">2</div><h3>Hide</h3><p>Open <b>Hide</b>, pick a file and folder, choose your vault + master passphrase, press hide. Copy the <code>UMB1-…</code> ID.</p></div>
          <div className="step"><div className="n">3</div><h3>Recover</h3><p>Open <b>Reveal</b>, paste the ID, choose your vault + master passphrase + file type. Done.</p></div>
          <div className="step"><div className="n">!</div><h3>Keep safe</h3><p>You need the <b>vault + master passphrase</b> and the <b>Umbra ID</b> and the <b>file type</b>. Lose any and it&apos;s gone — by design.</p></div>
        </div>
        <button className="cta" type="button" onClick={() => go("keys")}>{I.key} Start — create your keys</button>
      </div>
      <div className="card">
        <Head title="Carriers" sub="Where data hides. Robust = survives copying/emailing the file." />
        <table className="carriers">
          <thead><tr><th>Carrier</th><th>Hides in</th><th>Durability</th></tr></thead>
          <tbody>
            <tr><td><code>unicode</code></td><td>zero-width chars in text</td><td>copy/paste</td></tr>
            <tr><td><code>eof-append</code></td><td>bytes after a file&apos;s end</td><td>robust</td></tr>
            <tr><td><code>png</code></td><td>a private PNG chunk</td><td>robust</td></tr>
            <tr><td><code>zip</code></td><td>the ZIP comment</td><td>robust</td></tr>
            <tr><td><code>pdf</code></td><td>a PDF update object</td><td>robust</td></tr>
            <tr><td><code>xattr / timestamps / ntfs-ads</code></td><td>file metadata</td><td>local only</td></tr>
          </tbody>
        </table>
      </div>
      <div className="card faq">
        <Head title="FAQ" sub="" />
        <details><summary>Why does it take a few seconds?</summary><p>Your master passphrase is hardened with Argon2id (256 MiB × 4) to resist brute force. The window stays responsive and shows how long it took.</p></details>
        <details><summary>Will it damage my files?</summary><p>No — every write is verified and rolled back on any problem. Just don&apos;t delete or edit the carrier afterward.</p></details>
      </div>
    </div>
  );
}

/* ---------- CREATE KEYS (vault) ---------- */
function Keys() {
  const [master, setMaster] = useState("");
  const [path, setPath] = useState("");
  const [loading, setLoading] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; msg: string } | null>(null);
  async function run() {
    if (!path.trim()) { pushToast("Choose where to save the vault", "err"); return; }
    if (master.length < 6) { pushToast("Use a master passphrase of at least 6 characters", "err"); return; }
    setLoading(true); setRes(null);
    const t0 = performance.now();
    try {
      const msg = await invoke<string>("vault_create", { path: path.trim(), master });
      setRes({ ok: true, msg: msg + `\n\n✓ in ${((performance.now() - t0) / 1000).toFixed(1)}s` });
      pushToast("Vault created", "ok");
    } catch (e) { setRes({ ok: false, msg: "Error: " + e }); pushToast("Failed to create vault", "err"); }
    finally { setLoading(false); }
  }
  return (
    <div className="view">
      <Head title="Create your keys" sub="One click makes 3 keys and locks them in an encrypted vault. You only remember the master passphrase." />
      <div className="card">
        <Sect n={1}>Master passphrase</Sect>
        <input type="password" value={master} onChange={(e) => setMaster(e.target.value)} placeholder="you'll type this to hide & reveal" />
        <Sect n={2}>Where to save the vault</Sect>
        <PathField value={path} onChange={setPath} placeholder="choose where to save vault.umbra…" pick="save" />
        <GoBtn loading={loading} label="Generate 3 keys + vault" busy="Generating keys…" onClick={run} />
        {res && <div className={"res " + (res.ok ? "ok" : "err")}><div className="lab">Result</div><div className={"msg" + (res.ok ? "" : " err")}>{res.msg}</div></div>}
        <div className="hint">Keep the vault file <b>and</b> its master passphrase safe — together with your Umbra ID they are what recover your data. There is no reset.</div>
      </div>
    </div>
  );
}

/* ---------- HIDE ---------- */
function Hide() {
  const [input, setInput] = useState("");
  const [name, setName] = useState("");
  const [ftype, setFtype] = useState("");
  const [scheme, setScheme] = useState("unicode");
  const [target, setTarget] = useState("");
  const [host, setHost] = useState("");
  const [vaultPath, setVaultPath] = useState("");
  const [master, setMaster] = useState("");
  const [loading, setLoading] = useState(false);
  const [out, setOut] = useState<{ id: string; secs: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function onFile(v: string) {
    setInput(v);
    if (v) { const m = deriveMeta(v); setName(m.name); setFtype(m.type); }
    if (v && !target) { try { const s = await invoke<string | null>("suggested_folder"); if (s) setTarget(s); } catch {} }
  }
  async function run() {
    setLoading(true); setOut(null); setErr(null);
    const t0 = performance.now();
    try {
      const id = await invoke<string>("vault_hide", {
        input: input.trim(), name: name.trim() || "payload", ftype: ftype.trim() || "bin",
        scheme, target: target.trim(), host: host.trim() || null, vaultPath: vaultPath.trim(), master,
      });
      setOut({ id, secs: ((performance.now() - t0) / 1000).toFixed(1) }); pushToast("Hidden", "ok");
    } catch (e) { setErr("Error: " + e); pushToast("Hide failed", "err"); }
    finally { setLoading(false); }
  }

  return (
    <div className="view">
      <Head title="Hide a file" sub="Encrypt, split across 3 holders, and tuck it into a carrier." />
      <div className="card">
        <Sect n={1}>What to hide</Sect>
        <PathField value={input} onChange={onFile} placeholder="choose a file…" pick="file" />
        <div className="grid2">
          <div><label>Name (auto)</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="secret" /></div>
          <div><label>Type (auto)</label><input value={ftype} onChange={(e) => setFtype(e.target.value)} placeholder="pdf" /></div>
        </div>

        <Sect n={2}>Carrier — where it hides</Sect>
        <SearchSelect value={scheme} onChange={setScheme} options={CARRIERS} placeholder="choose a carrier…" />
        {FILE_CARRIERS.includes(scheme) && (
          <div><label>Host file to hide inside — required</label><PathField value={host} onChange={setHost} placeholder={`choose a host .${scheme === "eof-append" ? "file" : scheme} to hide inside…`} pick="file" /></div>
        )}
        <div className="warn" style={{ marginTop: 12 }}>
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" /></svg>
          <div className="t">{warnFor(scheme)}</div>
        </div>

        <Sect n={3}>Target folder</Sect>
        <PathField value={target} onChange={setTarget} placeholder="choose a folder…" pick="dir" />

        <Sect n={4}>Your vault</Sect>
        <VaultFields path={vaultPath} setPath={setVaultPath} master={master} setMaster={setMaster} />

        <GoBtn loading={loading} label="Hide file" busy="Hiding… (a few seconds)" onClick={run} />
        {out && <div className="res ok">
          <div className="lab">Umbra ID — <b>save this</b> (needed to recover · unrecoverable if lost)</div>
          <div className="idbox"><code>{out.id}</code><button className="copy" type="button" onClick={async () => { if (await copyText(out.id)) pushToast("Copied", "ok"); }}>Copy</button></div>
          <div className="elapsed">✓ hidden in {out.secs}s</div>
        </div>}
        {err && <div className="res err"><div className="lab">Result</div><div className="msg err">{err}</div></div>}
      </div>
    </div>
  );
}

/* ---------- REVEAL ---------- */
function Reveal() {
  const [id, setId] = useState("");
  const [out, setOut] = useState("");
  const [ftype, setFtype] = useState("");
  const [vaultPath, setVaultPath] = useState("");
  const [master, setMaster] = useState("");
  const [loading, setLoading] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; msg: string } | null>(null);
  async function run() {
    setLoading(true); setRes(null);
    const t0 = performance.now();
    try {
      const msg = await invoke<string>("vault_reveal", { id: id.trim(), out: out.trim(), ftype: ftype.trim(), vaultPath: vaultPath.trim(), master });
      setRes({ ok: true, msg: msg + `\n\n✓ recovered in ${((performance.now() - t0) / 1000).toFixed(1)}s` }); pushToast("Recovered", "ok");
    } catch (e) { setRes({ ok: false, msg: "Error: " + e }); pushToast("Reveal failed", "err"); }
    finally { setLoading(false); }
  }
  return (
    <div className="view">
      <Head title="Reveal a file" sub="Paste the ID, choose your vault + file type, and recover." />
      <div className="card">
        <Sect n={1}>The secret ID</Sect>
        <input value={id} onChange={(e) => setId(e.target.value)} placeholder="UMB1-..." />
        <div className="grid2">
          <div><label>Save recovered file to</label><PathField value={out} onChange={setOut} placeholder="choose where to save…" pick="save" /></div>
          <div><label>File type</label><input value={ftype} onChange={(e) => setFtype(e.target.value)} placeholder="pdf" /></div>
        </div>
        <Sect n={2}>Your vault</Sect>
        <VaultFields path={vaultPath} setPath={setVaultPath} master={master} setMaster={setMaster} />
        <GoBtn loading={loading} label="Recover file" busy="Recovering… (a few seconds)" onClick={run} />
        {res && <div className={"res " + (res.ok ? "ok" : "err")}><div className="lab">Result</div><div className={"msg" + (res.ok ? "" : " err")}>{res.msg}</div></div>}
      </div>
    </div>
  );
}

/* ---------- SCAN ---------- */
function Scan() {
  const [path, setPath] = useState("");
  const [loading, setLoading] = useState(false);
  const [rep, setRep] = useState<Report | null>(null);
  const [err, setErr] = useState<string | null>(null);
  async function run() {
    setLoading(true); setRep(null); setErr(null);
    try { setRep(await invoke<Report>("scan", { path: path.trim() })); } catch (e) { setErr("Error: " + e); pushToast("Scan failed", "err"); }
    finally { setLoading(false); }
  }
  const order: Record<string, number> = { High: 3, Medium: 2, Low: 1, Info: 0 };
  return (
    <div className="view">
      <Head title="Scan" sub="Check any file or folder for signs of hidden data." />
      <div className="card">
        <label>File or folder</label>
        <div className="ig">
          <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="choose a file or folder…" />
          <button className="browse" type="button" onClick={async () => { const p = await pickPath("file"); if (p) setPath(p); }}>{I.file}File</button>
          <button className="browse" type="button" onClick={async () => { const p = await pickPath("dir"); if (p) setPath(p); }}>{I.folder}Folder</button>
        </div>
        <GoBtn loading={loading} label="Scan" busy="Scanning…" onClick={run} />
        {err && <div className="res err"><div className="msg err">{err}</div></div>}
        {rep && <div className="res"><div className="lab">Findings</div>
          {rep.findings.length === 0 ? <div className="empty">✓ nothing suspicious found.</div> :
            [...rep.findings].sort((a, b) => order[b.severity] - order[a.severity]).map((f, i) => (
              <div className="finding" key={i}><span className={"sev " + f.severity}>{f.severity.toUpperCase()}</span>
                <div><div className="fcar">{f.carrier}</div><div className="fdet">{f.detail}</div><div className="floc">{f.location}</div></div></div>
            ))}
        </div>}
      </div>
    </div>
  );
}
