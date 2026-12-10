"use client";

import { useEffect, useState, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";

/* ---------- types ---------- */
type Finding = { location: string; carrier: string; severity: "High" | "Medium" | "Low" | "Info"; detail: string };
type Report = { target: string; findings: Finding[] };
type Holder = { keyPath: string; passphrase: string };
type View = "howto" | "keys" | "hide" | "reveal" | "scan";

/* ---------- tiny icons ---------- */
const I = {
  eye: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /></svg>,
  hide: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" /><circle cx="12" cy="12" r="3" /><path d="M4 4l16 16" /></svg>,
  key: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="8" cy="15" r="4" /><path d="M10.8 12.2 20 3m-3 3 2 2" /></svg>,
  search: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><circle cx="11" cy="11" r="7" /><path d="m21 21-4.3-4.3" /></svg>,
  book: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20" /><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2Z" /></svg>,
  file: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M13 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z" /><path d="M13 2v7h7" /></svg>,
  folder: <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z" /></svg>,
};

/* ---------- toasts ---------- */
let pushToast: (m: string, k?: "ok" | "err") => void = () => {};

export default function App() {
  const [view, setView] = useState<View>("howto");
  const [toasts, setToasts] = useState<{ id: number; m: string; k: string }[]>([]);
  useEffect(() => {
    pushToast = (m, k = "ok") => {
      const id = Date.now() + Math.random();
      setToasts((t) => [...t, { id, m, k }]);
      setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), 3400);
    };
  }, []);

  const nav: { v: View; label: string; icon: ReactNode }[] = [
    { v: "howto", label: "How to use", icon: I.book },
    { v: "keys", label: "Holder keys", icon: I.key },
    { v: "hide", label: "Hide", icon: I.hide },
    { v: "reveal", label: "Reveal", icon: I.eye },
    { v: "scan", label: "Scan", icon: I.search },
  ];

  return (
    <div className="app">
      <aside className="side">
        <div className="brand">
          <div className="mark"><svg viewBox="0 0 24 24" fill="none"><path d="M12 3C7 3 3 7 3 12h3a6 6 0 0 1 12 0h3c0-5-4-9-9-9Z" fill="#0b1020" /><circle cx="12" cy="13" r="3.2" fill="#0b1020" /></svg></div>
          <div><h1>umbra</h1><div className="sub">hidden in the gaps</div></div>
        </div>
        {nav.map((n) => (
          <div key={n.v} className={"nav" + (view === n.v ? " on" : "")} onClick={() => setView(n.v)}>
            {n.icon}{n.label}
          </div>
        ))}
        <div className="sp" />
        <div className="note">Post-quantum · 3-holder · multi-carrier.<br />Research &amp; authorized use only.</div>
      </aside>

      <main className="main">
        {view === "howto" && <HowTo go={setView} />}
        {view === "keys" && <Keys />}
        {view === "hide" && <Hide />}
        {view === "reveal" && <Reveal />}
        {view === "scan" && <Scan />}
      </main>

      <div className="toasts">
        {toasts.map((t) => <div key={t.id} className={"toast " + t.k}>{t.m}</div>)}
      </div>
    </div>
  );
}

/* ---------- shared bits ---------- */
function Head({ title, sub }: { title: string; sub: string }) {
  return <div className="head"><h2>{title}</h2><p>{sub}</p></div>;
}

function PathField({ value, onChange, placeholder, pick }: {
  value: string; onChange: (v: string) => void; placeholder: string; pick: "file" | "dir" | "save";
}) {
  async function browse() {
    try {
      let p: string | null = null;
      if (pick === "save") p = (await saveDialog()) as string | null;
      else { const r = await openDialog({ directory: pick === "dir", multiple: false }); p = Array.isArray(r) ? r[0] : (r as string | null); }
      if (p) onChange(p);
    } catch (e) { pushToast(String(e), "err"); }
  }
  return (
    <div className="ig">
      <input value={value} placeholder={placeholder} onChange={(e) => onChange(e.target.value)} />
      <button className="browse" onClick={browse} type="button">
        {pick === "dir" ? I.folder : I.file}{pick === "save" ? "Save as" : pick === "dir" ? "Folder" : "File"}
      </button>
    </div>
  );
}

function HolderInputs({ kind, holders, set }: {
  kind: "pub" | "sec"; holders: Holder[]; set: (h: Holder[]) => void;
}) {
  function upd(i: number, patch: Partial<Holder>) { set(holders.map((h, j) => (j === i ? { ...h, ...patch } : h))); }
  async function browse(i: number) {
    try { const r = await openDialog({ multiple: false }); const p = Array.isArray(r) ? r[0] : (r as string | null); if (p) upd(i, { keyPath: p }); }
    catch (e) { pushToast(String(e), "err"); }
  }
  return (
    <div className="holders">
      {holders.map((h, i) => (
        <div className="holder" key={i}>
          <h4>HOLDER {i + 1}</h4>
          <label>{kind === "pub" ? "public" : "secret"} key file</label>
          <div className="ig">
            <input value={h.keyPath} placeholder={`holder${i + 1}.${kind}`} onChange={(e) => upd(i, { keyPath: e.target.value })} />
            <button className="browse" type="button" onClick={() => browse(i)} title="Browse">{I.file}</button>
          </div>
          <label>passphrase</label>
          <input type="password" value={h.passphrase} placeholder="••••••" onChange={(e) => upd(i, { passphrase: e.target.value })} />
        </div>
      ))}
    </div>
  );
}

function GoBtn({ loading, label, busy, onClick }: { loading: boolean; label: string; busy: string; onClick: () => void }) {
  return (
    <button className="btn" disabled={loading} onClick={onClick} type="button">
      {loading ? <><span className="spin" />{busy}</> : <>{I.hide}{label}</>}
    </button>
  );
}

async function copyText(txt: string) {
  try { await navigator.clipboard.writeText(txt); return true; } catch { return false; }
}

const FILE_CARRIERS = ["eof-append", "png", "zip", "pdf"];
const FS_CARRIERS = ["xattr", "timestamps", "ntfs-ads"];
function warnFor(scheme: string): ReactNode {
  if (FS_CARRIERS.includes(scheme))
    return <>This carrier spreads data across the <b>files in the target folder</b>. <b>Deleting, moving, renaming, editing, or re-saving ANY file in that folder will corrupt or permanently destroy the hidden data.</b></>;
  if (FILE_CARRIERS.includes(scheme))
    return <>The data lives inside the <b>host file</b>. <b>Deleting, moving, or re-saving that file destroys the hidden data.</b></>;
  return <>A carrier note file is created in the folder. <b>Deleting or editing it destroys the hidden data.</b></>;
}

/* ---------- HOW TO USE ---------- */
function HowTo({ go }: { go: (v: View) => void }) {
  return (
    <div className="view">
      <Head title="How to use umbra" sub="Hide a file across an unconventional carrier, protected by 3 holders and a secret ID." />
      <div className="card">
        <div className="steps">
          <div className="step"><div className="n">1</div><h3>Make holder keys</h3><p>Go to <b>Holder keys</b> and generate a keypair for each of your 3 holders. Each gets a <code>.pub</code> (shareable) and a <code>.sec</code> (keep private), plus a passphrase you choose at hide/reveal time.</p></div>
          <div className="step"><div className="n">2</div><h3>Hide a file</h3><p>In <b>Hide</b>, pick the file, a carrier, and a target folder. For file carriers (png/zip/pdf/eof) also pick a host file. You get an <code>UMB1-…</code> ID — <b>save it</b>.</p></div>
          <div className="step"><div className="n">3</div><h3>Keep it safe</h3><p>Recovery needs <b>4 things</b>: the ID, all 3 holder keys, their passphrases, and the file type. Lose any one and the data is gone — that is by design.</p></div>
          <div className="step"><div className="n">4</div><h3>Reveal or scan</h3><p>Use <b>Reveal</b> with the ID + keys + type to recover the file. Use <b>Scan</b> to check any file or folder for signs of hidden data.</p></div>
        </div>
        <button className="cta" onClick={() => go("keys")} type="button">{I.key} Start — make holder keys</button>
      </div>

      <div className="card">
        <Head title="Carriers" sub="Where the data hides. Robust = survives copying/emailing the file." />
        <table className="carriers">
          <thead><tr><th>Carrier</th><th>Hides in</th><th>Durability</th><th>OS</th></tr></thead>
          <tbody>
            <tr><td><code>unicode</code></td><td>zero-width characters in text</td><td>text copy/paste</td><td>all</td></tr>
            <tr><td><code>eof-append</code></td><td>bytes after a file&apos;s end</td><td>robust</td><td>all</td></tr>
            <tr><td><code>png</code></td><td>a private PNG chunk</td><td>robust</td><td>all</td></tr>
            <tr><td><code>zip</code></td><td>the ZIP comment</td><td>robust</td><td>all</td></tr>
            <tr><td><code>pdf</code></td><td>a PDF update object</td><td>robust</td><td>all</td></tr>
            <tr><td><code>xattr</code></td><td>extended attributes</td><td>local</td><td>mac/linux</td></tr>
            <tr><td><code>timestamps</code></td><td>nanosecond mtimes</td><td>fragile</td><td>all</td></tr>
            <tr><td><code>ntfs-ads</code></td><td>NTFS streams</td><td>local</td><td>windows</td></tr>
          </tbody>
        </table>
      </div>

      <div className="card faq">
        <Head title="FAQ" sub="" />
        <details><summary>Why does hiding take a few seconds?</summary><p>umbra hardens your passphrases with Argon2id (256 MiB × 4) for each of the 3 holders. That cost is intentional — it makes brute-forcing infeasible. The window stays responsive while it works.</p></details>
        <details><summary>What if I lose the Umbra ID?</summary><p>The data is unrecoverable. The ID is a required 4th-factor secret: even all 3 holders cannot decrypt without it.</p></details>
        <details><summary>Will this corrupt my files?</summary><p>No — every write is verify-or-rollback: a file is only changed if the hidden data round-trips and the carrier stays valid. But don&apos;t delete or edit the carrier files afterward (see the warning on the Hide screen).</p></details>
        <details><summary>Is it safe to share?</summary><p>For research and authorized use only. Hiding data to evade monitoring on systems you don&apos;t control may be illegal.</p></details>
      </div>
    </div>
  );
}

/* ---------- KEYS ---------- */
function Keys() {
  const [name, setName] = useState("holder1");
  const [dir, setDir] = useState("");
  const [loading, setLoading] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; msg: string } | null>(null);
  async function run() {
    setLoading(true); setRes(null);
    try {
      const r = await invoke<{ public: string; secret: string }>("generate_holder", { name: name.trim() || "holder", outDir: dir.trim() || "." });
      setRes({ ok: true, msg: `public: ${r.public}\nsecret: ${r.secret}` }); pushToast("Keypair generated", "ok");
    } catch (e) { setRes({ ok: false, msg: "Error: " + e }); pushToast("Keygen failed", "err"); }
    finally { setLoading(false); }
  }
  return (
    <div className="view">
      <Head title="Holder keys" sub="Generate a post-quantum (ML-KEM-1024) keypair per holder." />
      <div className="card">
        <div className="grid2">
          <div><label>Name</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="holder1" /></div>
          <div><label>Output folder</label><PathField value={dir} onChange={setDir} placeholder="choose a folder…" pick="dir" /></div>
        </div>
        <GoBtn loading={loading} label="Generate keypair" busy="Generating…" onClick={run} />
        {res && <div className={"res " + (res.ok ? "ok" : "err")}><div className="lab">Created</div><div className={"msg" + (res.ok ? "" : " err")}>{res.msg}</div></div>}
        <div className="hint">Creates <b>&lt;name&gt;.pub</b> (shareable) and <b>&lt;name&gt;.sec</b> (keep private). Make one per holder (holder1, holder2, holder3).</div>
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
  const [holders, setHolders] = useState<Holder[]>([{ keyPath: "", passphrase: "" }, { keyPath: "", passphrase: "" }, { keyPath: "", passphrase: "" }]);
  const [loading, setLoading] = useState(false);
  const [id, setId] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  async function suggest() {
    if (target) return;
    try { const s = await invoke<string | null>("suggested_folder"); if (s) setTarget(s); } catch {}
  }
  async function run() {
    setLoading(true); setId(null); setErr(null);
    try {
      const token = await invoke<string>("hide", {
        input: input.trim(), name: name.trim() || "payload", ftype: ftype.trim() || "bin",
        scheme, target: target.trim(), host: host.trim() || null,
        holders: holders.filter((h) => h.keyPath.trim()),
      });
      setId(token); pushToast("Hidden — Umbra ID generated", "ok");
    } catch (e) { setErr("Error: " + e); pushToast("Hide failed", "err"); }
    finally { setLoading(false); }
  }
  const needHost = FILE_CARRIERS.includes(scheme);

  return (
    <div className="view">
      <Head title="Hide a file" sub="Encrypt, split across 3 holders, and scatter into a carrier." />
      <div className="card">
        <div className="warn">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"><path d="M12 9v4m0 4h.01M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z" /></svg>
          <div className="t">{warnFor(scheme)}</div>
        </div>
        <label>File to hide</label>
        <PathField value={input} onChange={setInput} placeholder="choose a file…" pick="file" />
        <div className="grid2">
          <div><label>Name</label><input value={name} onChange={(e) => setName(e.target.value)} placeholder="secret" /></div>
          <div><label>File type</label><input value={ftype} onChange={(e) => setFtype(e.target.value)} placeholder="pdf" /></div>
        </div>
        <div className="grid2">
          <div><label>Carrier</label>
            <select value={scheme} onChange={(e) => setScheme(e.target.value)}>
              <option value="unicode">unicode — zero-width text (self-contained)</option>
              <option value="eof-append">eof-append — after a file&apos;s end (robust)</option>
              <option value="png">png — private PNG chunk (robust)</option>
              <option value="zip">zip — archive comment (robust)</option>
              <option value="pdf">pdf — PDF incremental update</option>
              <option value="xattr">xattr — file attributes (mac/linux)</option>
              <option value="timestamps">timestamps — file mtimes (fragile)</option>
              <option value="ntfs-ads">ntfs-ads — NTFS streams (windows)</option>
            </select>
          </div>
          <div onClick={suggest}><label>Target folder</label><PathField value={target} onChange={setTarget} placeholder="choose a folder…" pick="dir" /></div>
        </div>
        {needHost && <div><label>Host file (for eof-append / png / zip / pdf)</label><PathField value={host} onChange={setHost} placeholder="choose a host file…" pick="file" /></div>}
        <HolderInputs kind="pub" holders={holders} set={setHolders} />
        <GoBtn loading={loading} label="Hide & generate Umbra ID" busy="Hiding… (a few seconds)" onClick={run} />
        {id && <div className="res ok"><div className="lab">Umbra ID — store this safely (required to recover · unrecoverable if lost)</div>
          <div className="idbox"><code>{id}</code><button className="copy" type="button" onClick={async () => { if (await copyText(id)) pushToast("Umbra ID copied", "ok"); }}>Copy</button></div>
          <div className="hint">{warnFor(scheme)}</div></div>}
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
  const [holders, setHolders] = useState<Holder[]>([{ keyPath: "", passphrase: "" }, { keyPath: "", passphrase: "" }, { keyPath: "", passphrase: "" }]);
  const [loading, setLoading] = useState(false);
  const [res, setRes] = useState<{ ok: boolean; msg: string } | null>(null);
  async function run() {
    setLoading(true); setRes(null);
    try {
      const msg = await invoke<string>("reveal", { id: id.trim(), out: out.trim(), ftype: ftype.trim(), holders: holders.filter((h) => h.keyPath.trim()) });
      setRes({ ok: true, msg }); pushToast("File recovered", "ok");
    } catch (e) { setRes({ ok: false, msg: "Error: " + e }); pushToast("Reveal failed", "err"); }
    finally { setLoading(false); }
  }
  return (
    <div className="view">
      <Head title="Reveal a file" sub="Recover with the Umbra ID + all 3 holder keys + the declared file type." />
      <div className="card">
        <label>Umbra ID</label>
        <input value={id} onChange={(e) => setId(e.target.value)} placeholder="UMB1-..." />
        <div className="grid2">
          <div><label>Output path</label><PathField value={out} onChange={setOut} placeholder="choose where to save…" pick="save" /></div>
          <div><label>File type</label><input value={ftype} onChange={(e) => setFtype(e.target.value)} placeholder="pdf" /></div>
        </div>
        <HolderInputs kind="sec" holders={holders} set={setHolders} />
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
  async function pick(kind: "file" | "dir") {
    try { const r = await openDialog({ directory: kind === "dir", multiple: false }); const p = Array.isArray(r) ? r[0] : (r as string | null); if (p) setPath(p); } catch (e) { pushToast(String(e), "err"); }
  }
  async function run() {
    setLoading(true); setRep(null); setErr(null);
    try { const r = await invoke<Report>("scan", { path: path.trim() }); setRep(r); } catch (e) { setErr("Error: " + e); pushToast("Scan failed", "err"); }
    finally { setLoading(false); }
  }
  const order: Record<string, number> = { High: 3, Medium: 2, Low: 1, Info: 0 };
  return (
    <div className="view">
      <Head title="Scan" sub="Steganalysis — look for signs of hidden data in a file or folder." />
      <div className="card">
        <label>File or folder path</label>
        <div className="ig">
          <input value={path} onChange={(e) => setPath(e.target.value)} placeholder="choose a file or folder…" />
          <button className="browse" type="button" onClick={() => pick("file")}>{I.file}File</button>
          <button className="browse" type="button" onClick={() => pick("dir")}>{I.folder}Folder</button>
        </div>
        <GoBtn loading={loading} label="Scan" busy="Scanning…" onClick={run} />
        {err && <div className="res err"><div className="msg err">{err}</div></div>}
        {rep && <div className="res"><div className="lab">Findings</div>
          {rep.findings.length === 0 ? <div className="empty">✓ No signs of hidden data found.</div> :
            [...rep.findings].sort((a, b) => order[b.severity] - order[a.severity]).map((f, i) => (
              <div className="finding" key={i}><span className={"sev " + f.severity}>{f.severity.toUpperCase()}</span>
                <div><div className="fcar">{f.carrier}</div><div className="fdet">{f.detail}</div><div className="floc">{f.location}</div></div>
              </div>
            ))}
        </div>}
        <div className="hint">Heuristic triage: flags umbra signatures and generic anomalies (appended data, zero-width chars, extended attributes, PNG/ZIP markers, timestamp clustering).</div>
      </div>
    </div>
  );
}
