# umbra GUI — Next.js + React + Tauri v2

A desktop app over `umbra_core`: generate holder keys, hide a file across a
carrier, reveal it, scan for hidden data — with a built-in **How to use** guide.

The frontend is **Next.js (App Router, static export) + React + TypeScript**; the
backend is **Tauri v2** (Rust) calling the same `umbra_core` the CLI uses.

## Prerequisites

1. **Rust** (`rustup`) and **Node.js 18+** (`node`, `npm`).
2. **Tauri v2 system deps** for your OS: https://v2.tauri.app/start/prerequisites/
   (macOS: just the Xcode command-line tools — `xcode-select --install`).
3. **Tauri CLI:** `cargo install tauri-cli --version "^2"`

## Run (dev)

```bash
cd gui
npm install          # once
cargo tauri dev      # runs `npm run dev` (Next on :3000) and opens the window
```

`cargo tauri dev` launches the Next.js dev server (hot reload) and the Tauri
window together — configured via `beforeDevCommand` + `devUrl` in
`src-tauri/tauri.conf.json`.

## Build a desktop bundle

```bash
cd gui
npm install
cargo tauri build    # runs `npm run build` (static export to ./out) then packages
```

> The first build compiles Tauri + WebKit once (a few minutes), then it's cached.

## Why the app no longer freezes

The crypto-heavy commands (`hide`, `reveal`) run Argon2id several times (256 MiB
× 4 each) — a few seconds of work. They're now **async** and offload to a
blocking thread (`spawn_blocking`), so the UI thread never blocks. The React UI
shows a spinner ("Hiding… a few seconds") while it runs, so it's clearly working
rather than frozen.

## Project layout

```
gui/
├── app/            # Next.js App Router (layout, page, global styles)
│   ├── page.tsx    # the whole UI: How-to, Keys, Hide, Reveal, Scan
│   └── globals.css
├── package.json · next.config.mjs · tsconfig.json
├── out/            # static export (generated; gitignored)
└── src-tauri/      # Tauri v2 Rust app (commands + capabilities + icons)
```

## Troubleshooting

- **`tauri: command not found`** → `cargo install tauri-cli --version "^2"`.
- **Blank window** → ensure `src-tauri/capabilities/default.json` grants
  `core:default` + `dialog:default` to the `main` window.
- **Native pickers do nothing** → the `tauri-plugin-dialog` crate (Rust) and
  `@tauri-apps/plugin-dialog` (JS) must both be present; they are.
- **`cargo tauri dev` errors about the frontend** → run `npm install` first.
