# umbra GUI (Tauri v2)

A desktop front-end over `umbra_core`: generate holder keys, hide a file across a
carrier (get an Umbra ID), reveal a file, all from a simple UI.

## Prerequisites

1. **Rust toolchain** (`rustup`).
2. **Tauri v2 system dependencies** for your OS (WebKit/GTK on Linux, WebView2 on
   Windows; macOS needs Xcode command-line tools):
   https://v2.tauri.app/start/prerequisites/
3. **The Tauri CLI** (this is what "tauri: command not found" means — it isn't
   installed yet):
   ```bash
   cargo install tauri-cli --version "^2"
   ```

No Node/npm is required — the frontend is a single static `dist/index.html`
(served via Tauri's `withGlobalTauri`), and the app ships a `capabilities/`
definition so the webview can call the Rust commands.

## Run (dev)

```bash
cd gui
cargo tauri dev        # needs the Tauri CLI from step 3
```

If you don't want the CLI, run the binary crate directly (it embeds the static
frontend at build time):

```bash
cd gui/src-tauri
cargo run
```

### Troubleshooting

- **`tauri: command not found`** → install the CLI (step 3), or use `cargo run`.
- **Window opens but is blank / commands do nothing** → ensure
  `src-tauri/capabilities/default.json` exists (it grants `core:default` to the
  `main` window) and that the window label in `tauri.conf.json` is `main`.
- **First build is slow** → Tauri + WebKit compile once, then it's cached.

## Build a bundle

Set `bundle.active` to `true` in `src-tauri/tauri.conf.json`, add icons under
`src-tauri/icons/`, then:

```bash
cd gui
cargo tauri build
```

## Notes

- Paths are typed in directly. To add native file/folder pickers, add the
  `tauri-plugin-dialog` plugin and wire it into the inputs.
- The GUI calls the same `umbra_core` code paths the CLI and tests exercise, so
  behavior (encryption, 3-holder sealing, carriers, registry) is identical.
