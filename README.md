# GDB & LLDB Config Auditor for VS Code

Inspect `.gdbinit`, `gdbinit`, `.gdbearlyinit`, `gdb.conf`, `.lldbinit`, `lldbinit` and `lldb.cfg` files offline with zero network calls. Works natively in Cursor, Windsurf, VSCodium, Trae, and VS Code, including air-gapped environments. Native C, C++ and Rust debugger init files often set `auto-load safe-path /` or `target.load-cwd-lldbinit true` (allowing arbitrary code execution when debugging untrusted repositories), connect to non-loopback `gdb-remote` targets in cleartext, pipe `curl | sh` in shell hooks, pull `debuginfod` symbols over plaintext `http://`, suppress `SIGSEGV` crash stops, or leak secrets in `set env` directives. This extension parses GDB and LLDB init configs locally in plain JavaScript without spawning `gdb`, `lldb` or any external binary.

![GDB & LLDB Config Auditor showing parsed debugger settings, auto-load policies, remote targets and security findings](https://github.com/theluckystrike/zovo-gdb-lldb-config-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- GDB init and config files (`.gdbinit`, `gdbinit`, `.gdbearlyinit`, `gdb.conf`).
- LLDB init and config files (`.lldbinit`, `lldbinit`, `lldb.cfg`).

## The free part

- Summary bar shows debugger format, setting/command count, auto-load/remote policy count and findings.
- Config table lists every parsed `set`, `settings set`, `add-auto-load-safe-path`, `command script import`, `target extended-remote`, `handle` and `shell` directive with scope, value and risk status.
- Settings & Commands view highlights debugger options, signal handlers, aliases, breakpoints and custom macros.
- Policies & Scripts view lists auto-load safe paths, remote targets, Python script imports, environment variables and shell hooks.
- Findings view flags wildcard `auto-load safe-path /`, `target.load-cwd-lldbinit true`, cleartext non-loopback remote targets, `curl | sh` shell hooks, hardcoded `set env` secrets, relative `./` script imports, global ASLR disable, `/tmp` symbol paths, plaintext `http://` debuginfod URLs and suppressed `SIGSEGV` signals.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown security and safety audit for one `.gdbinit`, `.lldbinit` or debugger config file or a folder, compare two GDB or LLDB configs in Markdown, or export Markdown and CSV inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Systems, embedded and security engineers share `.gdbinit` and `.lldbinit` files across workstations, containers and target boards. A local auditor puts wildcard auto-load RCE risks, cleartext remote targets, relative Python imports and suppressed crash handlers on one screen without launching a debugger.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-gdb-lldb-config-auditor/](https://vscode.zovo.one/extensions/zovo-gdb-lldb-config-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

## Related Offline Zovo Tools

- [Clangd & vcpkg Config Viewer](https://open-vsx.org/extension/zovo/zovo-clangd-vcpkg-viewer)
- [CMake & Meson Build Viewer](https://open-vsx.org/extension/zovo/zovo-cmake-meson-build-viewer)
- [ELF & PE Binary Viewer](https://open-vsx.org/extension/zovo/zovo-elf-pe-viewer)
