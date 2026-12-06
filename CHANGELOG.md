# Changelog

## Unreleased

- Silent mode now double-forks a detached judge before replacing the shim process with `exec` of the real binary, so `$!` and signals go straight to the command. With no sealed host ancestor, shims fall back to `/etc/spotter-sh/config.toml` (built-in default `silent`). Pass rows from build tools (`make`, `ninja`, `cargo`, compilers) are skipped, silent logging skips cleanly when `HOME` is unset, and rotated silent-log segments are kept for 365 days by default.
- Added `install --refresh` (atomic relink, stale-shim pruning, and idempotent `.state` stamps), `doctor` `shim-set` validation, and shim-only `PATH` loop protection in `resolveReal`.
- Added Layer 1 and Layer 2 coverage improvements: unknown-command path filtering (A0), read-only tool allowlist on protected paths (A5), recursive `.git` tree deletion catches (A1), unquoted variable catches on recursive `rm` and deleting `find` (A2) evaluated after literal variable assignments, `ssh`/`scp` remote script and heredoc inspection, extra-catalog destructive commands (`apt`/`dnf`/`yum` remove/purge, `certbot` delete/revoke, `gh repo delete`, `gh api -X DELETE`, `umount`), and log-only remote/Windows tool logging via `spotter-sh note-tool` and `hook.NoteTool`.
- Reduced false positives: tightening `chmod` on non-node protected paths, `setfacl` flag parsing, `cp -n` non-clobber handling, pathspec-scoped `git checkout`/`git restore`, interpreter source judged by delete calls rather than as shell, and `go test` live-log isolation.
- Added native Go fuzz tests and regression seed corpora for Layer 1 (`FuzzScanAt`, `FuzzCommandWords`, `FuzzScanWindows`) and Layer 2 (`FuzzDecide`, `FuzzLexSQL`, `FuzzParseFind`), along with expanded unit and end-to-end tests.

## 0.1.0

The command, module, and directory are `spotter-sh`. The display name is Shell Spotter. Environment variables are `SPOTTER_SH_*`. An older `SHELLSPOTTER_*` name still applies when the new name is unset.

Invoked fork bombs fed through printf, eval, or command/builtin/env are a hard block, including a called mutual recursion. A quoted or escaped tilde is a literal name, and `${name:?}` does not become the home directory when the name is unset. An expanded list longer than the bulk threshold is a catch even with `-r`. `find | xargs rm` is counted, and `ls /` piped through sed or awk into `xargs rm -rf` is the same hard block.

Silent mode is the documented default. It logs every shimmed command, including passes, and does not block or alert. Enforce mode is unchanged. `spotter-sh report` summarizes the silent log so you can decide when to switch.

First build of the PATH-shim spotter: Layer 1 hard blocks, Layer 2 argv checks, hook socket, one-time codes, database lexer, git and infra packs, and a host approval hook.
