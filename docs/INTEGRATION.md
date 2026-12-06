# Integration

## Go

```go
hook.Serve(ctx, socketPath, handler)
```

`OnCatch` blocks until the host returns `proceed`, `cancel`, or `ask_human`. An error or a dropped connection is cancel. A non-approvable hard block (`!Approve`) and a restricted catch cannot proceed. A handler that also implements `hook.TreeHandler` (`OnSeal`, `OnCovered`) binds one approval to the calling process tree using socket peer credentials (`SO_PEERCRED`) and `hook.InTree`.

`hook.RegisterProtected` and `hook.RegisterPack` add rules in-process. `hook.Logging`, `hook.Policy`, and `hook.Chain` are middleware. `hook.SealHost`, `hook.ConfiguredMode`, `hook.NoteScript`, `hook.NoteTool`, `hook.WriteTool`, `hook.Precheck`, and `hook.PrecheckAt` support host-side mode sealing, silent logging, and Layer-1 checks.

The host does not wrap or re-exec commands through a Go helper. The shims live on PATH inside the shell.

## Adapters

`spotter-sh precheck --adapter claude|cursor|codex|generic` reads the command and does not rewrite it. Adapter mode always evaluates Layer 1 directly (plain `spotter-sh precheck` without `--adapter` logs and exits 0 in silent mode, or exits `0 / 120 / 121` in enforce mode, and `122` on stdin read error).

- generic: exit 0 (allow) / 123 (ask) / 121 (deny)
- claude and cursor: JSON allow/ask/deny, exit 2 on deny (0 on allow/ask)
- codex: JSON on stdout, exit 0

## hook_command

The root-owned config may set `hook_command` (used when `SPOTTER_SH_HOOK` is unset). The spotter writes the catch JSON to the program's stdin and reads a decision JSON from stdout.

## Silent mode

`mode` is a Shell Spotter setting (`silent` or `enforce`), independent of any one host. Seal it on the process that starts the shell (`SPOTTER_SH_HOST=1` and `SPOTTER_SH_MODE`), or set it in `/etc/spotter-sh/config.toml`. The older `SHELLSPOTTER_*` names still work when the new name is unset. While the mode is silent, the host does not need to pause, notify, or open a catch. The shim logs the would-be verdict on its own. The record can carry the session, the turn, the surface, the sender, a trust level (`admin`, `trusted`, `untrusted`, or `none`), and a host-configured bypass reason (`SPOTTER_SH_BYPASS`, which relabels catches as `verdict: "bypassed"` and never bypasses hard blocks) when the host exports them for that command. Hosts can also log remote or external tool commands (such as `aws-ssm` or `remote-cmd`) via `hook.NoteTool` or `spotter-sh note-tool` (always log-only, `layer: "tool"`).

## Harness

A harness prepends the shim directory to `PATH` for the agent shell only, exports `SPOTTER_SH_HOOK`, and calls `spotter-sh precheck` before a command runs. Exit 120 is an approvable catch. Exit 121 is a hard block and is not run. Silent mode is the default: the command runs, and the spotter only writes a log. A worked example is in [examples/harness-wiring](../examples/harness-wiring/). Agent-facing wording is in [examples/prompts](../examples/prompts/).

The older `SHELLSPOTTER_HOOK` name is accepted when `SPOTTER_SH_HOOK` is unset. The host does not edit the command string. While mode is silent, the host does not pause and does not ask for a decision. The command runs.
