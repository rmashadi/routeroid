# Changelog
## 0.4.0
- **Automatic internal-host detection:** after you pick the app(s), routeroid scans their APK (dex, Flutter `libapp.so`,
  assets) for hostnames, keeps those that match the scope guard and that the *phone* cannot resolve, and adds hostnames the
  app already failed to resolve in logcat. No more typing hostnames by hand (you just confirm).
- Pressing `t` in a session re-checks logcat for `Failed host lookup` / `UnknownHostException` and offers to map the host.
- A remembered selection with no hosts is re-checked instead of silently reused.
## 0.3.0
- **Terminal UI:** ASCII banner, `[+] [*] [!] [x] [~]` log levels, coloured status marks, coloured prompts and a spinner
  while waiting for a device. Plain output when stdout is not a terminal.
- New options: `--no-color`, `--no-banner`, `--demo` (preview without a device); honours `NO_COLOR`, `ROUTEROID_COLOR=always`.
- `SIGPIPE` is handled, so `routeroid ... | head` no longer prints a traceback.
## 0.2.1
- **Fix:** keystrokes typed while routeroid was running an `adb` command could be swallowed (child processes
  inherited stdin and `adb shell` consumed it), so commands such as `t` or `q` were sometimes ignored in interactive mode.
## 0.2.0
- **Interactive mode** (run with no command): detects the device on USB plug-in, lists third-party apps, lets you pick one
  or more (numbers/ranges, text filter, foreground app), asks for internal hosts only when needed, confirms authorization,
  installs the redirect and keeps it healthy.
- **Remembers the selection per device** (`~/.config/routeroid/state.json`) and re-applies it automatically after an
  unplug/re-plug or reboot.
- `--package` is repeatable; `--host` is optional (public hosts need no hosts mapping).
- Warns when the proxy CA is not in the phone's system trust store (needs `openssl` on the laptop).
- Helpful hints for `unauthorized` / `offline` devices; unified stdin reader (no lost input between prompts and commands).
- `ROUTEROID_DEBUG=1` logs received session commands.
## 0.1.0
- First release: `setup`, `status`, `watch`, `test`, `teardown`.
- Per-UID DNAT to a loopback proxy port, `adb reverse` over USB, `hosts` bind-mount with the original content preserved.
- `watch` mode re-applies missing pieces (reboot, USB re-plug, deleted rules) and can fail open.
- Scope guard (`--scope-regex`, `--allow-any-host`).
- Optional Magisk module template to keep the proxy CA in the system trust store across reboots.
