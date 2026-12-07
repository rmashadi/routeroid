<p align="center">
  <img src="assets/banner.jpg" alt="routeroid — Mobile Pentesting &amp; Security Toolkit" width="100%">
</p>

# routeroid

> Plug in your phone, pick an app, intercept its HTTPS traffic. Over USB, from any network.

Route **any Android app's HTTPS traffic to your intercepting proxy (Burp Suite or similar) over USB**, even when the
app ignores the system proxy (Flutter and some native stacks) and even when the phone is on a different network than
your laptop.

> **For authorized security testing only.** Only intercept apps and hosts you are explicitly permitted to test.
> routeroid asks for confirmation before it redirects anything and has a scope guard (see [Safety](#safety)), but you
> are responsible for how you use it.

## Interactive mode (just run it)

```bash
python3 routeroid.py                      # or: python3 routeroid.py --proxy-port 8081
```

1. **Detects the phone** as soon as you plug it in (and tells you if it is `unauthorized` or `offline`).
2. **Lists the third-party apps** installed on it. Pick with numbers (`1,3-4`), type text to filter, or `f` for the app
   that is in the foreground right now.
3. **Detects internal hostnames by itself** (VPN-only test environments): it scans the app's APK for hostnames the phone
   cannot resolve and reads logcat for failed lookups, then asks you to confirm. `--host` still works to force one.
4. Asks you to **confirm you are authorized**, then installs the redirect, shows a status, and keeps it healthy.
5. **Remembers your choice per device.** Unplug and re-plug (or reboot the phone): routeroid re-applies the same
   selection automatically, no questions asked.

```
$ python3 routeroid.py
[10:02:11] INFO  Device connected: ABC123  Pixel 3  Android 12  root=yes

Third-party apps (3/46):
    1) com.example.bank
    2) com.example.notes
    3) org.example.shop
Select app(s) [numbers (1,3-4) | text to filter | f=foreground app | a=all | q=quit]: 1,3
Internal hosts (comma separated, empty = none): api.staging.example.com
...
Commands (type + Enter):  s = switch app(s)   t = test (restart app)   i = status   q = quit   ? = help
```

While a session runs: `s` switch apps, `t` restart the app(s) and check that traffic reaches the proxy, `i` full status,
`q` quit (it offers to remove the redirect from the phone).

## Terminal output

On a color terminal routeroid prints a hacker-style UI: an ASCII banner, `[+] [*] [!] [x]` log levels, green/red
check marks in the status, and a spinner while it waits for a device. Preview it without a phone:

```bash
python3 routeroid.py --demo
```

Output is plain whenever stdout is not a terminal (pipes, files, CI), so scripts are unaffected. Disable colors with
`--no-color` or the `NO_COLOR` environment variable, hide the banner with `--no-banner`, and force colors on a
pipe with `ROUTEROID_COLOR=always`.

## How it works

```
app (phone) --DNAT tcp/443, selected app UIDs only--> 127.0.0.1:<port> (phone)
      --adb reverse (USB)--> proxy listener 127.0.0.1:<port> (laptop, "invisible proxying")
      --> laptop network / VPN --> target host
```

- The path is **USB + loopback**, so the phone's Wi-Fi/SSID or mobile data is irrelevant, and the phone does not need
  a VPN to reach an internal test environment. Only the laptop needs to reach the target.
- Only the selected apps' **UIDs** are redirected; other apps are untouched.
- If an internal hostname cannot be resolved by the phone, routeroid bind-mounts a copy of `/system/etc/hosts` that maps
  it to `127.0.0.1` (original content preserved). The DNAT rule then sends the connection to the proxy, which forwards
  using the host from the TLS SNI / `Host` header. Public hosts need no mapping.

## Requirements

- Linux/macOS with **Python 3.8+** (standard library only) and **`adb`** on `PATH`.
- A **rooted** Android device (Magisk or similar) with USB debugging authorized. Tested on Android 12 (Pixel 3).
- **Burp Suite** (or another proxy) with a listener on `127.0.0.1:<port>` and **invisible proxying** enabled.
- The proxy's CA in the device's **system** trust store (user-store CAs are ignored by apps targeting Android 7+).
  routeroid warns when it cannot find it (needs `openssl` on the laptop for that check);
  see [`magisk-module/`](magisk-module) to make it persistent across reboots.

## Scripted use

```bash
python3 routeroid.py status   --package com.example.app
python3 routeroid.py setup    --package com.example.app --package org.example.shop --host api.staging.example.com
python3 routeroid.py test     --package com.example.app        # restart the app, check the DNAT counters + logcat
python3 routeroid.py watch    --package com.example.app --fail-open   # self-healing, non-interactive
python3 routeroid.py teardown                                   # remove everything from the phone
```

| Command | What it does |
|---|---|
| *(none)* / `auto` | Interactive mode (detect -> pick -> redirect -> stay healthy) |
| `status` | Device, phone network, laptop route/VPN, proxy + invisible-proxy check, proxy CA in system store, `adb reverse`, hosts, iptables counters |
| `setup` | Installs `adb reverse`, the optional hosts mapping, and the per-UID DNAT rules (idempotent) |
| `test` | Restarts the app(s), waits, reports whether the DNAT counter moved plus matching logcat lines |
| `watch` | Polls and re-applies missing pieces; logs SSID/interface/VPN/proxy changes |
| `teardown` | Removes DNAT rules, unmounts the hosts overlay, removes `adb reverse` (`--force-stop` also stops the app(s)) |

### Options

| Option | Default | Notes |
|---|---|---|
| `--package` | — | Target app package; **repeatable**. Required for `setup`/`watch`/`test` (interactive mode asks) |
| `--host` | — | Internal host the phone cannot resolve; repeatable, optional |
| `--proxy-port` | `8080` | Proxy listener port on the laptop (`--burp-port` is an alias) |
| `--ports` | `443` | Destination ports to redirect, comma separated |
| `--serial` | auto | adb serial when more than one device is attached |
| `--proxy-cert-match` | `PortSwigger` | Text expected in the proxy's certificate; change it for other proxies |
| `--log-filter` | `flutter\|ssl\|...` | Regex for logcat lines shown by `test` |
| `--interval` | `3` | Poll interval (seconds) |
| `--fail-open` | off | `watch`/session: drop the DNAT rules while the proxy is down |
| `--scope-regex` / `--allow-any-host` | see below | Scope guard for internal hosts |
| `--config FILE` | — | JSON defaults (see `examples/config.example.json`) |
| `--no-color` / `--no-banner` | off | Plain output / hide the banner (`NO_COLOR` is honoured too) |
| `--demo` | off | Preview the terminal style without a device |

Remembered selections live in `~/.config/routeroid/state.json` (per device serial). Set `ROUTEROID_DEBUG=1` to log the
commands the session loop receives.

## Persistent proxy CA (optional, Magisk)

Apps only trust CAs in the **system** store. [`magisk-module/`](magisk-module) contains a small module that installs
your proxy CA on every boot (it waits for the common "Always Trust User Certificates" module if present, then watches
for 10 minutes in case another module rebuilds the overlay):

```bash
cd magisk-module && ./make-module.sh /path/to/proxy-ca.der          # builds proxy-ca-system-store.zip
# flash the zip with the Magisk app (or adb push + `magisk --install-module`), then reboot
adb shell su -c "cat /data/adb/modules/proxy-ca-system-store/log.txt"   # should end with "CA(s) installed"
```

Remove the module and the CA when you finish testing; a trusted proxy CA on a daily-driver phone is a risk.

## Safety

- **Explicit confirmation** before anything is redirected in interactive mode (it shows exactly which apps and ports).
- **Scope guard:** internal hosts must match `--scope-regex` (default `stg|staging|dev|test|qa|uat|sandbox|local|internal`).
  Anything else is refused (or asks for an explicit "proceed anyway") unless you pass `--allow-any-host`. Use that only
  with explicit authorization.
- Only the selected UIDs are redirected, and `teardown` restores `iptables`, `hosts`, and `adb reverse`.
- iptables rules and the hosts overlay disappear on reboot (the session / `watch` re-applies them).
- Never commit captured traffic, certificates, or tokens (the provided `.gitignore` excludes common cases).

## Limitations / troubleshooting

- Requires **root** and **USB** (or an adb connection reachable by the laptop). Not for unrooted devices.
- `Network is unreachable (errno 101)` in the app usually means an internal hostname was not mapped (the phone has no
  route to the real address). Re-run and enter the host when asked, or pass `--host`.
- `HandshakeException` / `CERTIFICATE_VERIFY_FAILED`: the proxy CA is not in the system store, or the app uses
  **certificate pinning** (outside this tool's scope; use your usual instrumentation).
- `Connection terminated during handshake` right after `setup`: the proxy listener is not running.
- Restart the target app after `setup`, so it opens fresh connections through the new path.
- Only TCP is redirected (QUIC/HTTP3 over UDP is not). IPv6-only destinations are not handled.

## Development

```bash
python3 -m unittest discover -s tests -v
```

Contributions are welcome. Please keep the tool dependency-free (standard library only) and keep helper logic in the
pure functions that the unit tests cover.

## Trademarks

Burp Suite is a trademark of PortSwigger Ltd. This project is independent and is not affiliated with or endorsed by PortSwigger.

## License

MIT — see [LICENSE](LICENSE).
