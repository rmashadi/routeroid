import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import routeroid as m


class PureHelpers(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(m.parse_ports("443"), [443])
        self.assertEqual(m.parse_ports("443, 8443"), [443, 8443])
        for bad in ("", "0", "70000", "abc", "443,,x"):
            with self.assertRaises(ValueError):
                m.parse_ports(bad)

    def test_scope_guard(self):
        rx = m.DEFAULT_SCOPE_REGEX
        self.assertEqual(m.scope_violations(["api.staging.example.com", "dev.example.org"], rx, False), [])
        self.assertEqual(m.scope_violations(["api.example.com"], rx, False), ["api.example.com"])
        self.assertEqual(m.scope_violations(["api.example.com"], rx, True), [])

    def test_hosts_lines_keep_original_and_are_idempotent(self):
        cur = "127.0.0.1 localhost\n::1 ip6-localhost\n"
        once = m.build_hosts_lines(cur, ["a.test.example"])
        self.assertIn("127.0.0.1 localhost", once)
        self.assertTrue(any("a.test.example" in l and m.TAG in l for l in once))
        self.assertEqual(once, m.build_hosts_lines("\n".join(once) + "\n", ["a.test.example"]))

    def test_rules_satisfied_and_delete(self):
        r = ["-A OUTPUT -p tcp -m owner --uid-owner 10001 -m tcp --dport 443 -j DNAT --to-destination 127.0.0.1:8080",
             "-A OUTPUT -p tcp -m owner --uid-owner 10002 -m tcp --dport 443 -j DNAT --to-destination 127.0.0.1:9999"]
        self.assertTrue(m.rules_satisfied(r, 10001, 8080, [443]))
        self.assertFalse(m.rules_satisfied(r, 10001, 8080, [443, 8443]))
        self.assertFalse(m.rules_satisfied(r, 10003, 8080, [443]))
        d = m.rules_to_delete(r, 8080)
        self.assertEqual(len(d), 1)
        self.assertTrue(d[0].startswith("-D OUTPUT") and "10001" in d[0])


class Interactive(unittest.TestCase):
    ITEMS = ["com.a.app", "com.b.bank", "org.c.notes", "com.d.game"]

    def test_parse_adb_devices(self):
        txt = ("List of devices attached\n"
               "ABC123\tdevice usb:1-2 product:p model:Pixel_3 device:d transport_id:1\n"
               "XYZ\tunauthorized usb:1-3 transport_id:2\n* daemon started\n")
        d = m.parse_adb_devices(txt)
        self.assertEqual([x["state"] for x in d], ["device", "unauthorized"])
        self.assertEqual(d[0]["model"], "Pixel_3")

    def test_selection_numbers_ranges_and_dedupe(self):
        self.assertEqual(m.parse_selection("2", self.ITEMS), ("pick", ["com.b.bank"]))
        self.assertEqual(m.parse_selection("1,3-4", self.ITEMS), ("pick", ["com.a.app", "org.c.notes", "com.d.game"]))
        self.assertEqual(m.parse_selection("1 1", self.ITEMS), ("pick", ["com.a.app"]))

    def test_selection_commands_and_filter(self):
        self.assertEqual(m.parse_selection("q", self.ITEMS)[0], "quit")
        self.assertEqual(m.parse_selection("a", self.ITEMS)[0], "all")
        self.assertEqual(m.parse_selection("", self.ITEMS)[0], "empty")
        self.assertEqual(m.parse_selection("f", self.ITEMS, "com.d.game"), ("pick", ["com.d.game"]))
        self.assertEqual(m.parse_selection("bank", self.ITEMS), ("filter", "bank"))
        self.assertEqual(m.filter_items(self.ITEMS, "COM."), ["com.a.app", "com.b.bank", "com.d.game"])

    def test_selection_out_of_range(self):
        for bad in ("0", "5", "3-9", "4-2"):
            with self.assertRaises(ValueError):
                m.parse_selection(bad, self.ITEMS)

    def test_parse_hosts(self):
        self.assertEqual(m.parse_hosts("https://API.example.com/v1, b.example.com:8443 api.example.com"),
                         ["api.example.com", "b.example.com"])
        self.assertEqual(m.parse_hosts("  "), [])

    def test_state_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x", "state.json")
            self.assertEqual(m.load_state(p), {})
            self.assertTrue(m.save_state({"SER": {"packages": ["a.b"], "hosts": []}}, p))
            self.assertEqual(m.load_state(p)["SER"]["packages"], ["a.b"])


class LineReaderTests(unittest.TestCase):
    def test_lines_timeout_and_eof(self):
        r, w = os.pipe()
        lr = m.LineReader(r)
        self.assertIsNone(lr.readline(timeout=0.05))          # nothing yet -> timeout
        os.write(w, b"one\ntwo\nthr")
        self.assertEqual(lr.readline(), "one")
        self.assertEqual(lr.readline(timeout=0.1), "two")       # buffered line is not lost
        os.write(w, b"ee\n")
        self.assertEqual(lr.readline(), "three")
        os.write(w, b"tail-without-newline")
        os.close(w)
        self.assertEqual(lr.readline(), "tail-without-newline")
        with self.assertRaises(EOFError):
            lr.readline()
        os.close(r)


class TerminalStyle(unittest.TestCase):
    def setUp(self):
        self._old = dict(m._STATE)

    def tearDown(self):
        m._STATE.update(self._old)

    def test_color_enabled_rules(self):
        self.assertTrue(m.color_enabled(True, {}))
        self.assertFalse(m.color_enabled(False, {}))                          # piped output stays plain
        self.assertFalse(m.color_enabled(True, {"NO_COLOR": "1"}))
        self.assertFalse(m.color_enabled(True, {}, off=True))                 # --no-color
        self.assertFalse(m.color_enabled(True, {"TERM": "dumb"}))
        self.assertTrue(m.color_enabled(False, {"ROUTEROID_COLOR": "always"}))
        self.assertFalse(m.color_enabled(True, {"NO_COLOR": "1", "ROUTEROID_COLOR": "always"}))

    def test_plain_mode_has_no_escape_codes_and_keeps_the_old_log_format(self):
        import contextlib, io, re
        m._STATE["color"] = False
        self.assertEqual(m.paint("x", m.GREEN, m.BOLD), "x")
        self.assertEqual(m.mark(True), "OK ")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            m.log("adb reverse -> OK", "INFO")
            m.row("Device", "abc")
        out = buf.getvalue()
        self.assertNotIn("\x1b", out)
        self.assertRegex(out.splitlines()[0], r"^\[\d\d:\d\d:\d\d\] INFO  adb reverse -> OK$")
        self.assertEqual(out.splitlines()[1], "Device            : abc")

    def test_color_mode_wraps_and_strip_ansi_restores_text(self):
        import contextlib, io
        m._STATE["color"] = True
        painted = m.paint("hello", m.GREEN, m.BOLD)
        self.assertTrue(painted.startswith("\x1b[") and painted.endswith(m.RESET))
        self.assertEqual(m.strip_ansi(painted), "hello")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            m.log("DNAT rule: OK 127.0.0.1:8080", "INFO")
        self.assertIn("[+]", m.strip_ansi(buf.getvalue()))                   # success is promoted to [+]
        self.assertIn("DNAT rule: OK 127.0.0.1:8080", m.strip_ansi(buf.getvalue()))

    def test_banner_rows_are_aligned(self):
        widths = {len(r) for r in m.BANNER_ROWS}
        self.assertEqual(len(m.BANNER_ROWS), 6)
        self.assertEqual(len(widths), 1, widths)                              # every row has the same width
        self.assertLessEqual(widths.pop(), 80)


class HostDiscovery(unittest.TestCase):
    def test_parse_unresolved_hosts_dart_java_and_dedup(self):
        log = ("E/flutter: SocketException: Failed host lookup: 'stg-api.example.dev' (OS Error: No address associated with hostname, errno = 7)\n"
               "W/System: java.net.UnknownHostException: Unable to resolve host \"Api2.Example.dev\": No address associated\n"
               "E/flutter: Failed host lookup: 'stg-api.example.dev'\n"
               "I/other: nothing to see here\n")
        self.assertEqual(m.parse_unresolved_hosts(log), ["stg-api.example.dev", "api2.example.dev"])

    def test_strict_mode_ignores_loose_matches(self):
        xml = '<node class="android.view.View" text="UnknownHostException: x"/> Failed host lookup: \'stg-a.example.dev\''
        self.assertEqual(m.parse_unresolved_hosts(xml, strict=True), ["stg-a.example.dev"])

    def test_parse_unresolved_hosts_empty(self):
        self.assertEqual(m.parse_unresolved_hosts("I/x: all good\n"), [])

    def test_extract_hosts_from_binary(self):
        blob = b"\x00\x01https://stg-api.example.dev/v1/x\x00http://Foo.Example.com:8080/\x00https://logo.png\x00https://nodot/"
        self.assertEqual(m.extract_hosts(blob), ["stg-api.example.dev", "foo.example.com"])

    def test_scoped_label_is_whole_label_only(self):
        rx = m.DEFAULT_SCOPE_REGEX
        self.assertTrue(m.scoped_label("stg-api.example.com", rx))
        self.assertTrue(m.scoped_label("api.dev.example.com", rx))
        self.assertFalse(m.scoped_label("developers.google.com", rx))
        self.assertFalse(m.scoped_label("docs.flutter.dev", rx))                 # '.dev' is only the TLD
        self.assertTrue(m.scoped_label("stg-peruricode.peruri.dev", rx))
        self.assertFalse(m.scoped_label("pub.dev.google.com.x", "zzz"))

    def test_phone_cannot_resolve(self):
        self.assertTrue(m.phone_cannot_resolve(1, "ping: unknown host a.example.dev"))
        self.assertTrue(m.phone_cannot_resolve(2, "ping: bad address 'a.example.dev'"))
        self.assertFalse(m.phone_cannot_resolve(0, "64 bytes from 1.2.3.4"))
        self.assertFalse(m.phone_cannot_resolve(1, "100% packet loss"))          # resolves, just unreachable


class SubprocessStdin(unittest.TestCase):
    def test_children_do_not_inherit_our_stdin(self):
        """Regression: `adb shell` swallowed keystrokes because children inherited stdin."""
        rc, out, _ = m.run([sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read())"], timeout=10)
        self.assertEqual((rc, out), (0, ""))                  # DEVNULL: immediate EOF, nothing inherited

    def test_explicit_input_still_works(self):
        rc, out, _ = m.run([sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read().upper())"], data=b"abc")
        self.assertEqual((rc, out), (0, "ABC"))


class Cli(unittest.TestCase):
    def test_package_required_for_scripted_commands(self):
        for cmd in ("setup", "watch", "test"):
            with self.assertRaises(SystemExit) as c:
                m.main([cmd])
            self.assertEqual(c.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
