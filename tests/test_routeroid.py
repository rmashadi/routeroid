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
