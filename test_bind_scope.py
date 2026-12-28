import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from bind_scope import collect, document, endpoint, parse_ss, parse_windows, review, snapshot


def doc(*items, ports=()):
    return document(set(ports), set(items))


class Tests(unittest.TestCase):
    def test_change(self):
        r = review(doc(("tcp", "127.0.0.1", 8080)), doc(("tcp", "0.0.0.0", 8080)))
        self.assertTrue(r["changed"])
        self.assertEqual(len(r["wildcard_added_after_specific"]), 1)

    def test_wildcard_not_removed_specific(self):
        e = ("tcp", "127.0.0.1", 8080)
        r = review(doc(e), doc(e, ("tcp", "0.0.0.0", 8080)))
        self.assertEqual(len(r["wildcard_added_after_specific"]), 1)
        self.assertFalse(r["removed"])

    def test_different_family(self):
        r = review(doc(("tcp", "127.0.0.1", 80)), doc(("tcp", "::", 80)))
        self.assertFalse(r["wildcard_added_after_specific"])

    def test_different_protocol(self):
        r = review(doc(("tcp", "127.0.0.1", 80)), doc(("udp", "0.0.0.0", 80)))
        self.assertFalse(r["wildcard_added_after_specific"])

    def test_ipv6_widening(self):
        r = review(doc(("tcp", "::1", 80)), doc(("tcp", "::", 80)))
        self.assertEqual(len(r["wildcard_added_after_specific"]), 1)

    def test_no_change(self):
        e = ("tcp", "127.0.0.1", 80)
        self.assertFalse(review(doc(e), doc(e))["changed"])

    def test_ipv6_normalization(self):
        self.assertEqual(endpoint("udp", "0:0:0:0:0:0:0:1", 53), ("udp", "::1", 53))

    def test_invalid_port(self):
        for p in (False, 0, 65536, "80"):
            with self.subTest(p=p), self.assertRaises(ValueError):
                endpoint("tcp", "127.0.0.1", p)

    def test_invalid_address_and_protocol(self):
        for p, a in (("icmp", "::1"), ("tcp", "localhost")):
            with self.subTest(p=p, a=a), self.assertRaises(ValueError):
                endpoint(p, a, 1)

    def test_mismatch_filters(self):
        with self.assertRaises(ValueError):
            review(doc(ports=(80,)), doc(ports=(443,)))

    def test_filter(self):
        self.assertEqual(document({80}, {("tcp", "::", 80), ("udp", "::", 53)})["endpoints"][0]["port"], 80)
        self.assertEqual(len(document({80}, {("tcp", "::", 80), ("udp", "::", 53)})["endpoints"]), 1)

    def test_outside_filter_rejected(self):
        d = doc(("tcp", "::", 80))
        d["ports"] = [443]
        with self.assertRaises(ValueError):
            snapshot(d)

    def test_schema_rejected(self):
        with self.assertRaises(ValueError):
            snapshot({"schema": True, "ports": [], "endpoints": []})

    def test_ss_v4(self):
        self.assertEqual(parse_ss("LISTEN 0 128 127.0.0.1:8080 0.0.0.0:*", "tcp", 4),
                         {("tcp", "127.0.0.1", 8080)})

    def test_ss_v6_wildcard(self):
        self.assertEqual(parse_ss("LISTEN 0 128 *:8080 *:*", "tcp", 6),
                         {("tcp", "::", 8080)})

    def test_ss_udp_connected(self):
        self.assertEqual(parse_ss("ESTAB 0 0 [::1]:53 [::1]:4444", "udp", 6),
                         {("udp", "::1", 53)})

    def test_ss_interface_scoped_ipv4(self):
        e = parse_ss("UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*", "udp", 4)
        self.assertEqual(e, {("udp", "127.0.0.53%lo", 53)})
        captured = document(set(), e)["endpoints"][0]
        self.assertEqual(captured["scope"], "interface-bound")

    def test_interface_wildcard_not_global(self):
        old = doc(("udp", "0.0.0.0%eth0", 53))
        new = doc(("udp", "0.0.0.0", 53))
        self.assertEqual(len(review(old, new)["wildcard_added_after_specific"]), 1)

    def test_ss_bad_row(self):
        with self.assertRaises(ValueError):
            parse_ss("garbage", "tcp", 4)

    def test_windows_json(self):
        self.assertEqual(parse_windows('[{"Protocol":"udp","LocalAddress":"::","LocalPort":53}]'),
                         {("udp", "::", 53)})

    def test_collection_failure_does_not_return_partial(self):
        with patch("bind_scope.run", side_effect=["LISTEN 0 128 127.0.0.1:80 0.0.0.0:*", ValueError("failed")]):
            with self.assertRaises(ValueError):
                collect("Linux")

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            before, after = Path(tmp, "before.json"), Path(tmp, "after.json")
            before.write_text(json.dumps(doc(("tcp", "::1", 80))), encoding="utf-8")
            after.write_text(json.dumps(doc(("tcp", "::", 80))), encoding="utf-8")
            cmd = [sys.executable, str(Path(__file__).with_name("bind_scope.py")), "review"]
            for rhs, expected in ((before, 0), (after, 1), (Path(tmp, "missing"), 2)):
                p = subprocess.run(cmd + [str(before), str(rhs)], capture_output=True)
                self.assertEqual(p.returncode, expected, p.stderr)
                if expected != 2:
                    self.assertEqual(json.loads(p.stdout)["changed"], expected == 1)


if __name__ == "__main__":
    unittest.main()
