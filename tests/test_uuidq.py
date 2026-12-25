import io
import json
import os
import sys
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import uuidq

# Well-known example UUIDs (RFC 4122 / Python docs style fixtures).
V4 = "550e8400-e29b-41d4-a716-446655440000"
V1 = "6ba7b810-9dad-11d1-80b4-00c04fd430c8"  # DNS namespace UUID itself


class ParseTests(unittest.TestCase):
    def test_hyphenated(self):
        self.assertEqual(str(uuidq.parse(V4)), V4)

    def test_bare_hex(self):
        self.assertEqual(str(uuidq.parse(V4.replace("-", ""))), V4)

    def test_braced(self):
        self.assertEqual(str(uuidq.parse("{%s}" % V4.upper())), V4)

    def test_urn(self):
        self.assertEqual(str(uuidq.parse("urn:uuid:%s" % V4)), V4)

    def test_whitespace_trimmed(self):
        self.assertEqual(str(uuidq.parse("  %s \n" % V4)), V4)

    def test_invalid_raises(self):
        with self.assertRaises(ValueError):
            uuidq.parse("not-a-uuid")


class InspectTests(unittest.TestCase):
    def test_v4_fields(self):
        info = uuidq.inspect_uuid(V4)
        self.assertEqual(info["version"], 4)
        self.assertIn("random", info["version_note"])
        self.assertEqual(info["variant"], "specified in RFC 4122")
        self.assertFalse(info["is_nil"])
        self.assertNotIn("timestamp_utc", info)

    def test_v1_decodes_timestamp_and_node(self):
        info = uuidq.inspect_uuid(V1)
        self.assertEqual(info["version"], 1)
        self.assertTrue(info["timestamp_utc"].startswith("1998-"))
        self.assertEqual(info["node_mac"], "00:c0:4f:d4:30:c8")
        self.assertFalse(info["node_is_multicast"])

    def test_nil_uuid(self):
        info = uuidq.inspect_uuid("00000000-0000-0000-0000-000000000000")
        self.assertTrue(info["is_nil"])
        self.assertIsNone(info["version"])

    def test_fields_present(self):
        info = uuidq.inspect_uuid(V4)
        self.assertEqual(info["fields"]["time_low"], "550e8400")
        self.assertEqual(info["hex"], V4.replace("-", ""))

    def test_accepts_uuid_object(self):
        info = uuidq.inspect_uuid(uuid.UUID(V4))
        self.assertEqual(info["uuid"], V4)


class GenerateTests(unittest.TestCase):
    def test_v4_unique(self):
        made = uuidq.generate(4, count=5)
        self.assertEqual(len(set(made)), 5)
        self.assertTrue(all(uuid.UUID(m).version == 4 for m in made))

    def test_v5_deterministic(self):
        a = uuidq.generate(5, namespace="dns", name="example.com")
        b = uuidq.generate(5, namespace="dns", name="example.com")
        self.assertEqual(a, b)
        self.assertEqual(uuid.UUID(a[0]).version, 5)

    def test_v3_deterministic_and_differs_from_v5(self):
        v3 = uuidq.generate(3, namespace="dns", name="example.com")
        v5 = uuidq.generate(5, namespace="dns", name="example.com")
        self.assertNotEqual(v3, v5)
        self.assertEqual(uuid.UUID(v3[0]).version, 3)

    def test_custom_namespace_uuid(self):
        made = uuidq.generate(5, namespace=V4, name="thing")
        self.assertEqual(uuid.UUID(made[0]).version, 5)

    def test_v1_random_node_has_multicast_bit(self):
        made = uuidq.generate(1, random_node=True)
        info = uuidq.inspect_uuid(made[0])
        self.assertEqual(info["version"], 1)
        self.assertTrue(info["node_is_multicast"])

    def test_name_required_for_v5(self):
        with self.assertRaises(ValueError):
            uuidq.generate(5)

    def test_bad_version(self):
        with self.assertRaises(ValueError):
            uuidq.generate(9)

    def test_bad_count(self):
        with self.assertRaises(ValueError):
            uuidq.generate(4, count=0)


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = uuidq.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_inspect(self):
        code, out, _ = self.run_cli(["inspect", V4])
        self.assertEqual(code, 0)
        self.assertIn("version: 4", out)

    def test_inspect_json(self):
        code, out, _ = self.run_cli(["inspect", "--json", V1])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data[0]["node_mac"], "00:c0:4f:d4:30:c8")

    def test_inspect_invalid_exit_1(self):
        code, _, err = self.run_cli(["inspect", "nope"])
        self.assertEqual(code, 1)
        self.assertIn("not a UUID", err)

    def test_check_mixed(self):
        code, out, _ = self.run_cli(["check", V4, "nope"])
        self.assertEqual(code, 1)
        self.assertIn("ok", out)
        self.assertIn("invalid", out)

    def test_new_v4_count(self):
        code, out, _ = self.run_cli(["new", "--count", "3"])
        self.assertEqual(code, 0)
        lines = out.strip().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertTrue(all(uuid.UUID(x).version == 4 for x in lines))

    def test_new_v5_needs_name(self):
        code, _, err = self.run_cli(["new", "--version", "5"])
        self.assertEqual(code, 2)
        self.assertIn("--name", err)


if __name__ == "__main__":
    unittest.main()
