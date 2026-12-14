import io
import json
import threading
import unittest
import urllib.parse
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory

from modecrypt.attacks.ecb.cli import normalize_argv
from modecrypt.attacks.ecb.copy_and_paste import (
    BLOCK_SIZE,
    DEFAULT_PREFIX,
    DEFAULT_SUFFIX,
    forge_admin_profile,
    forge_role_profile,
    plan_paste,
    splice,
)
from modecrypt.attacks.ecb.oracle import ProfileOracle
from modecrypt.cli import main


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        rc = main(argv)
    return rc, out.getvalue(), err.getvalue()


def run_json(argv):
    rc, out, _ = run_cli(argv)
    return rc, json.loads(out)


class HelperTests(unittest.TestCase):
    def test_plan_paste_aligns_role_boundary(self):
        plan = plan_paste(
            target_role="admin", prefix=DEFAULT_PREFIX, suffix=DEFAULT_SUFFIX, block_size=16
        )
        total = len(DEFAULT_PREFIX) + plan.pad_needed + len(DEFAULT_SUFFIX)
        self.assertEqual(total % 16, 0)
        self.assertEqual(total // 16, plan.split_block)
        self.assertEqual(plan.padded_target, b"admin" + bytes([11]) * 11)
        self.assertEqual(plan.inserted_blocks, 1)
        self.assertEqual(plan.align, 16 - len(DEFAULT_PREFIX))

    def test_splice_keeps_blocks_before_role_and_appends_target(self):
        plan = plan_paste(target_role="admin", block_size=16)
        bs = 16
        base = bytes(range(1, bs * 3 + 1))
        crafted = bytearray(bs * (plan.align_blocks + plan.inserted_blocks))
        crafted[plan.capture_offset:plan.capture_end] = plan.padded_target
        forged = splice(base, bytes(crafted), plan)
        self.assertEqual(forged, base[: plan.split_byte] + plan.padded_target)

    def test_forge_role_profile_generalizes_target_role(self):
        oracle = ProfileOracle()
        fields = oracle.parse_role(forge_role_profile(oracle, target_role="root"))
        self.assertEqual(fields["role"], "root")

    def test_forge_admin_profile_still_works(self):
        oracle = ProfileOracle()
        fields = oracle.parse_role(forge_admin_profile(oracle))
        self.assertEqual(fields["role"], "admin")

    def test_normalize_argv_splits_slash_and_dot(self):
        self.assertEqual(normalize_argv(["ecb/copy_and_paste"]), ["ecb", "copy_and_paste"])
        self.assertEqual(normalize_argv(["ecb.copy-and-paste"]), ["ecb", "copy-and-paste"])
        self.assertEqual(
            normalize_argv(["ecb/copy_and_paste", "--target", "x"]),
            ["ecb", "copy_and_paste", "--target", "x"],
        )
        self.assertEqual(
            normalize_argv(["modecrypt", "ecb", "copy_and_paste"]),
            ["modecrypt", "ecb", "copy_and_paste"],
        )
        self.assertEqual(normalize_argv(["--target", "http://x/y"]), ["--target", "http://x/y"])


class LocalCliTests(unittest.TestCase):
    def test_cli_local_default_is_admin(self):
        rc, result = run_json(["ecb", "copy-and-paste", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(result["mode"], "local")
        self.assertEqual(result["forged_fields"]["role"], "admin")
        self.assertIs(result["role_is_target"], True)
        self.assertEqual(result["forged_ciphertext_len"] % BLOCK_SIZE, 0)

    def test_cli_aliases(self):
        names = (
            "copy_and_paste",
            "copy-and-paste",
            "cut-and-paste",
            "cut_and_paste",
            "cut-paste",
            "cut_paste",
            "forge-admin",
        )
        for name in names:
            with self.subTest(name=name):
                rc, result = run_json(["ecb", name, "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(result["forged_fields"]["role"], "admin")

    def test_cli_slash_group_form(self):
        for token in ("ecb/copy_and_paste", "ecb/copy-and-paste"):
            with self.subTest(token=token):
                rc, result = run_json([token, "--json"])
                self.assertEqual(rc, 0)
                self.assertEqual(result["forged_fields"]["role"], "admin")

    def test_cli_quiet_prints_only_hex(self):
        rc, out, _ = run_cli(["ecb", "copy-and-paste", "--quiet"])
        out = out.strip()
        self.assertEqual(rc, 0)
        self.assertTrue(out and all(c in "0123456789abcdef" for c in out))

    def test_cli_target_role(self):
        rc, result = run_json(["ecb", "copy-and-paste", "--target-role", "root", "--json"])
        self.assertEqual(rc, 0)
        self.assertEqual(result["forged_fields"]["role"], "root")

    def test_cli_writes_output_file(self):
        with TemporaryDirectory() as tmp:
            out_path = Path(tmp) / "forged.hex"
            rc, _, _ = run_cli(["ecb", "copy-and-paste", "--quiet", "-o", str(out_path)])
            self.assertEqual(rc, 0)
            text = out_path.read_text(encoding="ascii").strip()
            self.assertTrue(text and all(c in "0123456789abcdef" for c in text))


class _VulnHandler(BaseHTTPRequestHandler):
    oracle: ProfileOracle

    def log_message(self, *args):
        pass

    def _json(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if parsed.path == "/api/cookie-for":
            email = qs.get("email", [""])[0]
            self._json({"ciphertext_hex": self.oracle.profile_for(email).hex()})
            return
        if parsed.path == "/":
            cookie = self.headers.get("Cookie", "")
            role = "user"
            for part in cookie.split(";"):
                part = part.strip()
                if part.startswith("session="):
                    try:
                        ct = bytes.fromhex(part[len("session="):])
                        role = self.oracle.parse_role(ct).get("role", "user")
                    except Exception:  # noqa: BLE001
                        role = "error"
            body = f'<span class="role {role}">{role}</span>'.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.end_headers()


class RemoteCliTests(unittest.TestCase):
    def setUp(self):
        self.server = HTTPServer(("127.0.0.1", 0), _VulnHandler)
        self.server.RequestHandlerClass.oracle = ProfileOracle()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.server.server_address
        self.target = f"http://{host}:{port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_cli_remote_escalates_to_admin(self):
        rc, result = run_json(
            ["ecb", "copy-and-paste", "--target", self.target, "--authorized", "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertEqual(result["mode"], "remote")
        self.assertEqual(result["verification"]["role"], "admin")
        self.assertIs(result["verification"]["escalated"], True)
        self.assertEqual(result["attack_result"]["mode"], "ECB")
        self.assertEqual(result["attack_result"]["status"], "SUCCESS")

    def test_cli_remote_no_verify(self):
        rc, result = run_json(
            ["ecb", "copy-and-paste", "--url", self.target, "--authorized", "--no-verify", "--json"]
        )
        self.assertEqual(rc, 0)
        self.assertNotIn("verification", result)
        self.assertEqual(result["attack_result"]["status"], "UNVERIFIED")

    def test_cli_remote_exit_code_2_when_not_escalated(self):
        rc, result = run_json(
            ["ecb", "copy-and-paste", "--target", self.target, "--authorized",
             "--verify-endpoint", "/nope", "--json"]
        )
        self.assertEqual(rc, 2)
        self.assertIs(result["verification"]["escalated"], False)
        self.assertEqual(result["attack_result"]["status"], "FAILED")

    def test_cli_remote_requires_authorized(self):
        rc, _, err = run_cli(["ecb", "copy-and-paste", "--target", self.target, "--json"])
        self.assertEqual(rc, 2)
        self.assertIn("--authorized", err)


if __name__ == "__main__":
    unittest.main()
