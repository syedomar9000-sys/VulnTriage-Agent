from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from fastapi.testclient import TestClient

from accounts import AccountStore, SESSION_COOKIE
from api import create_app


class AccountTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "sample.py"
        self.source.write_text("value = input()\nparsed = eval(value)\n")
        self.database = self.root / "private" / "accounts.sqlite3"
        self.registration = {
            "name": "Test User",
            "email": "Test.User@example.test",
            "password": "local-only-test-passphrase",
        }
        self.client = self.new_client()

    def new_client(self, base_url="http://localhost"):
        return TestClient(create_app(self.root, accounts=AccountStore(self.database)), base_url=base_url)

    def signup(self, client=None, **changes):
        client = self.client if client is None else client
        return client.post("/api/auth/signup", json={**self.registration, **changes})

    def test_signup_login_logout_and_session_revocation(self):
        self.assertIsNone(self.client.get("/api/auth/me").json()["user"])
        self.assertEqual(self.client.post("/api/scan", json={}).status_code, 401)
        signup = self.signup()
        self.assertEqual(signup.status_code, 201)
        self.assertEqual(signup.json()["user"]["email"], "test.user@example.test")
        self.assertIn("HttpOnly", signup.headers["set-cookie"])
        self.assertIn("SameSite=strict", signup.headers["set-cookie"])
        self.assertNotIn(self.registration["password"].encode(), self.database.read_bytes())

        token = self.client.cookies[SESSION_COOKIE]
        reloaded = self.new_client()
        reloaded.cookies.set(SESSION_COOKIE, token)
        self.assertEqual(reloaded.get("/api/auth/me").json(), signup.json())
        self.assertEqual(self.client.post("/api/auth/logout").status_code, 200)
        self.assertIsNone(reloaded.get("/api/auth/me").json()["user"])
        self.assertEqual(reloaded.get("/api/scans").status_code, 401)
        bad = self.client.post("/api/auth/login", json={"email": self.registration["email"], "password": "incorrect"})
        self.assertEqual(bad.status_code, 401)
        good = self.client.post("/api/auth/login", json=self.registration)
        self.assertEqual(good.status_code, 200)
        self.assertNotEqual(self.client.cookies[SESSION_COOKIE], token)

    def test_history_and_patch_are_persistent_and_account_owned(self):
        self.assertEqual(self.signup().status_code, 201)
        first = self.client.post("/api/scan", json={}).json()
        scan_id = first["id"]
        finding_id = first["report"]["findings"][0]["id"]
        patch_url = f"/api/scan/{scan_id}/findings/{finding_id}/patch"
        preview = self.client.post(patch_url, json={"strategy": "literal_eval"})
        self.assertEqual(preview.status_code, 200)
        approved = self.client.post(patch_url + "/approve", json={"checksum": preview.json()["checksum"]})
        self.assertEqual(approved.status_code, 200)

        other = self.new_client()
        self.assertEqual(self.signup(other, name="Other user", email="other@example.test").status_code, 201)
        self.assertEqual(other.get("/api/scans").json(), {"scans": []})
        self.assertEqual(other.get(f"/api/report/{scan_id}").status_code, 404)
        self.assertEqual(other.get(patch_url).status_code, 404)
        self.assertEqual(other.post(patch_url, json={"strategy": "literal_eval"}).status_code, 404)

        reloaded = self.new_client()
        reloaded.cookies.set(SESSION_COOKIE, self.client.cookies[SESSION_COOKIE])
        self.assertEqual(reloaded.get("/api/scans").json()["scans"][0]["id"], scan_id)
        self.assertEqual(reloaded.get(f"/api/report/{scan_id}").json()["findings"][0]["patch_status"], "approved")
        self.assertEqual(reloaded.get(patch_url).text, preview.json()["diff"])

    def test_validation_and_cross_site_requests(self):
        short_password = "do-not-echo"
        invalid = self.signup(password=short_password)
        self.assertEqual(invalid.status_code, 422)
        self.assertNotIn(short_password, invalid.text)
        foreign = self.client.post("/api/auth/signup", json=self.registration, headers={"Origin": "https://other.example.test"})
        self.assertEqual(foreign.status_code, 403)
        self.assertEqual(self.signup().status_code, 201)
        self.assertEqual(self.signup(email="test.user@example.test").status_code, 409)

    def test_https_cookie_requires_secure_transport(self):
        client = self.new_client(base_url="https://localhost")
        signup = self.signup(client)
        self.assertEqual(signup.status_code, 201)
        self.assertIn("Secure", signup.headers["set-cookie"])


if __name__ == "__main__":
    unittest.main()
