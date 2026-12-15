"""Automated test suite for AquaResolver workflows, role isolation, and CSRF protection."""

import os
import re
import tempfile
import unittest


class AquaResolverTestCase(unittest.TestCase):
    """End-to-end functional and security tests using an isolated temporary SQLite DB."""

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_aquaresolver.db")
        os.environ["DB_PATH"] = self.db_path
        os.environ["SECRET_KEY"] = "test-only-ephemeral-key"

        import app as app_module
        import db as db_module

        self.app_module = app_module
        self.db_module = db_module
        db_module.init_db()
        app_module.app.config["TESTING"] = True
        self.client = app_module.app.test_client()

    def tearDown(self):
        self.tmp_dir.cleanup()

    def _extract_csrf(self, html):
        match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
        self.assertIsNotNone(match, "CSRF token input missing in HTML response")
        return match.group(1)

    def _login(self, email, password):
        resp = self.client.get("/login")
        token = self._extract_csrf(resp.get_data(as_text=True))
        return self.client.post(
            "/login",
            data={"csrf_token": token, "email": email, "password": password},
            follow_redirects=True,
        )

    def _logout(self):
        resp = self.client.get("/")
        if resp.status_code == 302:
            resp = self.client.get(resp.headers["Location"])
        token = self._extract_csrf(resp.get_data(as_text=True))
        return self.client.post("/logout", data={"csrf_token": token}, follow_redirects=True)

    def test_seed_data_and_demo_roles(self):
        conn = self.db_module.get_db()
        try:
            users = conn.execute("SELECT name, role FROM users").fetchall()
            locations = conn.execute("SELECT COUNT(*) FROM locations").fetchone()[0]
            complaints = conn.execute("SELECT complaint_code, status FROM complaints").fetchall()
        finally:
            conn.close()

        roles = [u["role"] for u in users]
        names = [u["name"] for u in users]
        self.assertEqual(roles.count("admin"), 1)
        self.assertEqual(roles.count("maintenance_staff"), 3)
        self.assertEqual(roles.count("student"), 2)
        self.assertIn("Ramesh Kumar", names)
        self.assertIn("Sunita Meena", names)
        self.assertIn("Imran Khan", names)
        self.assertEqual(locations, 5)
        self.assertGreaterEqual(len(complaints), 6)

    def test_csrf_rejection(self):
        self.client.get("/login")
        res = self.client.post("/login", data={"email": "admin@aquaresolver.edu", "password": "admin123"})
        self.assertEqual(res.status_code, 403)

        res_bad = self.client.post(
            "/login",
            data={"csrf_token": "wrong-token", "email": "admin@aquaresolver.edu", "password": "admin123"},
        )
        self.assertEqual(res_bad.status_code, 403)

    def test_role_isolation_and_access_control(self):
        # Student cannot access Admin or Maintenance Staff pages, nor other students' complaints
        self._login("aarav@aquaresolver.edu", "student123")
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 403)
        self.assertEqual(self.client.get("/admin/users").status_code, 403)
        self.assertEqual(self.client.get("/admin/locations").status_code, 403)
        self.assertEqual(self.client.get("/maintenance/dashboard").status_code, 403)
        self.assertEqual(self.client.get("/complaints/AR1002").status_code, 403)  # belongs to Priya
        self._logout()

        # Maintenance Staff (Ramesh) sees only his own complaints (AR1002, AR1005), never Sunita's AR1003 or Admin pages
        ramesh_dash = self._login("ramesh@aquaresolver.edu", "maintenance123")
        html = ramesh_dash.get_data(as_text=True)
        self.assertIn("Maintenance Staff Dashboard", html)
        self.assertIn("AR1002", html)
        self.assertIn("Narmada Girls Hostel", html)
        self.assertIn("Block B", html)
        self.assertIn("1st Floor", html)
        self.assertNotIn("AR1003", html)
        self.assertEqual(self.client.get("/complaints/AR1003").status_code, 403)
        self.assertEqual(self.client.get("/admin/dashboard").status_code, 403)
        self.assertEqual(self.client.get("/student/dashboard").status_code, 403)

    def test_full_end_to_end_lifecycle(self):
        # 1. Register new student
        reg_page = self.client.get("/register")
        token = self._extract_csrf(reg_page.get_data(as_text=True))
        res = self.client.post(
            "/register",
            data={
                "csrf_token": token,
                "name": "Kabir Mehta",
                "email": "kabir@campus.edu",
                "hostel_or_unit": "Kaveri Hostel - 401",
                "phone": "9811122233",
                "password": "password123",
                "confirm_password": "password123",
            },
            follow_redirects=True,
        )
        self.assertEqual(res.status_code, 200)
        self.assertIn("Student Dashboard", res.get_data(as_text=True))

        # 2. Submit new complaint (AR1007)
        token = self._extract_csrf(res.get_data(as_text=True))
        comp_res = self.client.post(
            "/student/complaints",
            data={
                "csrf_token": token,
                "location_id": "1",
                "problem_type": "Leakage",
                "urgency": "Critical",
                "description": "Heavy water leakage from main corridor pipe near room 401.",
            },
            follow_redirects=True,
        )
        comp_html = comp_res.get_data(as_text=True)
        self.assertIn("AR1007", comp_html)
        self.assertIn("Submitted", comp_html)

        # Student sends follow-up while open
        token = self._extract_csrf(comp_html)
        fu_res = self.client.post(
            "/student/complaints/AR1007/followup",
            data={"csrf_token": token, "message": "Water is spreading near the electrical switchboard."},
            follow_redirects=True,
        )
        self.assertIn("Water is spreading near the electrical switchboard.", fu_res.get_data(as_text=True))
        self._logout()

        # 3. Admin assigns AR1007 to Imran Khan
        admin_res = self._login("admin@aquaresolver.edu", "admin123")
        admin_html = admin_res.get_data(as_text=True)
        self.assertIn("Overdue (&gt;48h)", admin_html)

        conn = self.db_module.get_db()
        try:
            imran_id = conn.execute("SELECT id FROM users WHERE email = 'imran@aquaresolver.edu'").fetchone()["id"]
            fu_id = conn.execute(
                "SELECT id FROM followups WHERE complaint_id = (SELECT id FROM complaints WHERE complaint_code = 'AR1007')"
            ).fetchone()["id"]
        finally:
            conn.close()

        token = self._extract_csrf(admin_html)
        assign_res = self.client.post(
            "/admin/complaints/AR1007/assign",
            data={"csrf_token": token, "staff_id": str(imran_id)},
            follow_redirects=True,
        )
        self.assertIn("Imran Khan", assign_res.get_data(as_text=True))
        self._logout()

        # 4. Imran Khan checks location, starts work, adds remarks, replies to follow-up, resolves
        imran_dash = self._login("imran@aquaresolver.edu", "maintenance123")
        self.assertIn("AR1007", imran_dash.get_data(as_text=True))

        detail_res = self.client.get("/complaints/AR1007")
        detail_html = detail_res.get_data(as_text=True)
        self.assertIn("Kaveri Hostel Washroom Wing", detail_html)
        self.assertIn("Block A", detail_html)
        self.assertIn("2nd Floor", detail_html)

        # Start work
        token = self._extract_csrf(detail_html)
        start_res = self.client.post(
            "/maintenance/complaints/AR1007/start",
            data={"csrf_token": token},
            follow_redirects=True,
        )
        self.assertIn("In Progress", start_res.get_data(as_text=True))

        # Respond to follow-up (work continues)
        token = self._extract_csrf(start_res.get_data(as_text=True))
        reply_res = self.client.post(
            f"/maintenance/followups/{fu_id}/respond",
            data={"csrf_token": token, "staff_response": "Shut off valve and clearing corridor water now."},
            follow_redirects=True,
        )
        self.assertIn("Shut off valve and clearing corridor water now.", reply_res.get_data(as_text=True))

        # Resolve must fail if remarks are too short/empty
        token = self._extract_csrf(reply_res.get_data(as_text=True))
        bad_resolve = self.client.post(
            "/maintenance/complaints/AR1007/resolve",
            data={"csrf_token": token, "resolution_remarks": ""},
            follow_redirects=True,
        )
        self.assertIn("Resolution remarks are required", bad_resolve.get_data(as_text=True))

        # Resolve with valid remarks
        token = self._extract_csrf(bad_resolve.get_data(as_text=True))
        ok_resolve = self.client.post(
            "/maintenance/complaints/AR1007/resolve",
            data={"csrf_token": token, "resolution_remarks": "Replaced cracked PVC elbow and sealed joint."},
            follow_redirects=True,
        )
        ok_html = ok_resolve.get_data(as_text=True)
        self.assertIn("Resolution confirmed!", ok_html)
        self.assertIn("Resolved", ok_html)
        self._logout()

        # 5. Student leaves feedback after resolution
        self._login("kabir@campus.edu", "password123")
        detail_after = self.client.get("/complaints/AR1007")
        token = self._extract_csrf(detail_after.get_data(as_text=True))

        # Follow-up must be blocked once Resolved
        closed_fu = self.client.post(
            "/student/complaints/AR1007/followup",
            data={"csrf_token": token, "message": "Should not be accepted"},
            follow_redirects=True,
        )
        self.assertIn("Follow-ups are closed", closed_fu.get_data(as_text=True))

        token = self._extract_csrf(closed_fu.get_data(as_text=True))
        fb_res = self.client.post(
            "/student/complaints/AR1007/feedback",
            data={"csrf_token": token, "rating": "5", "comment": "Very fast emergency response!"},
            follow_redirects=True,
        )
        fb_html = fb_res.get_data(as_text=True)
        self.assertIn("Thank you for your feedback!", fb_html)
        self.assertIn("Very fast emergency response!", fb_html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
