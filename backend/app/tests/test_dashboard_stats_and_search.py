import sys
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.main import app
from app.db.session import get_db, Base
from app.models.case import CaseModel
from app.models.evidence import EvidenceModel
from app.models.audit import AuditLogModel
from app.db.init_db import CASE_1024_SEED, SECONDARY_CASES

class TestDashboardStatsAndSearch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.test_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(bind=cls.test_engine)
        cls.TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=cls.test_engine)

        # Seed isolated test data for search and filter verification
        db = cls.TestingSessionLocal()
        c1 = CaseModel(**CASE_1024_SEED)
        db.add(c1)
        for sc in SECONDARY_CASES:
            db.add(CaseModel(**sc))
        ev = EvidenceModel(
            id="ev-test-1",
            investigation_id="CASE-1024",
            user_id="test-analyst",
            evidence_type="EML RFC-822 Raw Headers",
            description="Test evidence artifact",
            source="test-source",
            sha256_hash="c83f5e929b9a11223344556677889900aabbccddeeff",
            integrity_status="verified",
            storage_path="test_path",
            metadata_json={}
        )
        db.add(ev)
        audit = AuditLogModel(
            action="EMAIL_ANALYZED",
            resource_type="INVESTIGATION",
            resource_id="CASE-1024",
            metadata_json={"title": "Test Case"}
        )
        db.add(audit)
        db.commit()
        db.close()

    def setUp(self):
        def override_get_db():
            db = self.TestingSessionLocal()
            try:
                yield db
            finally:
                db.close()
        app.dependency_overrides[get_db] = override_get_db
        self.client = TestClient(app)
        self.db = self.TestingSessionLocal()

    def tearDown(self):
        self.db.close()
        app.dependency_overrides.clear()

    def test_dashboard_stats_endpoint(self):
        """Test GET /api/cases/stats returns real counts matching database."""
        response = self.client.get("/api/cases/stats")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertIn("analyzedCount", data)
        self.assertIn("threatsCount", data)
        self.assertIn("highRiskCount", data)
        self.assertIn("criticalCount", data)
        self.assertIn("isRealtimeLive", data)

        total_db_cases = self.db.query(CaseModel).count()
        self.assertEqual(data["analyzedCount"], total_db_cases)

        critical_in_db = self.db.query(CaseModel).filter(CaseModel.verdict == "Critical Threat").count()
        self.assertEqual(data["criticalCount"], critical_in_db)

        high_in_db = self.db.query(CaseModel).filter(CaseModel.verdict == "High Risk").count()
        self.assertEqual(data["highRiskCount"], high_in_db)

        self.assertTrue(data["isRealtimeLive"])

    def test_global_search_by_case_id(self):
        """Test GET /api/search?q=CASE-1024 returns the target case and evidence."""
        response = self.client.get("/api/search?q=1024")
        self.assertEqual(response.status_code, 200)
        data = response.json()

        self.assertIn("cases", data)
        self.assertIn("evidence", data)
        self.assertGreater(data["totalMatches"], 0)

        case_ids = [c["caseId"] for c in data["cases"]]
        self.assertIn("CASE-1024", case_ids)

    def test_global_search_by_ip_address(self):
        """Test GET /api/search with an IP address from infrastructure hops."""
        response = self.client.get("/api/search?q=185.220.101.42")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertGreater(data["totalMatches"], 0)
        case_ids = [c["caseId"] for c in data["cases"]]
        self.assertIn("CASE-1024", case_ids)

    def test_global_search_by_domain(self):
        """Test GET /api/search with a sender domain."""
        response = self.client.get("/api/search?q=gitlab-updates.io")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertGreater(data["totalMatches"], 0)
        case_ids = [c["caseId"] for c in data["cases"]]
        self.assertIn("CASE-1022", case_ids)

    def test_global_search_by_hash(self):
        """Test GET /api/search with a SHA-256 evidence hash."""
        response = self.client.get("/api/search?q=c83f5e929b9a")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertGreater(data["totalMatches"], 0)
        self.assertGreater(len(data["evidence"]), 0)

    def test_global_search_empty_and_no_match(self):
        """Test GET /api/search with a query that has zero matches."""
        response = self.client.get("/api/search?q=completely_nonexistent_threat_string_9999")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["totalMatches"], 0)
        self.assertEqual(len(data["cases"]), 0)

    def test_notifications_endpoint(self):
        """Test GET /api/notifications returns persistent in-app notifications payload and counts."""
        response = self.client.get("/api/notifications")
        self.assertEqual(response.status_code, 200)
        payload = response.json()
        self.assertIsInstance(payload, dict)
        self.assertIn("notifications", payload)
        self.assertIn("counts", payload)
        notifs = payload["notifications"]
        self.assertIsInstance(notifs, list)
        if len(notifs) > 0:
            first = notifs[0]
            self.assertIn("id", first)
            self.assertIn("title", first)
            self.assertIn("desc", first)
            self.assertIn("time", first)

    def test_cases_filtering_and_sorting(self):
        """Test GET /api/cases with verdict filter and risk score sorting."""
        # 1. Filter by verdict Critical
        crit_res = self.client.get("/api/cases?verdict=Critical")
        self.assertEqual(crit_res.status_code, 200)
        crit_cases = crit_res.json()
        for c in crit_cases:
            self.assertEqual(c["verdict"], "Critical Threat")

        # 2. Sort by risk score descending
        sort_res = self.client.get("/api/cases?sort_by=riskScore&order=desc")
        self.assertEqual(sort_res.status_code, 200)
        sorted_cases = sort_res.json()
        if len(sorted_cases) >= 2:
            self.assertGreaterEqual(sorted_cases[0]["riskScore"], sorted_cases[1]["riskScore"])

if __name__ == "__main__":
    unittest.main()
