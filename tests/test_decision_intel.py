"""Unit tests for the AI Decision Intelligence engine."""

from __future__ import annotations

import io
import json
import os
import unittest
from unittest.mock import patch

from medchain.config import SupplyChainConfig
from medchain.data import build_challenge_baseline, build_metro_network
from medchain.engine.decision_intel import generate_executive_briefing
from medchain.engine.pipeline import analyze_supply_network


class _FakeHttpResponse(io.BytesIO):
    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class DecisionIntelTests(unittest.TestCase):
    def test_insights_explain_root_cause_facilities_and_impact(self) -> None:
        report = analyze_supply_network(build_challenge_baseline())
        self.assertGreaterEqual(len(report.decision_insights), 1)

        med_x_insights = [
            ins
            for ins in report.decision_insights
            if ins.medicine_id == "MED-X" and "FAC-A" in ins.affected_facilities
        ]
        self.assertTrue(med_x_insights)
        insight = med_x_insights[0]
        self.assertIn("4.0 days", insight.why_it_occurs)
        self.assertIn("FAC-B", insight.affected_facilities)
        self.assertIn("transfer", insight.recommended_action.lower())
        self.assertIn("extends", insight.quantified_impact.lower())

    def test_no_donor_in_range_recommends_emergency_procurement_and_expiry_alert(self) -> None:
        # Strict 5 km limit prevents all inter-facility transfers so fallback triggers.
        report = analyze_supply_network(
            build_metro_network(),
            SupplyChainConfig(max_transfer_distance_km=5.0),
        )
        self.assertEqual(len(report.transfer_proposals), 0)
        actions = " ".join(ins.recommended_action for ins in report.decision_insights)
        self.assertIn("Issue purchase order", actions)
        titles = " ".join(ins.title for ins in report.decision_insights)
        self.assertIn("Expiry Wastage Alert", titles)

    def test_offline_and_gemini_executive_briefing_paths(self) -> None:
        previous = os.environ.pop("GEMINI_API_KEY", None)
        try:
            report = analyze_supply_network(build_challenge_baseline())
            offline = generate_executive_briefing(report.summary, report.decision_insights)
            self.assertIn("Network Summary:", offline)

            os.environ["GEMINI_API_KEY"] = "fake-test-key-for-mocked-endpoint"
            mock_payload = json.dumps(
                {"candidates": [{"content": {"parts": [{"text": "Mocked briefing."}]}}]}
            ).encode("utf-8")
            with patch(
                "urllib.request.urlopen",
                return_value=_FakeHttpResponse(mock_payload),
            ):
                online = generate_executive_briefing(report.summary, report.decision_insights)
                self.assertEqual(online, "Mocked briefing.")

            with patch("urllib.request.urlopen", side_effect=TimeoutError("timeout")):
                fallback = generate_executive_briefing(report.summary, report.decision_insights)
                self.assertIn("Network Summary:", fallback)
        finally:
            os.environ.pop("GEMINI_API_KEY", None)
            if previous is not None:
                os.environ["GEMINI_API_KEY"] = previous


if __name__ == "__main__":
    unittest.main()
