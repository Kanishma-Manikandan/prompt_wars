"""Unit tests for SupplyChainConfig validation and CLI entry point."""

from __future__ import annotations

import contextlib
import io
import json
import unittest

from medchain.__main__ import main
from medchain.config import SupplyChainConfig


class ConfigAndCliTests(unittest.TestCase):
    def test_config_rejects_invalid_hyperparameters(self) -> None:
        with self.assertRaises(ValueError):
            SupplyChainConfig(ewma_alpha=0.0)
        with self.assertRaises(ValueError):
            SupplyChainConfig(trend_weight=1.5)
        with self.assertRaises(ValueError):
            SupplyChainConfig(critical_stockout_days=12.0, high_stockout_days=8.0)
        with self.assertRaises(ValueError):
            SupplyChainConfig(moderate_stockout_days=5.0)
        with self.assertRaises(ValueError):
            SupplyChainConfig(expiry_warning_days=0)
        with self.assertRaises(ValueError):
            SupplyChainConfig(safety_stock_days=20.0, target_coverage_days=10.0)
        with self.assertRaises(ValueError):
            SupplyChainConfig(max_transfer_distance_km=0.0)
        with self.assertRaises(ValueError):
            SupplyChainConfig(demand_multiplier=0.0)

    def test_cli_text_json_multiplier_and_invalid_scenario_exit_codes(self) -> None:
        text_out = io.StringIO()
        with contextlib.redirect_stdout(text_out):
            text_code = main(
                ["--cli", "--scenario", "metro_network", "--demand-multiplier", "1.5"]
            )
        self.assertEqual(text_code, 0)
        rendered = text_out.getvalue()
        self.assertIn("[1] Predictive Stockout Alerts:", rendered)
        self.assertIn("[5] AI Decision Intelligence:", rendered)

        json_out = io.StringIO()
        with contextlib.redirect_stdout(json_out):
            code = main(["--cli", "--json", "--scenario", "challenge_baseline"])
        self.assertEqual(code, 0)
        parsed = json.loads(json_out.getvalue())
        self.assertEqual(parsed["scenario"]["scenario_id"], "challenge_baseline")
        self.assertIn("transfer_proposals", parsed)

        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            bad_code = main(["--cli", "--scenario", "does_not_exist"])
        self.assertEqual(bad_code, 1)
        self.assertIn("Unknown scenario", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
