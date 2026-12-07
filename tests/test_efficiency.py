"""Efficiency and scalability benchmark tests (latency + peak memory)."""

from __future__ import annotations

import time
import tracemalloc
import unittest
from datetime import date, timedelta

from medchain.domain import (
    ConsumptionRecord,
    Facility,
    InventoryBatch,
    MedicineSpec,
    SupplyScenario,
)
from medchain.engine import analyze_supply_network


def _build_synthetic_network(num_facilities: int, num_medicines: int) -> SupplyScenario:
    ref = date(2026, 12, 7)
    facilities = tuple(
        Facility(
            facility_id=f"FAC-{i:03d}",
            name=f"Facility {i}",
            facility_type="Hospital",
            region="Metro",
            latitude=12.90 + (i % 10) * 0.015,
            longitude=77.50 + (i // 10) * 0.015,
            has_cold_chain=True,
        )
        for i in range(num_facilities)
    )
    medicines = tuple(
        MedicineSpec(
            medicine_id=f"MED-{m:02d}",
            name=f"Medicine {m}",
            category="Essential",
            unit_cost_usd=10.0 + m,
        )
        for m in range(num_medicines)
    )

    batches: list[InventoryBatch] = []
    records: list[ConsumptionRecord] = []
    for fi in range(num_facilities):
        for mi in range(num_medicines):
            qty = 4 if (fi + mi) % 4 == 0 else 120
            batches.append(
                InventoryBatch(
                    batch_id=f"B-{fi}-{mi}",
                    facility_id=f"FAC-{fi:03d}",
                    medicine_id=f"MED-{mi:02d}",
                    quantity=qty,
                    expiry_date=ref + timedelta(days=15 + ((fi + mi) % 60)),
                )
            )
            records.append(
                ConsumptionRecord(
                    facility_id=f"FAC-{fi:03d}",
                    medicine_id=f"MED-{mi:02d}",
                    daily_usage=(2.0,) * 14,
                )
            )

    return SupplyScenario(
        scenario_id=f"perf_{num_facilities}x{num_medicines}",
        name="Benchmark Network",
        description="Synthetic scale benchmark",
        reference_date=ref,
        facilities=facilities,
        medicines=medicines,
        batches=tuple(batches),
        consumption_records=tuple(records),
    )


class EfficiencyTests(unittest.TestCase):
    def test_1000_batches_completes_under_250ms(self) -> None:
        scenario = _build_synthetic_network(50, 20)
        start = time.perf_counter()
        report = analyze_supply_network(scenario)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        self.assertEqual(report.summary["batch_count"], 1000)
        self.assertLess(elapsed_ms, 250.0, f"Pipeline took {elapsed_ms:.1f} ms")

    def test_worst_case_dense_3000_batches_bounded_memory_and_latency(self) -> None:
        # Worst case: 100 nearby facilities, 30 medicines, dense transfer matching.
        scenario = _build_synthetic_network(100, 30)

        # Measure wall-clock latency cleanly without tracemalloc instrumentation overhead.
        start = time.perf_counter()
        report = analyze_supply_network(scenario)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        tracemalloc.start()
        analyze_supply_network(scenario)
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        peak_mb = peak_bytes / (1024 * 1024)
        self.assertEqual(report.summary["batch_count"], 3000)
        self.assertGreater(len(report.transfer_proposals), 500)
        self.assertLess(elapsed_ms, 1000.0, f"Dense 3000-batch run took {elapsed_ms:.1f} ms")
        self.assertLess(peak_mb, 25.0, f"Peak memory exceeded budget: {peak_mb:.2f} MiB")

    def test_500_facility_network_scales_within_budget(self) -> None:
        scenario = _build_synthetic_network(500, 5)
        start = time.perf_counter()
        report = analyze_supply_network(scenario)
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        self.assertEqual(report.summary["facility_count"], 500)
        self.assertLess(elapsed_ms, 4000.0, f"500-facility network took {elapsed_ms:.1f} ms")


if __name__ == "__main__":
    unittest.main()
