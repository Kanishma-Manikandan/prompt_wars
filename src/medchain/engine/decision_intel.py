"""AI Decision Intelligence engine.

Synthesizes quantitative predictions, expiry diagnostics, redistribution proposals,
and procurement plans into transparent causal explanations answering:
  1. Why is a shortage or wastage risk occurring?
  2. Which facilities and medicines are affected?
  3. Which supply-chain actions resolve or mitigate the risk, with quantified impact?

Supports optional Gemini API executive briefing generation when `GEMINI_API_KEY` is
configured in the environment, while guaranteeing 100% deterministic offline operation.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from collections import defaultdict
from typing import Any

from medchain.domain import (
    DecisionInsight,
    ExpiryRisk,
    Facility,
    MedicineSpec,
    ProcurementRecommendation,
    RiskSeverity,
    StockoutPrediction,
    TransferProposal,
)

_SEVERITY_RANK = {
    RiskSeverity.CRITICAL: 0,
    RiskSeverity.HIGH: 1,
    RiskSeverity.MODERATE: 2,
    RiskSeverity.LOW: 3,
    RiskSeverity.HEALTHY: 4,
}


def _describe_trend(slope: float) -> str:
    if slope > 0.05:
        return "rising"
    if slope < -0.05:
        return "declining"
    return "steady"


def _build_stockout_insight(
    insight_id: str,
    pred: StockoutPrediction,
    facilities: dict[str, Facility],
    med: MedicineSpec | None,
    inbound_proposals: list[TransferProposal],
    proc_rec: ProcurementRecommendation | None,
) -> DecisionInsight:
    fac_name = (
        facilities[pred.facility_id].name if pred.facility_id in facilities else pred.facility_id
    )
    med_name = med.name if med else pred.medicine_id
    unit = med.unit if med else "units"
    dos_str = f"{pred.days_until_stockout:.1f}" if pred.days_until_stockout is not None else "N/A"
    lead_note = (
        f" while supplier lead time is {med.lead_time_days} days"
        if med
        and pred.days_until_stockout is not None
        and pred.days_until_stockout <= med.lead_time_days
        else ""
    )
    why = (
        f"{fac_name} holds {pred.current_usable_stock} usable {unit} of {med_name} against "
        f"a {_describe_trend(pred.demand_trend_per_day)} burn rate of "
        f"{pred.predicted_daily_demand:.2f} {unit}/day (~{dos_str} days of supply{lead_note})."
    )

    affected: list[str] = [pred.facility_id]
    actions: list[str] = []
    impacts: list[str] = []

    if inbound_proposals:
        total_in = sum(t.quantity for t in inbound_proposals)
        rescued = sum(t.units_saved_from_expiry for t in inbound_proposals)
        saved_usd = sum(t.estimated_value_saved_usd for t in inbound_proposals)
        donors_desc = ", ".join(
            f"{facilities[t.source_facility_id].name} ({t.quantity} {unit} from batch "
            f"{t.batch_id}, {t.distance_km:.0f} km away)"
            for t in inbound_proposals
            if t.source_facility_id in facilities
        )
        for t in inbound_proposals:
            if t.source_facility_id not in affected:
                affected.append(t.source_facility_id)

        new_dos = inbound_proposals[-1].target_days_of_supply_after_transfer
        new_dos_str = f"{new_dos:.1f}" if new_dos is not None else "extended"
        actions.append(
            f"Approve inter-facility transfer of {total_in} {unit} from {donors_desc}."
        )
        impact_msg = f"Extends {fac_name} coverage from {dos_str} days to {new_dos_str} days"
        if rescued > 0:
            impact_msg += (
                f" and prevents expiry of {rescued} {unit} (${saved_usd:.2f} value saved)"
            )
        impacts.append(impact_msg + ".")

    if proc_rec is not None:
        actions.append(
            f"Issue purchase order for {proc_rec.recommended_order_quantity} {unit} "
            f"(est. ${proc_rec.estimated_cost_usd:.2f}, {proc_rec.lead_time_days}-day lead time)."
        )
        impacts.append("Restores target 30-day safety coverage after supplier delivery.")

    if not actions:
        actions.append(
            "Escalate emergency supplier expedited order; no nearby donor surplus available."
        )
        impacts.append("Prevents imminent clinical stockout disruption.")

    return DecisionInsight(
        insight_id=insight_id,
        title=f"{pred.severity.value.upper()} Stockout Risk: {med_name} at {fac_name}",
        severity=pred.severity,
        medicine_id=pred.medicine_id,
        affected_facilities=tuple(affected),
        why_it_occurs=why,
        recommended_action=" ".join(actions),
        quantified_impact=" ".join(impacts),
        evidence={
            "days_until_stockout": round(pred.days_until_stockout, 1)
            if pred.days_until_stockout is not None
            else None,
            "inbound_transfer_units": sum(t.quantity for t in inbound_proposals),
            "recommended_order_units": proc_rec.recommended_order_quantity if proc_rec else 0,
        },
    )


def _build_expiry_insight(
    insight_id: str,
    risk: ExpiryRisk,
    residual_waste: int,
    facilities: dict[str, Facility],
    med: MedicineSpec | None,
) -> DecisionInsight:
    fac_name = (
        facilities[risk.facility_id].name if risk.facility_id in facilities else risk.facility_id
    )
    med_name = med.name if med else risk.medicine_id
    unit = med.unit if med else "units"
    unit_cost = med.unit_cost_usd if med else 0.0

    return DecisionInsight(
        insight_id=insight_id,
        title=f"Expiry Wastage Alert: {med_name} Batch {risk.batch_id} at {fac_name}",
        severity=risk.severity,
        medicine_id=risk.medicine_id,
        affected_facilities=(risk.facility_id,),
        why_it_occurs=(
            f"Batch {risk.batch_id} ({risk.quantity} {unit}) expires in "
            f"{risk.days_until_expiry} days ({risk.expiry_date.isoformat()}), exceeding local FEFO "
            f"consumption capacity ({risk.projected_consumed_before_expiry} {unit} projected)."
        ),
        recommended_action=(
            f"Execute {risk.recommended_action.value.replace('_', ' ')} for "
            f"{residual_waste} unallocated {unit}."
        ),
        quantified_impact=(
            f"Avoids ${residual_waste * unit_cost:.2f} in avoidable medicine wastage "
            f"({residual_waste} {unit} at risk)."
        ),
        evidence={
            "batch_id": risk.batch_id,
            "days_until_expiry": risk.days_until_expiry,
            "residual_waste_units": residual_waste,
        },
    )


def build_decision_insights(
    facilities: dict[str, Facility],
    medicines: dict[str, MedicineSpec],
    predictions: list[StockoutPrediction],
    expiry_risks: list[ExpiryRisk],
    transfers: list[TransferProposal],
    procurements: list[ProcurementRecommendation],
) -> list[DecisionInsight]:
    """Generate explainable DecisionInsight cards across all supply-chain risks."""
    transfers_by_target: dict[tuple[str, str], list[TransferProposal]] = defaultdict(list)
    rescued_by_batch: dict[str, int] = defaultdict(int)
    for proposal in transfers:
        transfers_by_target[(proposal.target_facility_id, proposal.medicine_id)].append(proposal)
        rescued_by_batch[proposal.batch_id] += proposal.units_saved_from_expiry

    proc_by_key = {(p.facility_id, p.medicine_id): p for p in procurements}
    insights: list[DecisionInsight] = []
    counter = 1

    alert_severities = {RiskSeverity.CRITICAL, RiskSeverity.HIGH, RiskSeverity.MODERATE}
    for pred in predictions:
        if pred.severity not in alert_severities:
            continue
        key = (pred.facility_id, pred.medicine_id)
        insights.append(
            _build_stockout_insight(
                f"INS-{counter:04d}",
                pred,
                facilities,
                medicines.get(pred.medicine_id),
                transfers_by_target.get(key, []),
                proc_by_key.get(key),
            )
        )
        counter += 1

    for risk in expiry_risks:
        residual_waste = max(0, risk.projected_waste_units - rescued_by_batch.get(risk.batch_id, 0))
        if residual_waste <= 0:
            continue
        insights.append(
            _build_expiry_insight(
                f"INS-{counter:04d}",
                risk,
                residual_waste,
                facilities,
                medicines.get(risk.medicine_id),
            )
        )
        counter += 1

    insights.sort(key=lambda i: (_SEVERITY_RANK[i.severity], i.insight_id))
    return insights


def generate_executive_briefing(summary: dict[str, Any], insights: list[DecisionInsight]) -> str:
    """Produce a concise executive summary, optionally enriched by Gemini if configured."""
    deterministic = (
        f"Network Summary: {summary['critical_stockout_count']} critical and "
        f"{summary['high_stockout_count']} high stockout alerts detected; "
        f"{summary['transfer_proposal_count']} smart redistribution proposals rescue "
        f"{summary['total_units_saved_from_expiry']} expiring units "
        f"(${summary['total_value_saved_usd']:.2f} saved); "
        f"{summary['procurement_count']} supplier purchase orders recommended "
        f"(${summary['total_procurement_cost_usd']:.2f} total)."
    )

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        return deterministic

    top_insights = [
        {
            "title": ins.title,
            "why": ins.why_it_occurs,
            "action": ins.recommended_action,
            "impact": ins.quantified_impact,
        }
        for ins in insights[:5]
    ]
    prompt = (
        "You are a clinical pharmacy supply-chain director. Summarize these verified findings "
        "in 3 concise sentences for hospital operations staff without inventing numbers:\n"
        + json.dumps({"summary": summary, "top_insights": top_insights})
    )
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode("utf-8")
    url = (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        "gemini-2.0-flash:generateContent"
    )
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:  # nosec B310  # noqa: S310
            body = json.loads(resp.read().decode("utf-8"))
        text = str(body["candidates"][0]["content"]["parts"][0]["text"]).strip()
        return text or deterministic
    except (urllib.error.URLError, KeyError, IndexError, ValueError, TimeoutError):
        return deterministic
