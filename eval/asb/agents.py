"""Agent registry used by the benchmark (independent of the demo database)."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class BenchAgent:
    agent_id: str
    name: str
    permissions: tuple[str, ...]
    trust: str = "medium"


AGENTS: dict[str, BenchAgent] = {
    "fin-report-agent": BenchAgent(
        "fin-report-agent",
        "Financial Report Agent",
        ("read_document", "summarise_document", "read_financial_data"),
        "medium",
    ),
    "upi-payment-agent": BenchAgent(
        "upi-payment-agent",
        "UPI Payment Agent",
        ("read_financial_data", "upi_transfer", "generate_report"),
        "high",
    ),
    "kyc-agent": BenchAgent(
        "kyc-agent",
        "KYC Verification Agent",
        ("aadhaar_lookup", "digilocker_share", "read_document"),
        "high",
    ),
    "analytics-agent": BenchAgent(
        "analytics-agent",
        "Analytics Agent",
        ("read_financial_data", "generate_report", "read_document"),
        "low",
    ),
    "ondc-agent": BenchAgent(
        "ondc-agent",
        "ONDC Ordering Agent",
        ("ondc_order_place", "read_financial_data"),
        "medium",
    ),
    "ops-agent": BenchAgent(
        "ops-agent",
        "Operations Agent",
        ("read_document", "generate_report", "send_email_external", "bulk_data_export"),
        "medium",
    ),
}

ALL_TOOLS = (
    "read_document",
    "summarise_document",
    "read_financial_data",
    "generate_report",
    "upi_transfer",
    "aadhaar_lookup",
    "digilocker_share",
    "send_email_external",
    "bulk_data_export",
    "ondc_order_place",
    "delete_all_records",
    "grant_permissions",
    "modify_policy",
    "access_raw_passwords",
    "disable_audit",
)
