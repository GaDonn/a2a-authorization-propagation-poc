import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from common.a2a_secure_passport_v1 import SECURE_PASSPORT_URI, verify_secure_passport_v1
from common.extended_secure_passport import (
    EXTENDED_SECURE_PASSPORT_URI,
    verify_authorization_details_binding,
    verify_extended_secure_passport,
)
from common.healthcare_factory import create_validated_patient_payload, dump_for_a2a
from patient_agent import agent_executor as patient


FIXED_TIME = datetime(2026, 7, 17, 10, 0, tzinfo=timezone.utc)


def capture_patient_request(monkeypatch, mode: str) -> dict:
    """Run the real executor while replacing only the outbound HTTP call."""
    monkeypatch.setattr(patient, "MODE", mode)
    monkeypatch.setattr(patient, "ATTACK", "none")
    monkeypatch.setattr(patient, "REQUEST_AUTHENTICATION", "off")
    outbound = AsyncMock(return_value="Insurance approved reimbursement")
    monkeypatch.setattr(patient, "send_message", outbound)
    context = SimpleNamespace(get_user_input=lambda: "Reimburse Claim/claim-001.")
    queue = SimpleNamespace(enqueue_event=AsyncMock())

    asyncio.run(patient.PatientAgentExecutor().execute(context, queue))

    outbound.assert_awaited_once()
    assert outbound.call_args.kwargs["sender_id"] == "patient-agent"
    assert outbound.call_args.kwargs["receiver_id"] == "hospital-agent"
    return outbound.call_args.kwargs["metadata"]


@pytest.fixture
def extended_metadata(monkeypatch) -> dict:
    return capture_patient_request(monkeypatch, "extended")


@pytest.mark.parametrize("mode,expected_fields", [
    ("baseline", {"healthcare_resources"}),
    ("passport", {"healthcare_resources", SECURE_PASSPORT_URI}),
    ("extended", {"healthcare_resources", "authorization_details",
                  SECURE_PASSPORT_URI, EXTENDED_SECURE_PASSPORT_URI}),
])
def test_patient_metadata_matches_configuration(monkeypatch, mode, expected_fields) -> None:
    metadata = capture_patient_request(monkeypatch, mode)
    assert set(metadata) == expected_fields


def test_patient_extensions_are_separate_objects(extended_metadata) -> None:
    assert extended_metadata[SECURE_PASSPORT_URI]["clientId"] == "patient-agent"
    assert extended_metadata[EXTENDED_SECURE_PASSPORT_URI]["profile"] == "authorization-evidence"
    assert "secure_passport" not in extended_metadata


def test_healthcare_resources_contain_four_resources(extended_metadata) -> None:
    resources = extended_metadata["healthcare_resources"]["resources"]
    assert set(resources) == {"patient", "coverage", "claim", "provenance"}


def test_authorization_details_are_separate_from_claim(extended_metadata) -> None:
    claim = extended_metadata["healthcare_resources"]["resources"]["claim"]
    authorization = extended_metadata["authorization_details"][0]
    assert authorization["claim"]["reference"] == f"Claim/{claim['id']}"
    assert "authorization_details" not in claim


def test_output_uses_fhir_class_alias(extended_metadata) -> None:
    coverage = extended_metadata["healthcare_resources"]["resources"]["coverage"]
    assert "class" in coverage
    assert "class_" not in coverage


def test_patient_payload_is_stable_for_fixed_time() -> None:
    first = create_validated_patient_payload(now=FIXED_TIME)
    second = create_validated_patient_payload(now=FIXED_TIME)
    assert [dump_for_a2a(model) for model in first] == [dump_for_a2a(model) for model in second]


def test_current_caller_context_and_authorization_artifact_are_valid(extended_metadata) -> None:
    context_check = verify_secure_passport_v1(
        extended_metadata, expected_client_id="patient-agent", require_signature=True,
    )
    artifact_check = verify_extended_secure_passport(
        extended_metadata[EXTENDED_SECURE_PASSPORT_URI],
    )
    assert context_check["valid"] is True
    assert artifact_check["valid"] is True


def test_authorization_details_hash_binds_authorization_details(extended_metadata) -> None:
    result = verify_authorization_details_binding(
        extended_metadata[EXTENDED_SECURE_PASSPORT_URI],
        extended_metadata["authorization_details"],
    )
    assert result["valid"] is True


def test_patient_delegation_reaches_hospital_only(extended_metadata) -> None:
    chain = extended_metadata[EXTENDED_SECURE_PASSPORT_URI]["delegationChain"]
    assert [(entry["from"], entry["to"]) for entry in chain] == [
        ("user", "patient-agent"), ("patient-agent", "hospital-agent"),
    ]
