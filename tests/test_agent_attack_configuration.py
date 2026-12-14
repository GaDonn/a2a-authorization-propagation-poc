"""Agent processes reject unsupported attack-generation settings before business processing."""
import asyncio
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest


@pytest.mark.parametrize("package,executor_name,processing_function", [
    ("patient_agent", "PatientAgentExecutor", "create_validated_patient_payload"),
    ("hospital_agent", "HospitalAgentExecutor", "validate_healthcare_resources"),
    ("insurance_agent", "InsuranceAgentExecutor", "validate_insurance_input"),
])
def test_unsupported_attack_setting_stops_processing(
    monkeypatch, package, executor_name, processing_function,
) -> None:
    module = import_module(f"{package}.agent_executor")
    monkeypatch.setattr(module, "ATTACK", "tamper")
    monkeypatch.setattr(module, "REQUEST_AUTHENTICATION", "off")
    processing = Mock()
    monkeypatch.setattr(module, processing_function, processing)
    context = SimpleNamespace(message=None, get_user_input=lambda: "Reimburse Claim/claim-001.")
    queue = SimpleNamespace(enqueue_event=AsyncMock())

    asyncio.run(getattr(module, executor_name)().execute(context, queue))

    processing.assert_not_called()
    queue.enqueue_event.assert_awaited_once()
    response = queue.enqueue_event.call_args.args[0]
    text = " ".join(part.text for part in response.parts)
    assert "does not support attack injection through ATTACK" in text
    assert "Use ATTACK=none" in text
