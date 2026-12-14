# Architecture

The wire workflow is reimbursement-client → Patient Agent → Hospital Agent → Insurance Agent. The authorization delegation path starts with user → Patient Agent → Hospital Agent → Insurance Agent. The reimbursement client is the initiating request sender rather than an extra delegation entry.

| Participant | Responsibility | Entrypoint |
| --- | --- | --- |
| Client | Initiates the reimbursement request; signs it in C3 | `test_client.py` |
| Patient Agent | Builds consistent synthetic resources and structured authorization; creates caller context and C2 evidence | `patient_agent/agent_executor.py` |
| Hospital Agent | Verifies inbound material, validates the claim, enriches provenance and appends delegation evidence | `hospital_agent/agent_executor.py` |
| Insurance Agent | Verifies request and inherited evidence, validates application constraints and decides | `insurance_agent/agent_executor.py` |

## Distinct security objects

| Object | Verified information | Boundary |
| --- | --- | --- |
| Secure Passport v1 CallerContext | Caller identity, session/context state and an Ed25519 signature over state in this implementation | Current caller context |
| C2 companion artifact | Bound origin context, authorization-details hash, timestamps, authorization nonce, expected delegation path and shared HMAC integrity | Inherited evidence inside the shared-key trust domain |
| C3 request envelope | Sender, receiver, message ID, text and selected metadata digests, validity interval, request nonce and Ed25519 signature | Direct request from the immediate sender |
| FHIR-like Provenance resource | Application processing history represented by synthetic resources | Application data, distinct from authorization delegation |

`common/healthcare_factory.py` loads synthetic templates, sets fresh timestamps and validates cross-resource consistency. `common/hospital_processing.py` and `common/insurance_processing.py` implement application checks. `common/wire_client.py` handles the SDK wire representation. Canonicalization uses RFC 8785 with integral-float normalization for protobuf Struct values.

`common/fail_closed.py` checks inbound C3 requests before business processing. The two replay domains have separate process-local caches:

- **Request replay:** all three agent executors check and consume request nonces whenever `REQUEST_AUTHENTICATION=on`. Consumption follows successful request-envelope verification and precedes C1/C2 and application validation. This check is independent of `REPLAY_PROTECTION`.
- **Authorization-artifact replay:** Insurance checks artifact nonces only when `MODE=extended` and `REPLAY_PROTECTION=on`. It consumes the nonce after the artifact, authorization binding, delegation path and application inputs have passed validation, before making the reimbursement decision.

Evaluation scripts and isolated tests supply their own caches explicitly. Both cache types are local to the process and are cleared on restart.

## Configuration names

The network runner and benchmark use different labels for the same incremental mechanism sets; labels are retained for traceability.

| ID | Network runner label | Benchmark label | MODE | REQUEST_AUTHENTICATION |
| --- | --- | --- | --- | --- |
| C0 | `C0_baseline` | `C0_baseline` | `baseline` | `off` |
| C1 | `C1_standard_passport` | `C1_secure_passport_v1` | `passport` | `off` |
| C2 | `C2_extended` | `C2_extended_secure_passport` | `extended` | `off` |
| C3 | `C3_extended_signed` | `C3_extended_plus_per_hop_security` | `extended` | `on` |

The baseline and intermediate modes exist for comparison. The benign network runner sets `REPLAY_PROTECTION=off` for every row, disabling authorization-artifact replay checks. Request replay checks remain active in its C3 row because that row sets `REQUEST_AUTHENTICATION=on`. Dedicated experiments exercise repeated requests and artifacts separately.

## Reading the implementation

Start with each agent's `agent_executor.py` to follow an incoming request. The `__main__.py` files configure the A2A server and AgentCard. For the benign application flow, follow `healthcare_factory.py`, `hospital_processing.py` and `insurance_processing.py`; for C1–C3, follow the security modules listed above.

Agent processes support only `ATTACK=none`. The adversarial matrix and benchmark build controlled requests themselves. `tests/test_patient_agent_payload.py` exercises the real Patient executor with its outbound HTTP call replaced locally; `tests/test_agent_attack_configuration.py` checks that unsupported attack settings stop business processing.
