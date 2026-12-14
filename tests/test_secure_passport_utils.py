from common.secure_passport import canonical_json, canonicalize_json, sha256_json


def test_rfc8785_object_key_order_does_not_change_output() -> None:
    first = {
        "z": 1,
        "a": {
            "currency": "EUR",
            "value": 120,
        },
    }
    second = {
        "a": {
            "value": 120,
            "currency": "EUR",
        },
        "z": 1,
    }

    assert canonicalize_json(first) == canonicalize_json(second)
    assert sha256_json(first) == sha256_json(second)


def test_canonical_json_has_no_insignificant_whitespace() -> None:
    assert canonical_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'


def test_array_order_remains_security_relevant() -> None:
    first = {"permitted_hops": ["patient-agent", "hospital-agent"]}
    second = {"permitted_hops": ["hospital-agent", "patient-agent"]}

    assert sha256_json(first) != sha256_json(second)


def test_protobuf_integral_float_normalizes_to_integer() -> None:
    assert canonicalize_json({"amount": 120}) == canonicalize_json(
        {"amount": 120.0}
    )


def test_non_integral_number_is_not_changed_to_integer() -> None:
    assert sha256_json({"amount": 120.5}) != sha256_json(
        {"amount": 120}
    )


def test_unicode_canonicalization_is_stable() -> None:
    first = {"display": "Café", "code": "T123"}
    second = {"code": "T123", "display": "Café"}

    assert canonicalize_json(first) == canonicalize_json(second)
