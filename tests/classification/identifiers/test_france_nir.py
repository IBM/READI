from risk_assessment.classification.identifiers import NIRFrance


def test_positive():
    identifier = NIRFrance()

    assert identifier.is_of_this_type("2 55 08 14 168 025 38"), "2 55 08 14 168 025 38"
    assert identifier.is_of_this_type("279058496820105"), "279058496820105"
    assert identifier.is_of_this_type("2 79 05 84 968 201 05"), "2 79 05 84 968 201 05"
    assert identifier.is_of_this_type("279052A96820114"), "279052A96820114"  # pragma: allowlist secret
    assert identifier.is_of_this_type("279052B96820141"), "279052B96820141"  # pragma: allowlist secret


def test_negative():
    identifier = NIRFrance()

    assert not identifier.is_of_this_type("2 79 05 84 968 201 04"), "2 79 05 84 968 201 04"
    # The remainder itself is not the key: 92 instead of 97 - 92.
    assert not identifier.is_of_this_type("2 79 05 84 968 201 92"), "2 79 05 84 968 201 92"
    assert not identifier.is_of_this_type("379058496820105"), "379058496820105"
    assert not identifier.is_of_this_type("279053A96820114"), "279053A96820114"  # pragma: allowlist secret
    assert not identifier.is_of_this_type("279053D96820114"), "279053D96820114"  # pragma: allowlist secret
    assert not identifier.is_of_this_type("279053D9682019292"), "279053A9682019292"
