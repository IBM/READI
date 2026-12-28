from risk_assessment.classification.identifiers.national_identifier import NIRFrance


def test_positive():
    identifier = NIRFrance()

    assert identifier.is_of_this_type("2 55 08 14 168 025 38"), "2 55 08 14 168 025 38"
    assert identifier.is_of_this_type("255081416802538"), "255081416802538"


def test_negative():
    identifier = NIRFrance()

    assert not identifier.is_of_this_type("2 55 08 14 168 025 39"), "2 55 08 14 168 025 39"
    assert not identifier.is_of_this_type("1 85 02 75 116 001 42"), "1 85 02 75 116 001 42"
