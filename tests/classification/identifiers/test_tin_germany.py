from risk_assessment.classification.identifiers.national_identifier import TINGermany


def test_positive():
    identifier = TINGermany()

    assert identifier.is_of_this_type("12 345 678 903"), "12 345 678 903"
    assert identifier.is_of_this_type("12345678903"), "12345678903"


def test_negative():
    identifier = TINGermany()

    assert not identifier.is_of_this_type("12 345 678 901"), "12 345 678 901"
    assert not identifier.is_of_this_type("12 345 678 913"), "12 345 678 913"
