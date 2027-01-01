from risk_assessment.classification.identifiers.national_identifier import USPassport


def test_positive():
    identifier = USPassport()

    assert identifier.is_of_this_type("A12345678"), "A12345678"
    assert identifier.is_of_this_type("Passport: B98765432"), "Passport: B98765432"
    assert identifier.is_of_this_type("passport # C12345678"), "passport # C12345678"
    assert identifier.is_of_this_type("Passport Number: D12345678"), "Passport Number: D12345678"


def test_negative():
    identifier = USPassport()

    assert not identifier.is_of_this_type("not a passport"), "not a passport"
    assert not identifier.is_of_this_type("123456789"), "123456789"
