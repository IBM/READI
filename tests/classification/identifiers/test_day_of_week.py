from risk_assessment.classification.identifiers.time import InternationalDayOfTheWeek


def test_positive():
    identifier = InternationalDayOfTheWeek()

    assert identifier.is_of_this_type("monday"), "monday"
    assert identifier.is_of_this_type("lunes"), "lunes"
    assert identifier.is_of_this_type("montag"), "montag"


def test_negative():
    identifier = InternationalDayOfTheWeek()

    assert not identifier.is_of_this_type("notaday"), "notaday"


def test_case_insensitive():
    identifier = InternationalDayOfTheWeek()

    assert identifier.is_of_this_type("Monday"), "Monday"
    assert identifier.is_of_this_type("MONDAY"), "MONDAY"
    assert identifier.is_of_this_type("Lunes"), "Lunes"
    assert identifier.is_of_this_type("MONTAG"), "MONTAG"
