from risk_assessment.classification.identifiers.time import InternationalDayOfTheWeek


def test_positive():
    identifier = InternationalDayOfTheWeek()

    assert identifier.is_of_this_type("monday"), "monday"
    assert identifier.is_of_this_type("lunes"), "lunes"
    assert identifier.is_of_this_type("montag"), "montag"


def test_negative():
    identifier = InternationalDayOfTheWeek()

    assert not identifier.is_of_this_type("notaday"), "notaday"
