from risk_assessment.classification.identifiers.age import AgeImproved


def test_positive():
    identifier = AgeImproved()

    assert identifier.is_of_this_type("25 year old"), "25 year old"
    assert identifier.is_of_this_type("at age 80"), "at age 80"
    assert identifier.is_of_this_type("died at age 80"), "died at age 80"
    assert identifier.is_of_this_type("died at the age of 80"), "died at the age of 80"


def test_negative():
    identifier = AgeImproved()

    assert not identifier.is_of_this_type("died at age"), "died at age"
    assert not identifier.is_of_this_type("no age here"), "no age here"
