from risk_assessment.classification.identifiers import TINGermany


def test_positive():
    identifier = TINGermany()

    assert identifier.is_of_this_type("12 345 678 903"), "12 345 678 903"
    assert identifier.is_of_this_type("12345678903"), "12345678903"
    assert identifier.is_of_this_type("96480255173"), "96480255173"
    assert identifier.is_of_this_type("12.345.678.903"), "12.345.678.903"
    assert identifier.is_of_this_type("12,345,678,903"), "12,345,678,903"
    assert identifier.is_of_this_type("12/345/678/903"), "12/345/678/903"


def test_negative():
    identifier = TINGermany()

    assert not identifier.is_of_this_type("12 345 678 901"), "12 345 678 901"
    assert not identifier.is_of_this_type("06480255173"), "06480255173"
    assert not identifier.is_of_this_type("12 345 678 903903"), "12 345 678 903903"
    # Two digits repeat, where only one is allowed
    assert not identifier.is_of_this_type("12 345 678 913"), "12 345 678 913"
    # Eleven valid digits and one more
    assert not identifier.is_of_this_type("122356789050"), "122356789050"
    assert not identifier.is_of_this_type("12.235/678.905"), "12.235/678.905"
    assert not identifier.is_of_this_type("12.235.678.904"), "12.235.678.904"
