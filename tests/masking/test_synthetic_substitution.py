"""Tests for the synthetic substitution masking action."""

import pytest

from risk_assessment.masking.actions import synthetic_substitution_factory


@pytest.fixture()
def action():
    return synthetic_substitution_factory(seed=42)


def test_replaces_person_with_different_name(action):
    result = action("Person", "John Doe")
    assert isinstance(result, str)
    assert len(result) > 0
    assert result != "John Doe"


def test_replaces_email_with_valid_email(action):
    result = action("Email", "john@example.com")
    assert "@" in result
    assert result != "john@example.com"


def test_replaces_phone(action):
    result = action("Phone", "+1-555-123-4567")
    assert isinstance(result, str)
    assert len(result) > 0
    assert result != "+1-555-123-4567"


def test_replaces_ssn(action):
    result = action("SSN", "123-45-6789")
    assert isinstance(result, str)
    assert result != "123-45-6789"


def test_replaces_unknown_type_with_word(action):
    result = action("SomeCustomType", "sensitive value")
    assert isinstance(result, str)
    assert len(result) > 0


def test_deterministic_for_same_input(action):
    assert action("Person", "Alice Smith") == action("Person", "Alice Smith")


def test_different_entities_get_different_replacements(action):
    assert action("Person", "Alice Smith") != action("Person", "Bob Jones")


def test_same_text_different_type_gets_different_replacement(action):
    person = action("Person", "Paris")
    city = action("City", "Paris")
    assert person != city


def test_seed_reproducibility():
    first = synthetic_substitution_factory(seed=99)
    second = synthetic_substitution_factory(seed=99)
    assert first("Person", "John Doe") == second("Person", "John Doe")


def test_locale_configuration():
    pt = synthetic_substitution_factory(locale="pt_PT", seed=7)
    result = pt("Person", "João Silva")
    assert isinstance(result, str)
    assert len(result) > 0


def test_many_types_all_produce_output(action):
    types_and_inputs = [
        ("Person", "John Doe"),
        ("Email", "a@b.co"),
        ("Phone", "555-1234"),
        ("CreditCardNumber", "4111111111111111"),
        ("IPAddress", "192.168.1.1"),
        ("City", "London"),
        ("Country", "France"),
        ("ZipCode", "90210"),
        ("SSN", "123-45-6789"),
        ("URL", "https://example.com"),
        ("Address", "123 Main St"),
        ("Job Title", "Software Engineer"),
        ("Organization", "Acme Corp"),
    ]
    for entity_type, text in types_and_inputs:
        result = action(entity_type, text)
        assert isinstance(result, str) and len(result) > 0, f"{entity_type} produced empty output"


def test_mapping_persists_across_calls(action):
    """Same entity text seen later in the same session gets the same replacement."""
    first = action("Email", "user@domain.com")
    second = action("Email", "user@domain.com")
    assert first == second
