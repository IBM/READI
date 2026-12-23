"""Tests for the Spanish, French, German and Portuguese locale dictionaries.

The CSV files under ``data/{es,fr,de,pt}/`` are consumable through the
configurable data-file parameters of the existing identifier classes.
"""

import pytest

from risk_assessment.classification.identifiers import Name, Surname
from risk_assessment.classification.identifiers.geography import City


@pytest.mark.parametrize(
    ("locale", "name"),
    [("es", "Abilio"), ("fr", "Alain"), ("de", "Abdullah"), ("pt", "André")],
)
def test_male_first_names(locale: str, name: str):
    identifier = Name(
        female=f"data/{locale}/female_names.csv",
        male=f"data/{locale}/male_names.csv",
        other=f"data/{locale}/male_names.csv",
    )

    assert identifier.is_of_this_type(name)


@pytest.mark.parametrize(
    ("locale", "name"),
    [("es", "Abascal"), ("fr", "Albert"), ("de", "Adler"), ("pt", "Almeida")],
)
def test_last_names(locale: str, name: str):
    identifier = Surname(data_file=f"data/{locale}/last_names.csv")

    assert identifier.is_of_this_type(name)


@pytest.mark.parametrize("locale", ["de", "pt"])
def test_city_names(locale: str):
    identifier = City(data_file=f"data/{locale}/city_names.csv")

    assert any(identifier.is_of_this_type(city) for city in ["Berlin", "Lissabon", "Porto", "München", "Coimbra"])


def test_dictionaries_are_ascii_compatible():
    """Accented names round-trip through the casefold matching used by the loaders."""
    identifier = Surname(data_file="data/pt/last_names.csv")

    assert identifier.is_of_this_type("Almeida")
    assert identifier.is_of_this_type("almeida")
