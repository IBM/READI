"""Tests for Portuguese national identifiers (NIF, NISS)."""

from risk_assessment.classification.identifiers import NationalIdentity, NIFPortugal, NISSPortugal


def test_nif_valid():
    identifier = NIFPortugal()

    assert identifier.is_of_this_type("123456789")


def test_nif_valid_with_separators():
    identifier = NIFPortugal()

    assert identifier.is_of_this_type("12345678 9")
    assert identifier.is_of_this_type("12345678-9")
    assert identifier.is_of_this_type("12345678 - 9")


def test_nif_invalid_check_digit():
    identifier = NIFPortugal()

    assert not identifier.is_of_this_type("123456780")
    assert not identifier.is_of_this_type("123456788")


def test_nif_check_digit_zero_case():
    # total of weighted digits is a multiple of 11 (remainder 0), so the
    # check digit is 0 rather than 11 - remainder
    identifier = NIFPortugal()

    assert identifier.is_of_this_type("100000010")


def test_nif_invalid_format():
    identifier = NIFPortugal()

    assert not identifier.is_of_this_type("12345678")
    assert not identifier.is_of_this_type("1234567890")
    assert not identifier.is_of_this_type("12345678A")  # pragma: allowlist secret
    assert not identifier.is_of_this_type("N12345678")


def test_niss_format():
    identifier = NISSPortugal()

    assert identifier.is_of_this_type("11234567896")
    assert identifier.is_of_this_type("21234567896")


def test_niss_invalid_format():
    identifier = NISSPortugal()

    assert not identifier.is_of_this_type("31234567896")
    assert not identifier.is_of_this_type("1123456789")
    assert not identifier.is_of_this_type("112345678967")


def test_national_identity_includes_portugal():
    safe = NationalIdentity(safe=True)
    assert safe.is_of_this_type("123456789")

    unsafe = NationalIdentity(safe=False)
    assert unsafe.is_of_this_type("11234567896")


def test_national_identity_safe_excludes_niss():
    safe = NationalIdentity(safe=True)

    assert not safe.is_of_this_type("11234567896")
