"""Recommended identifier lists for common use cases.

This module provides pre-configured lists of identifiers for specific
compliance requirements like HIPAA, covering the 18 types of Protected
Health Information (PHI) specified by HIPAA regulations.
"""

from risk_assessment.classification.identifiers import (
    IBAN,
    IP,
    SSN,
    SWIFT,
    URI,
    City,
    Country,
    CreditCard,
    DateTime,
    Email,
    ICDv9,
    ICDv10,
    Identifier,
    Person,
    Phone,
    UnitedStateState,
    USPhone,
    USPostalAddress,
    ZipCode,
)

HIPAA: list[Identifier] = [
    Person(),
    USPostalAddress(),
    City(),
    Country(),
    UnitedStateState(),
    Email(),
    ZipCode(),
    DateTime(),
    Phone(),
    USPhone(),
    ICDv9(),
    ICDv10(),
    URI(),
    SSN(),
    IP(),
    SWIFT(),
    IBAN(),
    CreditCard(),
]
