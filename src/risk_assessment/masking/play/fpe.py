"""Integer-domain format-preserving encryption.

The construction is a balanced Feistel network over a keyed PRF, followed
by cycle-walking to restrict the permutation to ``[0, domain_size)``.
It is deliberately small and reviewable; it is not a NIST-validated
implementation and does not claim FF1/FF3 compatibility.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Final

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_ROUNDS: Final = 10


def derive_key(key: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive a purpose-specific key with HKDF-SHA256."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info).derive(key)


class IntegerCipher:
    """A keyed permutation of ``[0, domain_size)``."""

    def __init__(self, key: bytes, *, tweak: bytes, context: bytes, domain_size: int) -> None:
        if domain_size < 2:
            raise ValueError("IntegerCipher requires a domain of at least two values")
        self.domain_size = domain_size
        self._key = derive_key(
            key,
            b"readi-play-fpe-v1"
            + len(tweak).to_bytes(2, "big")
            + tweak
            + len(context).to_bytes(2, "big")
            + context
            + domain_size.to_bytes(32, "big"),
        )
        bits = max(2, (domain_size - 1).bit_length())
        if bits % 2:
            bits += 1
        self._half_bits = bits // 2
        self._half_bytes = (self._half_bits + 7) // 8
        self._mask = (1 << self._half_bits) - 1

    def _round_function(self, value: int, round_number: int) -> int:
        message = round_number.to_bytes(1, "big") + value.to_bytes(self._half_bytes, "big")
        digest = hmac.new(self._key, message, hashlib.sha256).digest()
        return int.from_bytes(digest[: self._half_bytes], "big") & self._mask

    def _permute(self, value: int) -> int:
        left = (value >> self._half_bits) & self._mask
        right = value & self._mask
        for round_number in range(_ROUNDS):
            left, right = right, left ^ self._round_function(right, round_number)
        return (left << self._half_bits) | right

    def _unpermute(self, value: int) -> int:
        left = (value >> self._half_bits) & self._mask
        right = value & self._mask
        for round_number in reversed(range(_ROUNDS)):
            left, right = right ^ self._round_function(left, round_number), left
        return (left << self._half_bits) | right

    def encrypt(self, value: int) -> int:
        """Permute ``value`` inside the configured domain."""
        if not 0 <= value < self.domain_size:
            raise ValueError("Value is outside the cipher domain")
        current = value
        while True:
            current = self._permute(current)
            if current < self.domain_size:
                return current

    def decrypt(self, value: int) -> int:
        """Invert :meth:`encrypt`."""
        if not 0 <= value < self.domain_size:
            raise ValueError("Value is outside the cipher domain")
        current = value
        while True:
            current = self._unpermute(current)
            if current < self.domain_size:
                return current
