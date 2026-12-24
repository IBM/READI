"""Tests for reversible pseudonymization and the encrypted masking vault."""

from __future__ import annotations

import base64
import json
import os
import re
import stat
from pathlib import Path

import pandas as pd
import pytest

from risk_assessment.masking import cleanse_dataframe_field
from risk_assessment.masking.actions import pseudonymize_factory
from risk_assessment.masking.vault import (
    AccessDeniedError,
    AccessLogError,
    EncryptedFileVault,
    EnvironmentKeyProvider,
    JsonlAccessLog,
    ReidentificationService,
    UnknownPseudonymError,
    VaultAccessEvent,
    VaultAuthorizationError,
    VaultConfigurationError,
    VaultDecryptionError,
    VaultIntegrityError,
    generate_vault_key,
)
from risk_assessment.reporting.audit import MaskingAuditTrail


@pytest.fixture()
def vault_key() -> str:
    return generate_vault_key()


@pytest.fixture()
def vault_path(tmp_path: Path) -> Path:
    return tmp_path / "vault" / "pseudonyms.json"


@pytest.fixture()
def key_provider(monkeypatch: pytest.MonkeyPatch, vault_key: str) -> EnvironmentKeyProvider:
    monkeypatch.setenv("READI_VAULT_KEY", vault_key)
    return EnvironmentKeyProvider()


@pytest.fixture()
def vault(vault_path: Path, key_provider: EnvironmentKeyProvider) -> EncryptedFileVault:
    return EncryptedFileVault(vault_path, key_provider=key_provider)


def _read_access_log(path: Path) -> list[dict[str, object]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


class TestEncryptedFileVault:
    def test_pseudonymize_factory_is_stable_and_type_scoped(self, vault: EncryptedFileVault) -> None:
        action = pseudonymize_factory(vault)

        email_pseudonym = action("Email", "person@example.com")

        assert email_pseudonym == action("Email", "person@example.com")
        assert re.fullmatch(r"EMAIL-[0-9a-f]{32}", email_pseudonym)
        assert email_pseudonym != action("Person", "person@example.com")
        assert "person@example.com" not in email_pseudonym

    def test_mappings_survive_reopening_the_vault(
        self,
        vault_path: Path,
        key_provider: EnvironmentKeyProvider,
    ) -> None:
        first_vault = EncryptedFileVault(vault_path, key_provider=key_provider)
        pseudonym = pseudonymize_factory(first_vault)("Email", "person@example.com")

        second_vault = EncryptedFileVault(vault_path, key_provider=key_provider)
        entry = second_vault.resolve(pseudonym)

        assert entry is not None
        assert entry.pseudonym == pseudonym
        assert entry.entity_type == "Email"
        assert entry.original_text == "person@example.com"
        assert pseudonymize_factory(second_vault)("Email", "person@example.com") == pseudonym

    def test_vault_file_is_encrypted_and_owner_only(
        self,
        vault: EncryptedFileVault,
        vault_path: Path,
        vault_key: str,
    ) -> None:
        pseudonymize_factory(vault)("SSN", "123-45-6789")

        raw = vault_path.read_bytes()
        document = json.loads(raw)

        assert b"123-45-6789" not in raw
        assert vault_key.encode() not in raw
        assert base64.urlsafe_b64decode(vault_key) not in raw
        assert document["version"] == 1
        assert document["cipher"] == "AES-256-GCM"
        assert "entries" not in document
        if os.name != "nt":
            assert stat.S_IMODE(vault_path.stat().st_mode) == 0o600

    def test_wrong_key_is_rejected(
        self,
        vault_path: Path,
        key_provider: EnvironmentKeyProvider,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        EncryptedFileVault(vault_path, key_provider=key_provider)
        monkeypatch.setenv("READI_VAULT_KEY", generate_vault_key())

        with pytest.raises(VaultDecryptionError, match=r"wrong key|corrupted"):
            EncryptedFileVault(vault_path, key_provider=EnvironmentKeyProvider())

    def test_tampered_ciphertext_is_rejected(
        self,
        vault: EncryptedFileVault,
        vault_path: Path,
        key_provider: EnvironmentKeyProvider,
    ) -> None:
        pseudonymize_factory(vault)("Email", "person@example.com")
        document = json.loads(vault_path.read_text(encoding="utf-8"))
        ciphertext = bytearray(base64.b64decode(document["ciphertext"]))
        ciphertext[-1] ^= 1
        document["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
        vault_path.write_text(json.dumps(document), encoding="utf-8")

        with pytest.raises(VaultDecryptionError, match=r"wrong key|corrupted"):
            EncryptedFileVault(vault_path, key_provider=key_provider)

    def test_malformed_vault_is_rejected(self, vault_path: Path, key_provider: EnvironmentKeyProvider) -> None:
        vault_path.parent.mkdir(parents=True)
        vault_path.write_text("{}", encoding="utf-8")

        with pytest.raises(VaultIntegrityError, match="malformed"):
            EncryptedFileVault(vault_path, key_provider=key_provider)

    def test_missing_environment_key_is_rejected(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        monkeypatch.delenv("READI_VAULT_KEY", raising=False)

        with pytest.raises(VaultConfigurationError, match="READI_VAULT_KEY"):
            EncryptedFileVault(tmp_path / "vault.json")

    @pytest.mark.parametrize(
        "invalid_key",
        [
            "not-base64!",
            base64.b64encode(b"too short").decode("ascii"),
        ],
    )
    def test_invalid_environment_key_is_rejected(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        invalid_key: str,
    ) -> None:
        monkeypatch.setenv("READI_VAULT_KEY", invalid_key)

        with pytest.raises(VaultConfigurationError):
            EncryptedFileVault(tmp_path / "vault.json")

    def test_key_rotation_requires_the_new_key_to_reopen(
        self,
        vault: EncryptedFileVault,
        vault_path: Path,
        key_provider: EnvironmentKeyProvider,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pseudonym = pseudonymize_factory(vault)("Email", "person@example.com")
        old_provider = key_provider
        monkeypatch.setenv("READI_VAULT_KEY", generate_vault_key())
        new_provider = EnvironmentKeyProvider()

        vault.rotate_key(new_provider)
        reopened = EncryptedFileVault(vault_path, key_provider=new_provider)

        assert reopened.resolve(pseudonym) is not None
        with pytest.raises(VaultDecryptionError):
            EncryptedFileVault(vault_path, key_provider=old_provider)


class TestReidentificationService:
    def test_authorized_reidentification_is_logged_without_original_value(
        self,
        vault: EncryptedFileVault,
        tmp_path: Path,
    ) -> None:
        pseudonym = pseudonymize_factory(vault)("Email", "person@example.com")
        log_path = tmp_path / "audit" / "vault-access.jsonl"
        service = ReidentificationService(
            vault=vault,
            authorizer=lambda actor, purpose, _: actor == "alice" and purpose == "consent withdrawal",
            access_log=JsonlAccessLog(log_path),
        )

        result = service.reidentify(pseudonym, actor="alice", purpose="consent withdrawal")

        assert result == "person@example.com"
        events = _read_access_log(log_path)
        assert len(events) == 1
        assert events[0]["outcome"] == "success"
        assert events[0]["actor"] == "alice"
        assert events[0]["purpose"] == "consent withdrawal"
        assert events[0]["pseudonym"] == pseudonym
        assert "timestamp" in events[0]
        assert "person@example.com" not in log_path.read_text(encoding="utf-8")
        if os.name != "nt":
            assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

    def test_denied_reidentification_is_logged(self, vault: EncryptedFileVault, tmp_path: Path) -> None:
        pseudonym = pseudonymize_factory(vault)("Email", "person@example.com")
        log_path = tmp_path / "vault-access.jsonl"
        service = ReidentificationService(
            vault=vault,
            authorizer=lambda _actor, _purpose, _pseudonym: False,
            access_log=JsonlAccessLog(log_path),
        )

        with pytest.raises(AccessDeniedError, match="denied"):
            service.reidentify(pseudonym, actor="mallory", purpose="curiosity")

        events = _read_access_log(log_path)
        assert [event["outcome"] for event in events] == ["denied"]

    def test_unknown_pseudonym_is_logged(self, vault: EncryptedFileVault, tmp_path: Path) -> None:
        log_path = tmp_path / "vault-access.jsonl"
        service = ReidentificationService(
            vault=vault,
            authorizer=lambda _actor, _purpose, _pseudonym: True,
            access_log=JsonlAccessLog(log_path),
        )

        with pytest.raises(UnknownPseudonymError, match="Unknown pseudonym"):
            service.reidentify("EMAIL-does-not-exist", actor="alice", purpose="correction")

        events = _read_access_log(log_path)
        assert [event["outcome"] for event in events] == ["not_found"]

    @pytest.mark.parametrize(
        ("actor", "purpose"),
        [
            ("", "correction"),
            ("alice", ""),
            ("   ", "correction"),
            ("alice", "   "),
        ],
    )
    def test_actor_and_purpose_are_required(
        self,
        vault: EncryptedFileVault,
        tmp_path: Path,
        actor: str,
        purpose: str,
    ) -> None:
        service = ReidentificationService(
            vault=vault,
            authorizer=lambda _actor, _purpose, _pseudonym: True,
            access_log=JsonlAccessLog(tmp_path / "vault-access.jsonl"),
        )

        with pytest.raises(ValueError, match=r"actor|purpose"):
            service.reidentify("EMAIL-123", actor=actor, purpose=purpose)

    def test_authorizer_failure_is_logged_and_fails_closed(
        self,
        vault: EncryptedFileVault,
        tmp_path: Path,
    ) -> None:
        log_path = tmp_path / "vault-access.jsonl"

        def failing_authorizer(_actor: str, _purpose: str, _pseudonym: str) -> bool:
            raise RuntimeError("authorization backend unavailable")

        service = ReidentificationService(
            vault=vault,
            authorizer=failing_authorizer,
            access_log=JsonlAccessLog(log_path),
        )

        with pytest.raises(VaultAuthorizationError, match="Authorization check failed"):
            service.reidentify("EMAIL-123", actor="alice", purpose="correction")

        events = _read_access_log(log_path)
        assert [event["outcome"] for event in events] == ["error"]

    def test_access_log_failure_fails_closed(self, vault: EncryptedFileVault) -> None:
        class FailingAccessLog(JsonlAccessLog):
            def __init__(self) -> None:
                pass

            def record(self, event: VaultAccessEvent) -> None:
                raise AccessLogError("disk full")

        pseudonym = pseudonymize_factory(vault)("Email", "person@example.com")
        service = ReidentificationService(
            vault=vault,
            authorizer=lambda _actor, _purpose, _pseudonym: True,
            access_log=FailingAccessLog(),
        )

        with pytest.raises(AccessLogError, match="disk full"):
            service.reidentify(pseudonym, actor="alice", purpose="correction")


class TestMaskingIntegration:
    def test_pseudonymized_masking_is_marked_reversible_in_audit(
        self,
        vault: EncryptedFileVault,
        tmp_path: Path,
    ) -> None:
        text = "Email person@example.com"
        data = pd.DataFrame({"text": [text]})
        (tmp_path / "mytext-1.json").write_text(
            json.dumps(
                {
                    "extracted_text": text,
                    "entities": [["person@example.com", 6, 24, "Email"]],
                }
            ),
            encoding="utf-8",
        )
        audit = MaskingAuditTrail()

        result = cleanse_dataframe_field(
            data,
            "text",
            tmp_path,
            transformations={"Email": pseudonymize_factory(vault)},
            audit=audit,
        )

        assert result.loc[0, "text"] != text
        assert "person@example.com" not in result.loc[0, "text"]
        assert len(audit.entries) == 1
        assert audit.entries[0].reversible is True
        assert audit.entries[0].replacement_text == result.loc[0, "text"].removeprefix("Email ")
