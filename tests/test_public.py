"""Public contract tests for the simplified MLS group flow."""

from __future__ import annotations

import pytest

from mlsgroup import (
    commit_pending,
    create_group,
    encode_commit,
    encode_welcome,
    export_secret,
    join_from_welcome,
    process_commit,
    propose_add,
    verify_member,
)

SEED = bytes(range(32))
KEY_PACKAGE = "ab" * 32
GROUP_ID = "840c84918895509891c244cbf2100362"
SECRET_ZERO = bytes.fromhex(
    "279594693ab9ca1bef32bdd52d9a80b23d4c4ff8c10a3468df523fcc2ff8b13e"
)
SECRET_ONE = bytes.fromhex(
    "d215d6dac16528ccad095ea12773611a0e49e657121e082988acadf0aaa9f56c"
)
COMMIT = (
    "mls1 gid=840c84918895509891c244cbf2100362 epoch=1 adds=bob "
    "tag=1cc89404ce4c042f57b9a9e84b1011a2c05db08a47e8dea14ef1bb90bf567b72 "
    "path=2fba70988a65f542fd1623b699cf65974ce7239ba3ae621c5c89369e45d151a7"
)
WELCOME = (
    "mlsw1 gid=840c84918895509891c244cbf2100362 epoch=1 member=bob "
    "members=alice,bob kp=" + KEY_PACKAGE + " "
    "seal=7d31a888d2048c9c3ea34ee986c035a3ef7442c87440296be9528747d8c7b77b "
    "tag=8b0eaee6974ba95d767b33383c11dffb2b7d8c443160ba6a10db55b0eda7b83c"
)
EXPORT = bytes.fromhex(
    "37228436b3995ebe566776aa3526e962b2dd428d11635e595339faa70b14d4be"
)


def _committed():
    state = create_group("alice", SEED)
    state = propose_add(state, "bob", KEY_PACKAGE)
    return commit_pending(state)


def test_public_group_creation_and_proposal() -> None:
    state = create_group("alice", SEED)
    assert state["group_id"] == GROUP_ID
    assert state["secret"] == SECRET_ZERO
    assert state["epoch"] == 0
    assert state["phase"] == "active"
    pending = propose_add(state, "bob", KEY_PACKAGE)
    assert pending["phase"] == "pending"
    assert pending["pending"] == [{"identity": "bob", "key_package": KEY_PACKAGE}]
    with pytest.raises(ValueError):
        propose_add(pending, "bob", KEY_PACKAGE)
    with pytest.raises(ValueError):
        propose_add(state, "Bob", KEY_PACKAGE)


def test_public_commit_rotates_epoch_and_secret() -> None:
    committed = _committed()
    assert encode_commit(committed) == COMMIT
    assert committed["epoch"] == 1
    assert committed["phase"] == "active"
    assert committed["secret"] == SECRET_ONE
    assert committed["members"] == ["alice", "bob"]
    assert committed["pending"] == []


def test_public_welcome_joins_with_same_secret() -> None:
    committed = _committed()
    assert encode_welcome(committed) == WELCOME
    joined = join_from_welcome(WELCOME, KEY_PACKAGE)
    assert joined["phase"] == "joined"
    assert joined["epoch"] == 1
    assert joined["secret"] == SECRET_ONE
    assert joined["members"] == ["alice", "bob"]
    with pytest.raises(ValueError):
        join_from_welcome(WELCOME, "cd" * 32)
    assert verify_member(joined, "bob") is True
    assert verify_member(joined, "carol") is False


def test_public_existing_member_processes_commit() -> None:
    committed = _committed()
    other = create_group("alice", SEED)
    applied = process_commit(other, COMMIT)
    assert applied["epoch"] == 1
    assert applied["secret"] == SECRET_ONE
    assert applied["members"] == ["alice", "bob"]
    with pytest.raises(ValueError):
        process_commit(applied, COMMIT)
    tampered = COMMIT.replace("path=2fba", "path=3fba")
    with pytest.raises(ValueError):
        process_commit(other, tampered)


def test_public_export_secret_is_epoch_bound() -> None:
    committed = _committed()
    joined = join_from_welcome(WELCOME, KEY_PACKAGE)
    assert export_secret(committed, "app", 32) == EXPORT
    assert export_secret(joined, "app", 32) == EXPORT
    assert export_secret(committed, "app", 16) == EXPORT[:16]
    assert export_secret(committed, "admin", 32) != EXPORT
    with pytest.raises(ValueError):
        export_secret(committed, "app", 0)
    with pytest.raises(ValueError):
        export_secret(committed, "APP", 16)