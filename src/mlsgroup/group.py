"""Simplified MLS style group epochs with commits and welcomes.

A group starts at epoch zero with a seed derived group id and epoch secret.
Adding a member is a two step operation: a proposal parks the pending member
and a commit advances the epoch, rotates the secret and seals the new secret
twice - once under the old epoch secret for existing members and once under
the joining member's key package for the welcome.  Commits are bound to the
old epoch by a tag, so a replayed or edited commit is rejected.
"""

from __future__ import annotations

import hashlib
import hmac
import re

_IDENTITY = re.compile(r"^[a-z0-9-]{1,32}$")
_LABEL = re.compile(r"^[a-z-]+$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_TEXT = re.compile(
    r"^mls1 gid=([0-9a-f]{32}) epoch=([1-9][0-9]*) adds=([a-z0-9-]+(?:,[a-z0-9-]+)*)"
    r" tag=([0-9a-f]{64}) path=([0-9a-f]{64})\Z"
)
_WELCOME_TEXT = re.compile(
    r"^mlsw1 gid=([0-9a-f]{32}) epoch=([1-9][0-9]*) member=([a-z0-9-]+)"
    r" members=([a-z0-9-]+(?:,[a-z0-9-]+)*) kp=([0-9a-f]{64})"
    r" seal=([0-9a-f]{64}) tag=([0-9a-f]{64})\Z"
)


def _digest(data):
    return hashlib.sha256(data).digest()


def _xor(left, right):
    return bytes(a ^ b for a, b in zip(left, right))


def _commit_tag(secret, group_id, epoch, adds, path):
    return _digest(
        b"mls-commit-tag|"
        + secret
        + b"|"
        + group_id.encode("ascii")
        + b"|"
        + str(epoch).encode("ascii")
        + b"|"
        + adds.encode("ascii")
        + b"|"
        + path.hex().encode("ascii")
    ).hex()


def _welcome_tag(member, kp, seal):
    return _digest(
        b"mls-welcome-tag|"
        + member.encode("ascii")
        + b"|"
        + seal.hex().encode("ascii")
        + b"|"
        + kp.encode("ascii")
    ).hex()


def _check_identity(identity):
    if not isinstance(identity, str) or _IDENTITY.fullmatch(identity) is None:
        raise ValueError("invalid identity")
    return identity


def create_group(identity, seed):
    """Create a fresh group at epoch zero."""
    _check_identity(identity)
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    seed = bytes(seed)
    group_id = _digest(b"mls-group|" + seed)[:16].hex()
    secret = _digest(b"mls-secret|" + seed + (0).to_bytes(4, "big"))
    return {
        "phase": "active",
        "group_id": group_id,
        "epoch": 0,
        "members": [identity],
        "secret": secret,
        "seed": seed,
        "pending": [],
        "commit": None,
        "welcome": [],
    }


def propose_add(state, identity, key_package):
    """Stage 2: park a member addition as a pending proposal."""
    if state.get("phase") not in ("active", "pending"):
        raise ValueError("bad phase")
    _check_identity(identity)
    if not isinstance(key_package, str) or _HEX64.fullmatch(key_package) is None:
        raise ValueError("invalid key package")
    if identity in state["members"] or any(
        item["identity"] == identity for item in state["pending"]
    ):
        raise ValueError("duplicate member")
    proposed = dict(state)
    proposed["pending"] = list(state["pending"]) + [
        {"identity": identity, "key_package": key_package}
    ]
    proposed["phase"] = "pending"
    return proposed


def commit_pending(state):
    """Stage 3: advance the epoch and seal the new secret."""
    if state.get("phase") != "pending":
        raise ValueError("bad phase")
    pending = state["pending"]
    if not pending:
        raise ValueError("nothing to commit")
    old_epoch = state["epoch"]
    new_epoch = old_epoch + 1
    group_id = state["group_id"]
    adds = ",".join(item["identity"] for item in pending)
    members = list(state["members"]) + [item["identity"] for item in pending]
    old_secret = state["secret"]
    new_secret = _digest(
        b"mls-next|"
        + old_secret
        + new_epoch.to_bytes(4, "big")
        + b"|"
        + adds.encode("ascii")
    )
    path = _xor(new_secret, _digest(b"mls-path|" + old_secret))
    tag = _commit_tag(old_secret, group_id, new_epoch, adds, path)
    commit = {
        "group_id": group_id,
        "epoch": new_epoch,
        "adds": [dict(item) for item in pending],
        "path": path,
        "tag": tag,
    }
    welcomes = []
    for item in pending:
        seal = _xor(new_secret, _digest(b"mls-kp|" + item["key_package"].encode("ascii")))
        welcomes.append(
            {
                "group_id": group_id,
                "epoch": new_epoch,
                "member": item["identity"],
                "members": list(members),
                "kp": item["key_package"],
                "seal": seal,
                "tag": _welcome_tag(item["identity"], item["key_package"], seal),
            }
        )
    committed = dict(state)
    committed["phase"] = "active"
    committed["epoch"] = new_epoch
    committed["members"] = members
    committed["secret"] = new_secret
    committed["pending"] = []
    committed["commit"] = commit
    committed["welcome"] = welcomes
    return committed


def encode_commit(state):
    """Render the last produced commit as canonical text."""
    commit = state.get("commit")
    if not isinstance(commit, dict):
        raise ValueError("no commit")
    adds = ",".join(item["identity"] for item in commit["adds"])
    return "mls1 gid=%s epoch=%d adds=%s tag=%s path=%s" % (
        commit["group_id"],
        commit["epoch"],
        adds,
        commit["tag"],
        commit["path"].hex(),
    )


def process_commit(state, text):
    """Apply a commit produced elsewhere and advance the local epoch."""
    if state.get("phase") != "active":
        raise ValueError("bad phase")
    if not isinstance(text, str):
        raise ValueError("invalid commit")
    match = _COMMIT_TEXT.match(text)
    if match is None:
        raise ValueError("invalid commit")
    group_id, epoch, adds, tag, path = (
        match.group(1),
        int(match.group(2)),
        match.group(3),
        match.group(4),
        bytes.fromhex(match.group(5)),
    )
    if group_id != state["group_id"]:
        raise ValueError("invalid commit")
    if epoch != state["epoch"] + 1:
        raise ValueError("invalid commit")
    if not hmac.compare_digest(
        _commit_tag(state["secret"], group_id, epoch, adds, path), tag
    ):
        raise ValueError("invalid commit")
    identities = adds.split(",")
    if len(set(identities)) != len(identities):
        raise ValueError("invalid commit")
    for identity in identities:
        _check_identity(identity)
        if identity in state["members"]:
            raise ValueError("invalid commit")
    new_secret = _xor(path, _digest(b"mls-path|" + state["secret"]))
    applied = dict(state)
    applied["epoch"] = epoch
    applied["secret"] = new_secret
    applied["members"] = list(state["members"]) + identities
    applied["pending"] = []
    applied["commit"] = {
        "group_id": group_id,
        "epoch": epoch,
        "adds": [{"identity": value, "key_package": ""} for value in identities],
        "path": path,
        "tag": tag,
    }
    applied["welcome"] = []
    return applied


def encode_welcome(state):
    """Render the welcome of the first (or only) pending member."""
    welcomes = state.get("welcome") or []
    if not welcomes:
        raise ValueError("no welcome")
    welcome = welcomes[0]
    return "mlsw1 gid=%s epoch=%d member=%s members=%s kp=%s seal=%s tag=%s" % (
        welcome["group_id"],
        welcome["epoch"],
        welcome["member"],
        ",".join(welcome["members"]),
        welcome["kp"],
        welcome["seal"].hex(),
        welcome["tag"],
    )


def join_from_welcome(text, key_package):
    """Joiner side: unseal the epoch secret and adopt the member list."""
    if not isinstance(text, str):
        raise ValueError("invalid welcome")
    if not isinstance(key_package, str) or _HEX64.fullmatch(key_package) is None:
        raise ValueError("invalid welcome")
    match = _WELCOME_TEXT.match(text)
    if match is None:
        raise ValueError("invalid welcome")
    group_id = match.group(1)
    epoch = int(match.group(2))
    member = match.group(3)
    members = match.group(4).split(",")
    kp = match.group(5)
    seal = bytes.fromhex(match.group(6))
    tag = match.group(7)
    if kp != key_package:
        raise ValueError("invalid welcome")
    if not hmac.compare_digest(_welcome_tag(member, kp, seal), tag):
        raise ValueError("invalid welcome")
    if len(set(members)) != len(members) or member not in members:
        raise ValueError("invalid welcome")
    for identity in members:
        _check_identity(identity)
    secret = _xor(seal, _digest(b"mls-kp|" + kp.encode("ascii")))
    return {
        "phase": "joined",
        "group_id": group_id,
        "epoch": epoch,
        "members": members,
        "secret": secret,
        "seed": None,
        "pending": [],
        "commit": None,
        "welcome": [],
    }


def verify_member(state, identity):
    """Report whether an identity belongs to the current membership."""
    if not isinstance(identity, str):
        return False
    return identity in state.get("members", [])


def export_secret(state, label, length):
    """Expand an application secret from the current epoch secret."""
    if state.get("phase") not in ("active", "joined"):
        raise ValueError("bad phase")
    if not isinstance(label, str) or _LABEL.fullmatch(label) is None or len(label) > 32:
        raise ValueError("invalid label")
    if type(length) is not int or not (16 <= length <= 64):
        raise ValueError("invalid length")
    output = b""
    counter = 1
    while len(output) < length:
        output += hmac.new(
            state["secret"],
            b"mls-export|"
            + label.encode("ascii")
            + state["epoch"].to_bytes(4, "big")
            + bytes([counter]),
            hashlib.sha256,
        ).digest()
        counter += 1
    return output[:length]
