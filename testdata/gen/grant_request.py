"""Vectors of aura grant requests (FW-285): testdata/grant_request/vectors.json.

An implementation independent of the Rust code in mirrorboards-chain-sdk: its own protobuf
encoding, SHA-256, secp256k1 and account addresses from the Python standard library. Run from the
repository root:

    python3 -B testdata/gen/grant_request.py           # writes the vectors
    python3 -B testdata/gen/grant_request.py --check   # fails when the file differs

An identity of the Mirrorboards chain asks the operator of an aura installation for a fee grant
for an aura account whose key it holds. Two signatures cover the bytes of AuraGrantRequestContent
as sent (FW-69): the identity key over SHA-256(identity domain || content) and the account key
over SHA-256(account domain || content). A verifier checks the identity signature before it
decodes the content and refuses unknown fields in the envelope and in the content, and a content
that is not canonical (other bytes after encoding it again). Then, in this
order: the Mirrorboards chain-id, the identity, the aura chain-id, the account key, the account
(the canonical address of the account key), the account signature, the window (exactly 7 days),
issued_at (at most 5 minutes after now) and not_after (after now). A case with two faults names
the error of the check that comes first. The hash of a request is SHA-256 of its content, not of
the envelope, because a signature can be rewritten.
"""

import hashlib
import json
import pathlib
import sys

import address
import secp256k1

IDENTITY_DOMAIN = b"mirrorboards/identity/aura-grant-request/v1"
ACCOUNT_DOMAIN = b"aura/account/grant-request/v1"
DELEGATION_DOMAIN = b"mirrorboards/identity/delegation/v1"
MIRRORBOARDS_CHAIN_ID = "mirrorboards-test"
AURA_CHAIN_ID = "aura-test"
AURA_PREFIX = "akash"
DAY = 24 * 3600
LIFETIME = 7 * DAY
CLOCK_SKEW = 300

# Test keys only: no network knows them.
IDENTITY_PRIVATE = bytes.fromhex("1f" * 32)
OTHER_PRIVATE = bytes.fromhex("2e" * 32)
ACCOUNT_PRIVATE = bytes.fromhex("4c" * 32)
IDENTITY = 3
NOW = 1_800_000_000
ISSUED_AT = NOW - DAY

ACCOUNT_KEY = secp256k1.public_key(ACCOUNT_PRIVATE)
ACCOUNT = address.of_key(AURA_PREFIX, ACCOUNT_KEY)


def varint(value):
    """The varint of an int; a negative one (an int64) as its 64-bit two's complement."""
    value &= (1 << 64) - 1
    out = bytearray()
    while True:
        low = value & 0x7F
        value >>= 7
        if value:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def field_varint(number, value):
    return varint(number << 3) + varint(value) if value else b""


def field_bytes(number, value):
    return varint(number << 3 | 2) + varint(len(value)) + value if value else b""


def field_fixed64(number, value):
    return varint(number << 3 | 1) + value.to_bytes(8, "little")


def field_fixed32(number, value):
    return varint(number << 3 | 5) + value.to_bytes(4, "little")


def field_group(number):
    """An empty group: start and end tags (wire types 3 and 4)."""
    return varint(number << 3 | 3) + varint(number << 3 | 4)


def unknown_fields():
    """Unknown fields of every wire type."""
    return [
        ("a varint", field_varint(15, 7)),
        ("a length-delimited", field_bytes(15, b"x")),
        ("a fixed64", field_fixed64(15, 7)),
        ("a fixed32", field_fixed32(15, 7)),
        ("a group", field_group(15)),
    ]


def content(
    mirrorboards_chain_id=MIRRORBOARDS_CHAIN_ID,
    identity=IDENTITY,
    aura_chain_id=AURA_CHAIN_ID,
    account=ACCOUNT,
    account_key=ACCOUNT_KEY,
    issued_at=ISSUED_AT,
    not_after=None,
    extra=b"",
):
    """The bytes of AuraGrantRequestContent; not_after is issued_at + 7 days unless given."""
    not_after = issued_at + LIFETIME if not_after is None else not_after
    return (
        field_bytes(1, mirrorboards_chain_id.encode())
        + field_varint(2, identity)
        + field_bytes(3, aura_chain_id.encode())
        + field_bytes(4, account.encode())
        + field_bytes(5, account_key)
        + field_varint(6, issued_at)
        + field_varint(7, not_after)
        + extra
    )


def reversed_content():
    """The fields of a valid content from the last to the first: the same message, other bytes."""
    return (
        field_varint(7, ISSUED_AT + LIFETIME)
        + field_varint(6, ISSUED_AT)
        + field_bytes(5, ACCOUNT_KEY)
        + field_bytes(4, ACCOUNT.encode())
        + field_bytes(3, AURA_CHAIN_ID.encode())
        + field_varint(2, IDENTITY)
        + field_bytes(1, MIRRORBOARDS_CHAIN_ID.encode())
    )


def envelope(content_bytes, identity_signature, account_signature):
    return field_bytes(1, content_bytes) + field_bytes(2, identity_signature) + field_bytes(3, account_signature)


def identity_signature(content_bytes, private=IDENTITY_PRIVATE, domain=IDENTITY_DOMAIN):
    return secp256k1.sign(private, domain + content_bytes)


def account_signature(content_bytes, private=ACCOUNT_PRIVATE, domain=ACCOUNT_DOMAIN):
    return secp256k1.sign(private, domain + content_bytes)


def signed(content_bytes, identity=None, account=None):
    """The request with both signatures; identity and account are keyword arguments of the
    signature functions (another key or domain)."""
    return envelope(
        content_bytes,
        identity_signature(content_bytes, **(identity or {})),
        account_signature(content_bytes, **(account or {})),
    )


def with_identity_signature(content_bytes, signature):
    return envelope(content_bytes, signature, account_signature(content_bytes))


def with_account_signature(content_bytes, signature):
    return envelope(content_bytes, identity_signature(content_bytes), signature)


def accepted(name, content_bytes, now=NOW, issued_at=ISSUED_AT):
    return {
        "name": name,
        "now": now,
        "request": signed(content_bytes).hex(),
        "result": {
            "identity": IDENTITY,
            "aura_chain_id": AURA_CHAIN_ID,
            "account": ACCOUNT,
            "account_key": ACCOUNT_KEY.hex(),
            "issued_at": issued_at,
            "not_after": issued_at + LIFETIME,
            "hash": hashlib.sha256(content_bytes).hexdigest(),
        },
    }


def refused(name, request_bytes, error, now=NOW):
    return {"name": name, "now": now, "request": request_bytes.hex(), "result": {"error": error}}


def signature_cases(subject, error, with_signature, sign, good_signature, wrong):
    """The faults of one signature; wrong names other keys and domains as (name, kwargs)."""
    good = content()
    return [
        *[refused(f"{subject} signature {name}", with_signature(good, sign(good, **kwargs)), error) for name, kwargs in wrong],
        refused(f"{subject} signature without the domain", with_signature(good, sign(good, domain=b"")), error),
        refused(f"{subject} signature with high s", with_signature(good, secp256k1.high_s(good_signature)), error),
        refused(f"{subject} signature of 63 bytes", with_signature(good, good_signature[:63]), error),
        refused(f"{subject} signature of 65 bytes", with_signature(good, good_signature + b"\x01"), error),
        refused(f"no {subject} signature", with_signature(good, b""), error),
    ]


def cases():
    good = content()
    not_after = ISSUED_AT + LIFETIME
    other_key = secp256k1.public_key(OTHER_PRIVATE)
    account_hash = address.ripemd160(hashlib.sha256(ACCOUNT_KEY).digest())

    return [
        accepted("valid", good),
        accepted("at issued_at", good, now=ISSUED_AT),
        accepted("issued_at exactly the clock skew after now", content(issued_at=NOW + CLOCK_SKEW), issued_at=NOW + CLOCK_SKEW),
        accepted("one second before not_after", good, now=not_after - 1),

        *signature_cases(
            "identity",
            "identity_signature",
            with_identity_signature,
            identity_signature,
            identity_signature(good),
            [
                ("by another key", {"private": OTHER_PRIVATE}),
                ("by the account key", {"private": ACCOUNT_PRIVATE}),
                ("over another domain", {"domain": b"mirrorboards/identity/aura-grant-request/v2"}),
                ("over the account domain", {"domain": ACCOUNT_DOMAIN}),
                ("over the delegation domain", {"domain": DELEGATION_DOMAIN}),
            ],
        ),
        *signature_cases(
            "account",
            "account_signature",
            with_account_signature,
            account_signature,
            account_signature(good),
            [
                ("by another key", {"private": OTHER_PRIVATE}),
                ("by the identity key", {"private": IDENTITY_PRIVATE}),
                ("over another domain", {"domain": b"aura/account/grant-request/v2"}),
                ("over the identity domain", {"domain": IDENTITY_DOMAIN}),
                ("over the delegation domain", {"domain": DELEGATION_DOMAIN}),
            ],
        ),
        # Podpis tożsamości idzie przed treścią: zła treść ze złym podpisem to błąd podpisu.
        refused("content and identity signature both wrong", envelope(b"\x0a\xff", identity_signature(good), account_signature(b"\x0a\xff")), "identity_signature"),
        refused("content changed after signing", envelope(good + field_varint(15, 7), identity_signature(good), account_signature(good)), "identity_signature"),

        refused("request is not protobuf", b"\xff\xff\xff", "decode"),
        # Koperta jest ścisła: nieznane pole to błąd, choć podpisy treści są dobre.
        *[refused(f"unknown field in the envelope: {kind}", signed(good) + extra, "decode") for kind, extra in unknown_fields()],
        # Koperta idzie przed podpisem.
        refused(
            "unknown field in the envelope and identity signature by another key",
            signed(good, identity={"private": OTHER_PRIVATE}) + field_varint(15, 7),
            "decode",
        ),
        refused("content is not protobuf", signed(b"\x0a\xff"), "decode"),
        # Treść jest kanoniczna: jej skrót jest kluczem zapisu operatora, więc jedna prośba nie
        # może mieć wielu kodowań (pole powtórzone, kolejność pól), choć podpisy są dobre.
        refused("content with mirrorboards_chain_id twice", signed(field_bytes(1, b"mirrorboards-other") + good), "decode"),
        refused("content with its fields in reverse order", signed(reversed_content()), "decode"),
        # Treść też jest ścisła.
        *[refused(f"unknown field in the content: {kind}", signed(content(extra=extra)), "decode") for kind, extra in unknown_fields()],
        # Pole mirrorboards_chain_id (1) z typem przewodowym varint zamiast length-delimited.
        refused("mirrorboards_chain_id with the wrong wire type", signed(field_varint(1, 7) + content(mirrorboards_chain_id="")), "decode"),

        refused("other mirrorboards chain", signed(content(mirrorboards_chain_id="mirrorboards-other")), "chain_id"),
        refused("other identity", signed(content(identity=IDENTITY + 1)), "identity"),
        refused("other aura chain", signed(content(aura_chain_id="aura-other")), "aura_chain_id"),

        refused("account key of 32 bytes", signed(content(account_key=ACCOUNT_KEY[:32])), "key"),
        refused("account key not on the curve", signed(content(account_key=b"\x02" + b"\xff" * 32)), "key"),
        refused("account key with prefix 0x04 and 33 bytes", signed(content(account_key=b"\x04" + ACCOUNT_KEY[1:])), "key"),

        refused("account of another key", signed(content(account=address.of_key(AURA_PREFIX, other_key))), "account"),
        refused("account in upper case", signed(content(account=ACCOUNT.upper())), "account"),
        refused("account with the mirrorboards prefix", signed(content(account=address.bech32("mirrorboards", account_hash))), "account"),
        refused("no account", signed(content(account="")), "account"),

        refused("window of 7 days minus one second", signed(content(not_after=ISSUED_AT + LIFETIME - 1)), "window"),
        refused("window of 7 days plus one second", signed(content(not_after=ISSUED_AT + LIFETIME + 1)), "window"),
        refused("not_after before issued_at", signed(content(not_after=ISSUED_AT - 1)), "window"),

        refused("issued_at one second past the clock skew", signed(content(issued_at=NOW + CLOCK_SKEW + 1)), "not_yet_valid"),
        refused("at not_after", signed(good), "expired", now=not_after),

        # Dwa błędy naraz: wygrywa sprawdzenie, które idzie pierwsze.
        refused(
            "other mirrorboards chain and identity signature by another key",
            signed(content(mirrorboards_chain_id="mirrorboards-other"), identity={"private": OTHER_PRIVATE}),
            "identity_signature",
        ),
        refused("other mirrorboards chain and other identity", signed(content(mirrorboards_chain_id="mirrorboards-other", identity=IDENTITY + 1)), "chain_id"),
        refused("other identity and other aura chain", signed(content(identity=IDENTITY + 1, aura_chain_id="aura-other")), "identity"),
        refused("other aura chain and account key of 32 bytes", signed(content(aura_chain_id="aura-other", account_key=ACCOUNT_KEY[:32])), "aura_chain_id"),
        refused("account key of 32 bytes and no account", signed(content(account_key=ACCOUNT_KEY[:32], account="")), "key"),
        refused(
            "account of another key and account signature by another key",
            signed(content(account=address.of_key(AURA_PREFIX, other_key)), account={"private": OTHER_PRIVATE}),
            "account",
        ),
        refused(
            "account signature by another key and window of 7 days plus one second",
            signed(content(not_after=ISSUED_AT + LIFETIME + 1), account={"private": OTHER_PRIVATE}),
            "account_signature",
        ),
        refused(
            "window of 7 days plus one second and issued_at past the clock skew",
            signed(content(issued_at=NOW + CLOCK_SKEW + 1, not_after=NOW + CLOCK_SKEW + 1 + LIFETIME + 1)),
            "window",
        ),
        refused("window of 7 days minus one second and expired", signed(content(not_after=ISSUED_AT + LIFETIME - 1)), "window", now=not_after),
    ]


def claims():
    """The identity a request names, read before anything is checked: the operator needs it to
    know which identity to ask the chain for. The envelope and the content are strict here too."""
    good = signed(content())
    return [
        {"name": "valid", "request": good.hex(), "identity": IDENTITY},
        {
            "name": "identity signature by another key",
            "request": signed(content(identity=IDENTITY + 1), identity={"private": OTHER_PRIVATE}).hex(),
            "identity": IDENTITY + 1,
        },
        {"name": "no identity", "request": signed(content(identity=0)).hex(), "error": "identity"},
        {"name": "request is not protobuf", "request": "ffffff", "error": "decode"},
        {"name": "unknown field in the envelope", "request": (good + field_varint(15, 7)).hex(), "error": "decode"},
        {"name": "content is not protobuf", "request": signed(b"\x0a\xff").hex(), "error": "decode"},
        {"name": "unknown field in the content", "request": signed(content(extra=field_varint(15, 7))).hex(), "error": "decode"},
    ]


def vectors():
    good = content()
    return {
        "identity_domain": IDENTITY_DOMAIN.decode(),
        "account_domain": ACCOUNT_DOMAIN.decode(),
        "lifetime_seconds": LIFETIME,
        "clock_skew_seconds": CLOCK_SKEW,
        "mirrorboards_chain_id": MIRRORBOARDS_CHAIN_ID,
        "aura_chain_id": AURA_CHAIN_ID,
        "issuer": {"identity": IDENTITY, "key": secp256k1.public_key(IDENTITY_PRIVATE).hex()},
        "signing": {
            "identity_private_key": IDENTITY_PRIVATE.hex(),
            "account_private_key": ACCOUNT_PRIVATE.hex(),
            "account": ACCOUNT,
            "account_key": ACCOUNT_KEY.hex(),
            "issued_at": ISSUED_AT,
            "content": good.hex(),
            "request": signed(good).hex(),
        },
        "cases": cases(),
        "claims": claims(),
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "grant_request" / "vectors.json"
    text = json.dumps(vectors(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/grant_request.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: grant_request.py [--check]")
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)


if __name__ == "__main__":
    main()
