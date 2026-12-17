"""Vectors of delegations (FW-88, K3-5): testdata/delegation/vectors.json.

An implementation independent of the Rust code in mirrorboards-chain-sdk: its own protobuf
encoding, SHA-256 and secp256k1 from the Python standard library. Run from the repository root:

    python3 -B testdata/gen/delegation.py           # writes the vectors
    python3 -B testdata/gen/delegation.py --check   # fails when the file differs

The signature covers SHA-256(domain || content), where content are the bytes of
DelegationContent as sent (FW-69); a verifier checks it before it decodes the content and
refuses unknown fields in the envelope. The content is strict too: an unknown field in it or in
its times is an error, because a verifier that skips a field could miss a constraint added to
the content later (K8 review). The revocation of the delegated key comes last, in a
second stage with the state from the chain; a case says whether the chain has revoked it.
"""

import json
import pathlib
import sys

import secp256k1

DOMAIN = b"mirrorboards/identity/delegation/v1"
CHAIN_ID = "mirrorboards-test"
DAY = 24 * 3600
CLIENT_MAX_LIFETIME = 30 * DAY
KIND_UNSPECIFIED, KIND_CLIENT = 0, 1
KINDS = {KIND_UNSPECIFIED: "DELEGATION_KIND_UNSPECIFIED", KIND_CLIENT: "DELEGATION_KIND_CLIENT"}

# Test keys only: no network knows them.
IDENTITY_PRIVATE = bytes.fromhex("1f" * 32)
OTHER_PRIVATE = bytes.fromhex("2e" * 32)
DEVICE_PRIVATE = bytes.fromhex("3d" * 32)
IDENTITY = 3
NOW = 1_800_000_000


def varint(value):
    """The varint of an int; a negative one (an int32 such as nanos) as its 64-bit two's complement."""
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


def timestamp(seconds, nanos=0):
    return field_varint(1, seconds) + field_varint(2, nanos)


def field_message(number, value):
    if value is None:
        return b""
    return varint(number << 3 | 2) + varint(len(value)) + value


def content(
    chain_id=CHAIN_ID,
    identity=IDENTITY,
    kind=KIND_CLIENT,
    key=None,
    not_before=(NOW - DAY, 0),
    not_after=(NOW + DAY, 0),
    extra=b"",
    not_before_extra=b"",
    not_after_extra=b"",
):
    """The bytes of DelegationContent; None leaves a field out."""
    key = secp256k1.public_key(DEVICE_PRIVATE) if key is None else key
    return (
        field_bytes(1, chain_id.encode())
        + field_varint(2, identity)
        + field_varint(3, kind)
        + field_bytes(4, key)
        + field_message(5, None if not_before is None else timestamp(*not_before) + not_before_extra)
        + field_message(6, None if not_after is None else timestamp(*not_after) + not_after_extra)
        + extra
    )


def delegation(content_bytes, signature):
    return field_bytes(1, content_bytes) + field_bytes(2, signature)


def sign(content_bytes, private=IDENTITY_PRIVATE, domain=DOMAIN):
    return secp256k1.sign(private, domain + content_bytes)


def time(seconds, nanos=0):
    return {"seconds": seconds, "nanos": nanos}


def accepted(name, content_bytes, not_before, not_after, now=(NOW, 0)):
    return {
        "name": name,
        "now": time(*now),
        "revoked": False,
        "delegation": delegation(content_bytes, sign(content_bytes)).hex(),
        "result": {
            "kind": KINDS[KIND_CLIENT],
            "key": secp256k1.public_key(DEVICE_PRIVATE).hex(),
            "not_before": time(*not_before),
            "not_after": time(*not_after),
        },
    }


def refused(name, delegation_bytes, error, now=(NOW, 0), revoked=False):
    return {
        "name": name,
        "now": time(*now),
        "revoked": revoked,
        "delegation": delegation_bytes.hex(),
        "result": {"error": error},
    }


def signed(content_bytes, **kwargs):
    return delegation(content_bytes, sign(content_bytes, **kwargs))


def cases():
    good = content()
    window = ((NOW - DAY, 0), (NOW + DAY, 0))
    thirty_days = content(not_before=(NOW, 0), not_after=(NOW + CLIENT_MAX_LIFETIME, 0))
    good_signature = sign(good)

    return [
        accepted("valid", good, *window),
        accepted("lifetime of exactly 30 days", thirty_days, (NOW, 0), (NOW + CLIENT_MAX_LIFETIME, 0)),
        accepted("at not_before", good, *window, now=(NOW - DAY, 0)),
        accepted("one nanosecond before not_after", good, *window, now=(NOW + DAY - 1, 999_999_999)),
        # Pole powtórzone: wygrywa ostatnie (zasada protobuf), a podpis obejmuje oba.
        accepted(
            "chain_id twice, the last one wins",
            field_bytes(1, b"mirrorboards-other") + good,
            *window,
        ),

        refused("signature by another key", signed(good, private=OTHER_PRIVATE), "signature"),
        refused("signature over another domain", signed(good, domain=b"mirrorboards/identity/delegation/v2"), "signature"),
        refused("signature without the domain", signed(good, domain=b""), "signature"),
        refused("high s", delegation(good, secp256k1.high_s(good_signature)), "signature"),
        refused("signature of 63 bytes", delegation(good, good_signature[:63]), "signature"),
        refused("no signature", delegation(good, b""), "signature"),
        refused("signature of 65 bytes", delegation(good, good_signature + b"\x01"), "signature"),
        # Podpis idzie przed treścią: zła treść ze złym podpisem to błąd podpisu.
        refused("content and signature both wrong", delegation(b"\x0a\xff", good_signature), "signature"),
        refused("content changed after signing", delegation(good + field_varint(15, 7), good_signature), "signature"),
        refused("delegation is not protobuf", b"\xff\xff\xff", "decode"),
        # Koperta jest ścisła: nieznane pole to błąd, choć podpis treści jest dobry.
        *[
            refused(f"unknown field in the envelope: {kind}", signed(good) + extra, "decode")
            for kind, extra in unknown_fields()
        ],
        refused("content is not protobuf", signed(b"\x0a\xff"), "decode"),
        # Treść też jest ścisła, razem z jej czasami.
        *[
            refused(f"unknown field in the content: {kind}", signed(content(extra=extra)), "decode")
            for kind, extra in unknown_fields()
        ],
        # Pole chain_id (1) z typem przewodowym varint zamiast length-delimited.
        refused("chain_id with the wrong wire type", signed(field_varint(1, 7) + content(chain_id="")), "decode"),
        refused("unknown field in not_before", signed(content(not_before_extra=field_varint(15, 7))), "decode"),
        refused("unknown field in not_after", signed(content(not_after_extra=field_varint(15, 7))), "decode"),
        refused("other chain", signed(content(chain_id="mirrorboards-other")), "chain_id"),
        refused("other identity", signed(content(identity=IDENTITY + 1)), "identity"),
        refused("no kind", signed(content(kind=KIND_UNSPECIFIED)), "kind"),
        refused("unknown kind", signed(content(kind=9)), "kind"),
        refused("key of 32 bytes", signed(content(key=secp256k1.public_key(DEVICE_PRIVATE)[:32])), "key"),
        refused("key not on the curve", signed(content(key=b"\x02" + b"\xff" * 32)), "key"),
        refused("key with prefix 0x04 and 33 bytes", signed(content(key=b"\x04" + secp256k1.public_key(DEVICE_PRIVATE)[1:])), "key"),
        refused("no not_before", signed(content(not_before=None)), "window"),
        refused("no not_after", signed(content(not_after=None)), "window"),
        refused("not_after before not_before", signed(content(not_before=(NOW, 0), not_after=(NOW - 1, 0))), "window"),
        refused("not_after equal to not_before", signed(content(not_before=(NOW, 0), not_after=(NOW, 0))), "window"),
        refused("nanos out of range", signed(content(not_after=(NOW + DAY, 1_000_000_000))), "window"),
        refused("negative nanos", signed(content(not_before=(NOW - DAY, -1))), "window"),
        refused(
            "lifetime of 30 days and one nanosecond",
            signed(content(not_before=(NOW, 0), not_after=(NOW + CLIENT_MAX_LIFETIME, 1))),
            "lifetime",
        ),
        refused("before not_before", signed(good), "not_yet_valid", now=(NOW - DAY - 1, 999_999_999)),
        refused("at not_after", signed(good), "expired", now=(NOW + DAY, 0)),
        refused("revoked", signed(good), "revoked", revoked=True),
        # Odwołanie sprawdza się na końcu.
        refused("revoked and expired", signed(good), "expired", now=(NOW + DAY, 0), revoked=True),
        refused("revoked and signed by another key", signed(good, private=OTHER_PRIVATE), "signature", revoked=True),
    ]


def claims():
    """The identity a delegation names, read before anything is checked: a guard needs it to know
    which identity to ask the chain for. The envelope and the content are strict here too."""
    good = signed(content())
    return [
        {"name": "valid", "delegation": good.hex(), "identity": IDENTITY},
        {"name": "signature by another key", "delegation": signed(content(identity=IDENTITY + 1), private=OTHER_PRIVATE).hex(), "identity": IDENTITY + 1},
        {"name": "no identity", "delegation": signed(content(identity=0)).hex(), "error": "identity"},
        {"name": "delegation is not protobuf", "delegation": "ffffff", "error": "decode"},
        {"name": "unknown field in the envelope", "delegation": (good + field_varint(15, 7)).hex(), "error": "decode"},
        {"name": "content is not protobuf", "delegation": signed(b"\x0a\xff").hex(), "error": "decode"},
        {"name": "unknown field in the content", "delegation": signed(content(extra=field_varint(15, 7))).hex(), "error": "decode"},
        {"name": "unknown field in not_after", "delegation": signed(content(not_after_extra=field_varint(15, 7))).hex(), "error": "decode"},
    ]


def vectors():
    good = content()
    return {
        "domain": DOMAIN.decode(),
        "chain_id": CHAIN_ID,
        "issuer": {"identity": IDENTITY, "key": secp256k1.public_key(IDENTITY_PRIVATE).hex()},
        "signing": {
            "private_key": IDENTITY_PRIVATE.hex(),
            "content": good.hex(),
            "delegation": delegation(good, sign(good)).hex(),
        },
        "cases": cases(),
        "claims": claims(),
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "delegation" / "vectors.json"
    text = json.dumps(vectors(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if path.read_text() != text:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/delegation.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: delegation.py [--check]")
    path.write_text(text)


if __name__ == "__main__":
    main()
