"""Vectors of call signatures (D3, AF-Q185): testdata/call/vectors.json.

An implementation independent of the Rust code in mirrorboards-chain-sdk: its own protobuf
encoding (from delegation.py), SHA-256, base64 and secp256k1 from the Python standard library.
Run from the repository root:

    python3 -B testdata/gen/call.py           # writes the vectors
    python3 -B testdata/gen/call.py --check   # fails when the file differs

A client sends the call signature and the delegation as standard base64 with padding in the
headers Aura-Signature and Aura-Delegation. The signature covers SHA-256(domain || content),
where content are the bytes of CallContent as sent (FW-69); a verifier checks it with the
delegated key before it decodes the content and refuses unknown fields in the envelope, in the
content and in its time: a verifier that skips a field could miss a constraint added to the
content later (K8 review). Then it
compares the content with the request it sees: the chain, the target (the service behind the
verifier), the method and the SHA-256 of the delegation bytes sent in Aura-Delegation; it checks
the length of the body hash and of the nonce and the time, which lies at most WINDOW seconds
away from the verifier's clock (inclusive). The SHA-256 of the body is compared last, after the
body is read. The nonce goes back to the verifier: it remembers it until the time plus the window.

A verifier may screen a call before it asks the chain for the key: the same checks on the
content, without the signature and the body. "screen" in a case is the outcome of that step;
a refusal there is final, an "ok" says nothing about the signature.
"""

import base64
import hashlib
import json
import pathlib
import sys

import secp256k1
from delegation import field_bytes, field_message, field_varint, time, timestamp, unknown_fields

DOMAIN = b"mirrorboards/identity/call/v1"
CHAIN_ID = "mirrorboards-test"
WINDOW = 60
NONCE_LENGTH = 16
TARGET = "mania/echo"
METHOD = "/xboards.echo.v1.Echo/Say"
BODY = b'{"text":"dzie\xc5\x84 dobry"}'
# The bytes sent in Aura-Delegation; the call signature only hashes them.
DELEGATION = bytes.fromhex("0a03616263120464656c65")
NONCE = bytes(range(1, NONCE_LENGTH + 1))
NOW = 1_800_000_000

# Test keys only: no network knows them. DEVICE_PRIVATE is the delegated key of delegation.py.
DEVICE_PRIVATE = bytes.fromhex("3d" * 32)
OTHER_PRIVATE = bytes.fromhex("2e" * 32)


def content(
    chain_id=CHAIN_ID,
    target=TARGET,
    method=METHOD,
    delegation_sha256=None,
    body_sha256=None,
    at=(NOW, 0),
    nonce=NONCE,
    extra=b"",
    at_extra=b"",
):
    """The bytes of CallContent; None leaves the time out."""
    delegation_sha256 = hashlib.sha256(DELEGATION).digest() if delegation_sha256 is None else delegation_sha256
    body_sha256 = hashlib.sha256(BODY).digest() if body_sha256 is None else body_sha256
    return (
        field_bytes(1, chain_id.encode())
        + field_bytes(2, target.encode())
        + field_bytes(3, method.encode())
        + field_bytes(4, delegation_sha256)
        + field_bytes(5, body_sha256)
        + field_message(6, None if at is None else timestamp(*at) + at_extra)
        + field_bytes(7, nonce)
        + extra
    )


def envelope(content_bytes, signature):
    return field_bytes(1, content_bytes) + field_bytes(2, signature)


def sign(content_bytes, private=DEVICE_PRIVATE, domain=DOMAIN):
    return secp256k1.sign(private, domain + content_bytes)


def signed(content_bytes, **kwargs):
    return envelope(content_bytes, sign(content_bytes, **kwargs))


def header(signature_bytes):
    return base64.b64encode(signature_bytes).decode()


def accepted(name, content_bytes, now=(NOW, 0), body=BODY, nonce=NONCE, at=(NOW, 0)):
    return {
        "name": name,
        "now": time(*now),
        "body": body.hex(),
        "signature": signed(content_bytes).hex(),
        "screen": "ok",
        "result": {"nonce": nonce.hex(), "time": time(*at), "expires": time(at[0] + WINDOW, at[1])},
    }


def refused(name, signature_bytes, error, screen=None, now=(NOW, 0), body=BODY):
    """A refused call; screen is the outcome of screening: the same error unless given."""
    return {
        "name": name,
        "now": time(*now),
        "body": body.hex(),
        "signature": signature_bytes.hex(),
        "screen": error if screen is None else screen,
        "result": {"error": error},
    }


def cases():
    good = content()
    good_signature = sign(good)
    empty = content(body_sha256=hashlib.sha256(b"").digest())

    return [
        accepted("valid", good),
        accepted("an empty body", empty, body=b""),
        accepted("signed a window before now", good, now=(NOW + WINDOW, 0)),
        accepted("signed a window after now", good, now=(NOW - WINDOW, 0)),
        # A repeated field: the last one wins (the protobuf rule), and the signature covers both.
        accepted("chain_id twice, the last one wins", field_bytes(1, b"mirrorboards-other") + good),
        accepted(
            "a time with nanos",
            content(at=(NOW, 500)),
            at=(NOW, 500),
        ),

        # Screening does not check the signature: a good content passes it.
        refused("signature by another key", signed(good, private=OTHER_PRIVATE), "signature", screen="ok"),
        refused("signature over the delegation domain", signed(good, domain=b"mirrorboards/identity/delegation/v1"), "signature", screen="ok"),
        refused("signature without the domain", signed(good, domain=b""), "signature", screen="ok"),
        refused("high s", envelope(good, secp256k1.high_s(good_signature)), "signature", screen="ok"),
        refused("signature of 63 bytes", envelope(good, good_signature[:63]), "signature", screen="ok"),
        refused("no signature", envelope(good, b""), "signature", screen="ok"),
        refused("content changed after signing", envelope(content(nonce=bytes(NONCE_LENGTH)), good_signature), "signature", screen="ok"),
        # The signature goes before the content: a bad content with a bad signature is a
        # signature error, but screening, which only reads the content, sees the content.
        refused("content and signature both wrong", envelope(b"\x0a\xff", good_signature), "signature", screen="decode"),
        refused("envelope is not protobuf", b"\xff\xff\xff", "decode"),
        refused("no envelope", b"", "signature", screen="chain_id"),
        # The envelope is strict: an unknown field is an error, though the content's signature
        # is good.
        *[
            refused(f"unknown field in the envelope: {kind}", signed(good) + extra, "decode")
            for kind, extra in unknown_fields()
        ],
        refused("content is not protobuf", signed(b"\x0a\xff"), "decode"),
        # The content is strict too, its time included.
        *[
            refused(f"unknown field in the content: {kind}", signed(content(extra=extra)), "decode")
            for kind, extra in unknown_fields()
        ],
        # The field chain_id (1) with the wire type varint instead of length-delimited.
        refused("chain_id with the wrong wire type", signed(field_varint(1, 7) + content(chain_id="")), "decode"),
        refused("unknown field in the time", signed(content(at_extra=field_varint(15, 7))), "decode"),
        refused("other chain", signed(content(chain_id="mirrorboards-other")), "chain_id"),
        refused("no target", signed(content(target="")), "target"),
        refused("another service", signed(content(target="acme/echo")), "target"),
        refused("the namespace of the service", signed(content(target="mania")), "target"),
        refused("other method", signed(content(method="/xboards.echo.v1.Echo/Watch")), "method"),
        refused("other delegation", signed(content(delegation_sha256=hashlib.sha256(b"other").digest())), "delegation"),
        refused("delegation hash of 31 bytes", signed(content(delegation_sha256=hashlib.sha256(DELEGATION).digest()[:31])), "delegation"),
        refused("body hash of 31 bytes", signed(content(body_sha256=hashlib.sha256(BODY).digest()[:31])), "body"),
        refused("no nonce", signed(content(nonce=b"")), "nonce"),
        refused("nonce of 15 bytes", signed(content(nonce=NONCE[:15])), "nonce"),
        refused("nonce of 17 bytes", signed(content(nonce=NONCE + b"\x11")), "nonce"),
        refused("no time", signed(content(at=None)), "time"),
        refused("nanos out of range", signed(content(at=(NOW, 1_000_000_000))), "time"),
        refused("negative nanos", signed(content(at=(NOW, -1))), "time"),
        refused("signed more than a window before now", signed(good), "time", now=(NOW + WINDOW, 1)),
        refused("signed more than a window after now", signed(good), "time", now=(NOW - WINDOW - 1, 999_999_999)),
        # The body is compared last, after the body is read: screening cannot see it.
        refused("other body", signed(good), "body", screen="ok", body=b'{"text":"dobranoc"}'),
    ]


def headers():
    """Header values: standard base64 with padding in its canonical form, nothing else. Stricter
    than Python's b64decode: an empty value and non-zero bits after the last character are
    refused."""
    good = signed(content())
    padded = b"aura"
    encoded = header(padded)
    assert encoded.endswith("=="), "the vector needs padding"
    return [
        {"name": "a call signature", "value": header(good), "bytes": good.hex()},
        {"name": "standard base64 with padding", "value": encoded, "bytes": padded.hex()},
        {"name": "no padding", "value": encoded.rstrip("="), "bytes": None},
        {"name": "standard alphabet with + and /", "value": base64.b64encode(b"\xfb\xff" * 8).decode(), "bytes": (b"\xfb\xff" * 8).hex()},
        {"name": "url-safe alphabet", "value": base64.urlsafe_b64encode(b"\xfb\xff" * 8).decode(), "bytes": None},
        {"name": "a space inside", "value": encoded[:2] + " " + encoded[2:], "bytes": None},
        {"name": "a line break inside", "value": encoded[:2] + "\n" + encoded[2:], "bytes": None},
        {"name": "empty", "value": "", "bytes": None},
        {"name": "non-zero bits after the last character", "value": "YXVyYR==", "bytes": None},
    ]


def vectors():
    good = content()
    return {
        "domain": DOMAIN.decode(),
        "chain_id": CHAIN_ID,
        "target": TARGET,
        "method": METHOD,
        "delegation": DELEGATION.hex(),
        "window_seconds": WINDOW,
        "nonce_length": NONCE_LENGTH,
        "key": secp256k1.public_key(DEVICE_PRIVATE).hex(),
        "signing": {
            "private_key": DEVICE_PRIVATE.hex(),
            "content": good.hex(),
            "signature": signed(good).hex(),
        },
        "headers": headers(),
        "cases": cases(),
    }


def main():
    path = pathlib.Path(__file__).resolve().parent.parent / "call" / "vectors.json"
    text = json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["--check"]:
        if not path.exists() or path.read_text() != text:
            sys.exit(f"{path} differs from the generator; run python3 -B testdata/gen/call.py")
        return
    if sys.argv[1:]:
        sys.exit("usage: call.py [--check]")
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)


if __name__ == "__main__":
    main()
