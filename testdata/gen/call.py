"""Vectors of call signatures (D3, AF-Q185): testdata/call/vectors.json.

An implementation independent of the Rust code in mirrorboards-chain-sdk: its own protobuf
encoding (from delegation.py), SHA-256, base64 and secp256k1 from the Python standard library.
Run from the repository root:

    python3 -B testdata/gen/call.py           # writes the vectors
    python3 -B testdata/gen/call.py --check   # fails when the file differs

A client sends the call signature and the delegation as standard base64 with padding in the
headers Aura-Signature and Aura-Delegation. The signature covers SHA-256(domain || content),
where content are the bytes of CallContent as sent (FW-69); a verifier checks it with the
delegated key before it decodes the content and refuses unknown fields in the envelope. Then it
compares the content with the request it sees: the chain, the method and the SHA-256 of the
body; it checks the form of the target, the nonce and the time, which lies at most WINDOW
seconds away from the verifier's clock. The target and the nonce go back to the verifier: it
checks the target against the chain and remembers the nonce until the time plus the window.
"""

import base64
import hashlib
import json
import pathlib
import sys

import secp256k1
from delegation import field_bytes, field_message, field_varint, time, timestamp

DOMAIN = b"mirrorboards/identity/call/v1"
CHAIN_ID = "mirrorboards-test"
WINDOW = 60
NONCE_LENGTH = 16
TARGET = "mania/echo"
METHOD = "/xboards.echo.v1.Echo/Say"
BODY = b'{"text":"dzie\xc5\x84 dobry"}'
NONCE = bytes(range(1, NONCE_LENGTH + 1))
NOW = 1_800_000_000

# Test keys only: no network knows them. DEVICE_PRIVATE is the delegated key of delegation.py.
DEVICE_PRIVATE = bytes.fromhex("3d" * 32)
OTHER_PRIVATE = bytes.fromhex("2e" * 32)


def content(
    chain_id=CHAIN_ID,
    target=TARGET,
    method=METHOD,
    body_sha256=None,
    at=(NOW, 0),
    nonce=NONCE,
    extra=b"",
):
    """The bytes of CallContent; None leaves the time out."""
    body_sha256 = hashlib.sha256(BODY).digest() if body_sha256 is None else body_sha256
    return (
        field_bytes(1, chain_id.encode())
        + field_bytes(2, target.encode())
        + field_bytes(3, method.encode())
        + field_bytes(4, body_sha256)
        + field_message(5, None if at is None else timestamp(*at))
        + field_bytes(6, nonce)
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


def accepted(name, content_bytes, now=(NOW, 0), body=BODY, target=TARGET, nonce=NONCE, at=(NOW, 0)):
    return {
        "name": name,
        "now": time(*now),
        "body": body.hex(),
        "signature": signed(content_bytes).hex(),
        "result": {"target": target, "nonce": nonce.hex(), "time": time(*at), "expires": time(at[0] + WINDOW, at[1])},
    }


def refused(name, signature_bytes, error, now=(NOW, 0), body=BODY):
    return {
        "name": name,
        "now": time(*now),
        "body": body.hex(),
        "signature": signature_bytes.hex(),
        "result": {"error": error},
    }


def cases():
    good = content()
    good_signature = sign(good)
    empty = content(body_sha256=hashlib.sha256(b"").digest())

    return [
        accepted("valid", good),
        accepted("an empty body", empty, body=b""),
        accepted("a top-level target", content(target="mania"), target="mania"),
        accepted("signed a window before now", good, now=(NOW + WINDOW, 0)),
        accepted("signed a window after now", good, now=(NOW - WINDOW, 0)),
        accepted("unknown field in the content", content(extra=field_varint(15, 7))),
        accepted(
            "a time with nanos",
            content(at=(NOW, 500)),
            at=(NOW, 500),
        ),

        refused("signature by another key", signed(good, private=OTHER_PRIVATE), "signature"),
        refused("signature over the delegation domain", signed(good, domain=b"mirrorboards/identity/delegation/v1"), "signature"),
        refused("signature without the domain", signed(good, domain=b""), "signature"),
        refused("high s", envelope(good, secp256k1.high_s(good_signature)), "signature"),
        refused("signature of 63 bytes", envelope(good, good_signature[:63]), "signature"),
        refused("no signature", envelope(good, b""), "signature"),
        refused("content changed after signing", envelope(good + field_varint(15, 7), good_signature), "signature"),
        # Podpis idzie przed treścią: zła treść ze złym podpisem to błąd podpisu.
        refused("content and signature both wrong", envelope(b"\x0a\xff", good_signature), "signature"),
        refused("envelope is not protobuf", b"\xff\xff\xff", "decode"),
        refused("no envelope", b"", "signature"),
        # Koperta jest ścisła: nieznane pole to błąd, choć podpis treści jest dobry.
        refused("unknown field in the envelope", signed(good) + field_varint(15, 7), "decode"),
        refused("content is not protobuf", signed(b"\x0a\xff"), "decode"),
        refused("other chain", signed(content(chain_id="mirrorboards-other")), "chain_id"),
        refused("no target", signed(content(target="")), "target"),
        refused("target that is not a name", signed(content(target="Mania/Echo")), "target"),
        refused("target nested deeper", signed(content(target="mania/echo/say")), "target"),
        refused("other method", signed(content(method="/xboards.echo.v1.Echo/Watch")), "method"),
        refused("other body", signed(good), "body", body=b'{"text":"dobranoc"}'),
        refused("body hash of 31 bytes", signed(content(body_sha256=hashlib.sha256(BODY).digest()[:31])), "body"),
        refused("no nonce", signed(content(nonce=b"")), "nonce"),
        refused("nonce of 15 bytes", signed(content(nonce=NONCE[:15])), "nonce"),
        refused("nonce of 17 bytes", signed(content(nonce=NONCE + b"\x11")), "nonce"),
        refused("no time", signed(content(at=None)), "time"),
        refused("nanos out of range", signed(content(at=(NOW, 1_000_000_000))), "time"),
        refused("negative nanos", signed(content(at=(NOW, -1))), "time"),
        refused("signed more than a window before now", signed(good), "time", now=(NOW + WINDOW, 1)),
        refused("signed more than a window after now", signed(good), "time", now=(NOW - WINDOW - 1, 999_999_999)),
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
        "method": METHOD,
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
