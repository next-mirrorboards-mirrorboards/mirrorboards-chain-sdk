"""Vectors of call signatures (D3, AF-Q185): testdata/call/vectors.json.

An implementation independent of the Rust code in mirrorboards-chain-sdk: its own protobuf
encoding (from delegation.py), SHA-256, base64 and secp256k1 from the Python standard library.
Run from the repository root:

    python3 -B testdata/gen/call.py           # writes the vectors
    python3 -B testdata/gen/call.py --check   # fails when the file differs

A client sends the call signature and the delegation as standard base64 with padding in the
headers Aura-Signature and Aura-Delegation. The signature covers SHA-256(domain || content),
where content are the bytes of CallContent as sent (FW-69); a verifier checks it with the
delegated key before it decodes the content and refuses unknown fields in the envelope and in
the content: a verifier that skips a field could miss a constraint added to the content later
(K8 review). Then it compares the content with the request it sees: the chain, the target (the
service behind the verifier), where the service runs, the
lease of its cell or the place of a shared service (the bytes of its one form; the content has
exactly one of them), the service type, the guard (the catalog version it serves and its
instance, both of which the client read from the guard right before signing: FW-311, FW-321),
the method and the SHA-256 of the delegation bytes sent in Aura-Delegation; it checks the length
of the body hash and of the nonce and the time in milliseconds, which lies from PAST_MS before
the verifier's clock to FUTURE_MS after it (inclusive; zero is no time). The SHA-256 of the body
is compared last, after the body is read. The nonce goes back to the verifier: it remembers it
until the time plus PAST_MS.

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
from delegation import field_bytes, field_varint, unknown_fields

DOMAIN = b"mirrorboards/identity/call/v4"
CHAIN_ID = "mirrorboards-test"
PAST_MS = 60_000
FUTURE_MS = 5_000
NONCE_LENGTH = 16
INSTANCE_LENGTH = 16
TARGET = "mania/echo"
# The lease of the cell of the guard in its one form owner/dseq/gseq/oseq/provider (AURA_CELL_LEASE).
OWNER = "akash1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnwduagr"
PROVIDER = "akash1lll0ml8mltul3alk7h608uh37rh7am0vzuaj0f"
LEASE = f"{OWNER}/7/1/1/{PROVIDER}"
# The place of a shared service at a provider in its one form provider/name.
PLACE = f"{PROVIDER}/xs3"
SERVICE_TYPE = "xboards.echo.v1.Echo"
CATALOG_VERSION = 3
INSTANCE = bytes(range(0xA0, 0xA0 + INSTANCE_LENGTH))
METHOD = "/xboards.echo.v1.Echo/Say"
BODY = b'{"text":"dzie\xc5\x84 dobry"}'
# The bytes sent in Aura-Delegation; the call signature only hashes them.
DELEGATION = bytes.fromhex("0a03616263120464656c65")
NONCE = bytes(range(1, NONCE_LENGTH + 1))
NOW = 1_800_000_000_123

# Test keys only: no network knows them. DEVICE_PRIVATE is the delegated key of delegation.py.
DEVICE_PRIVATE = bytes.fromhex("3d" * 32)
OTHER_PRIVATE = bytes.fromhex("2e" * 32)


def content(
    chain_id=CHAIN_ID,
    target=TARGET,
    lease=LEASE,
    place="",
    service_type=SERVICE_TYPE,
    catalog_version=CATALOG_VERSION,
    instance=INSTANCE,
    method=METHOD,
    delegation_sha256=None,
    body_sha256=None,
    at=NOW,
    nonce=NONCE,
    extra=b"",
):
    """The bytes of CallContent; at=0 leaves the time out."""
    delegation_sha256 = hashlib.sha256(DELEGATION).digest() if delegation_sha256 is None else delegation_sha256
    body_sha256 = hashlib.sha256(BODY).digest() if body_sha256 is None else body_sha256
    return (
        field_bytes(1, chain_id.encode())
        + field_bytes(2, target.encode())
        + field_bytes(3, lease.encode())
        + field_bytes(4, place.encode())
        + field_bytes(5, service_type.encode())
        + field_varint(6, catalog_version)
        + field_bytes(7, instance)
        + field_bytes(8, method.encode())
        + field_bytes(9, delegation_sha256)
        + field_bytes(10, body_sha256)
        + field_varint(11, at)
        + field_bytes(12, nonce)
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


def accepted(name, content_bytes, now=NOW, body=BODY, nonce=NONCE, at=NOW):
    return {
        "name": name,
        "now_ms": now,
        "body": body.hex(),
        "signature": signed(content_bytes).hex(),
        "screen": "ok",
        "result": {"nonce": nonce.hex(), "time_ms": at, "expires_ms": at + PAST_MS},
    }


def refused(name, signature_bytes, error, screen=None, now=NOW, body=BODY):
    """A refused call; screen is the outcome of screening: the same error unless given."""
    return {
        "name": name,
        "now_ms": now,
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
        accepted("signed PAST_MS before now", good, now=NOW + PAST_MS),
        accepted("signed FUTURE_MS after now", good, now=NOW - FUTURE_MS),
        # A repeated field: the last one wins (the protobuf rule), and the signature covers both.
        accepted("chain_id twice, the last one wins", field_bytes(1, b"mirrorboards-other") + good),

        # Screening does not check the signature: a good content passes it.
        refused("signature by another key", signed(good, private=OTHER_PRIVATE), "signature", screen="ok"),
        refused("signature over the delegation domain", signed(good, domain=b"mirrorboards/identity/delegation/v2"), "signature", screen="ok"),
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
        # The content is strict too.
        *[
            refused(f"unknown field in the content: {kind}", signed(content(extra=extra)), "decode")
            for kind, extra in unknown_fields()
        ],
        # The field chain_id (1) with the wire type varint instead of length-delimited.
        refused("chain_id with the wrong wire type", signed(field_varint(1, 7) + content(chain_id="")), "decode"),
        # The time (11) as length-delimited, as the Timestamp message of the first version was.
        refused("the time as a message", signed(content(at=0) + field_bytes(11, field_varint(1, NOW // 1000))), "decode"),
        refused("other chain", signed(content(chain_id="mirrorboards-other")), "chain_id"),
        refused("no target", signed(content(target="")), "target"),
        refused("another service", signed(content(target="acme/echo")), "target"),
        refused("the namespace of the service", signed(content(target="mania")), "target"),
        # The lease is compared as bytes with the one form the guard has: any other text of the
        # same lease is another lease.
        refused("no lease", signed(content(lease="")), "lease"),
        refused("another lease of the same deployment", signed(content(lease=f"{OWNER}/7/1/2/{PROVIDER}")), "lease"),
        refused("another deployment of the owner", signed(content(lease=f"{OWNER}/8/1/1/{PROVIDER}")), "lease"),
        refused("the same lease at another provider", signed(content(lease=f"{OWNER}/7/1/1/akash19guh0vtv")), "lease"),
        refused("the lease with a leading zero", signed(content(lease=f"{OWNER}/07/1/1/{PROVIDER}")), "lease"),
        refused("the lease in capitals", signed(content(lease=LEASE.upper())), "lease"),
        refused("the lease with a slash at the end", signed(content(lease=LEASE + "/")), "lease"),
        refused("the deployment of the lease", signed(content(lease=f"{OWNER}/7")), "lease"),
        refused("a place instead of the lease", signed(content(lease="", place=PLACE)), "lease"),
        refused("the text of the lease as a place", signed(content(lease="", place=LEASE)), "lease"),
        refused("the lease and a place", signed(content(place=PLACE)), "lease"),
        # A call replayed at the guard of another lease differs in the lease and the instance: the
        # lease is compared first, so the guard names the lease (plan K18.7, section 5).
        refused("another lease and another guard instance", signed(content(lease=f"{OWNER}/8/1/1/{PROVIDER}", instance=bytes(INSTANCE_LENGTH))), "lease"),
        refused("another lease and another service type", signed(content(lease=f"{OWNER}/8/1/1/{PROVIDER}", service_type="xboards.echo.v1.Other")), "lease"),
        refused("another service and another lease", signed(content(target="acme/echo", lease=f"{OWNER}/8/1/1/{PROVIDER}")), "target"),
        refused("no service type", signed(content(service_type="")), "service_type"),
        refused("another service type", signed(content(service_type="xboards.echo.v1.Other")), "service_type"),
        # The version and the instance of the guard: one error, which the guard names with what it
        # serves; the client reads them again from the guard and signs again only if it wants.
        refused("another catalog version", signed(content(catalog_version=CATALOG_VERSION + 1)), "guard"),
        refused("an older catalog version", signed(content(catalog_version=CATALOG_VERSION - 1)), "guard"),
        refused("no catalog version", signed(content(catalog_version=0)), "guard"),
        refused("another guard instance", signed(content(instance=bytes(INSTANCE_LENGTH))), "guard"),
        refused("no guard instance", signed(content(instance=b"")), "guard"),
        refused("guard instance of 15 bytes", signed(content(instance=INSTANCE[:15])), "guard"),
        refused("guard instance of 17 bytes", signed(content(instance=INSTANCE + b"\x11")), "guard"),
        refused("other method", signed(content(method="/xboards.echo.v1.Echo/Watch")), "method"),
        refused("other delegation", signed(content(delegation_sha256=hashlib.sha256(b"other").digest())), "delegation"),
        refused("delegation hash of 31 bytes", signed(content(delegation_sha256=hashlib.sha256(DELEGATION).digest()[:31])), "delegation"),
        refused("body hash of 31 bytes", signed(content(body_sha256=hashlib.sha256(BODY).digest()[:31])), "body"),
        refused("no nonce", signed(content(nonce=b"")), "nonce"),
        refused("nonce of 15 bytes", signed(content(nonce=NONCE[:15])), "nonce"),
        refused("nonce of 17 bytes", signed(content(nonce=NONCE + b"\x11")), "nonce"),
        refused("no time", signed(content(at=0)), "time"),
        refused("signed 1 ms more than PAST_MS before now", signed(good), "time", now=NOW + PAST_MS + 1),
        refused("signed 1 ms more than FUTURE_MS after now", signed(good), "time", now=NOW - FUTURE_MS - 1),
        refused("a time in seconds", signed(content(at=NOW // 1000)), "time"),
        refused("the largest time", signed(content(at=2**64 - 1)), "time"),
        # The body is compared last, after the body is read: screening cannot see it.
        refused("other body", signed(good), "body", screen="ok", body=b'{"text":"dobranoc"}'),
    ]


def placed_cases():
    """The same checks at the guard of a shared service, which runs at a place."""
    good = content(lease="", place=PLACE)
    return [
        accepted("valid", good),
        refused("no place", signed(content(lease="")), "place"),
        refused("a lease instead of the place", signed(content()), "place"),
        refused("the text of the place as a lease", signed(content(lease=PLACE)), "place"),
        refused("the place and a lease", signed(content(place=PLACE)), "place"),
        refused("another shared service of the provider", signed(content(lease="", place=f"{PROVIDER}/xsql")), "place"),
        refused("the same service at another provider", signed(content(lease="", place="akash19guh0vtv/xs3")), "place"),
        refused("the place with a slash at the end", signed(content(lease="", place=PLACE + "/")), "place"),
        refused("the place in capitals", signed(content(lease="", place=PLACE.upper())), "place"),
        refused("another service and another place", signed(content(target="acme/echo", lease="", place=LEASE)), "target"),
        refused("another place and another service type", signed(content(lease="", place=LEASE, service_type="xboards.echo.v1.Other")), "place"),
        refused("signature by another key", signed(good, private=OTHER_PRIVATE), "signature", screen="ok"),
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
        "lease": LEASE,
        "place": PLACE,
        "service_type": SERVICE_TYPE,
        "catalog_version": CATALOG_VERSION,
        "guard_instance": INSTANCE.hex(),
        "method": METHOD,
        "delegation": DELEGATION.hex(),
        "past_ms": PAST_MS,
        "future_ms": FUTURE_MS,
        "nonce_length": NONCE_LENGTH,
        "instance_length": INSTANCE_LENGTH,
        "key": secp256k1.public_key(DEVICE_PRIVATE).hex(),
        "signing": {
            "private_key": DEVICE_PRIVATE.hex(),
            "content": good.hex(),
            "signature": signed(good).hex(),
        },
        "headers": headers(),
        "cases": cases(),
        "placed_cases": placed_cases(),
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
