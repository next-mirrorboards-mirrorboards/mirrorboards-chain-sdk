"""Vectors of the envelope header (FW-208, FW-209, FW-210): testdata/envelope/vectors.json.

An implementation independent of the Rust code in mirrorboards-chain-sdk: CBOR heads written by
hand from RFC 8949. Run from the repository root:

    python3 -B testdata/gen/envelope.py           # writes the vectors
    python3 -B testdata/gen/envelope.py --check   # fails when the file differs

An envelope is one deterministic CBOR map (RFC 8949, 4.2.1) with unsigned keys in strictly
ascending order. Keys 1, 2 and 3 are the plain header: the version of the envelope's format,
the algorithm suite from the registry and the key epoch. The keys from 4 on belong to the
format. A reader checks, in this order: the size, the number of data items, the shape (one map
with unsigned keys in ascending order), the version, the suite, the epoch, and last that the
bytes are exactly the encoding of what it read; the suite must be in the registry and then among
the suites of the format. Vectors use a test format with version 1, at most 256 bytes, suite 1
only and one byte string under key 4.
"""

import json
import pathlib
import sys

FORMAT = {"version": 1, "most_bytes": 256, "suites": [1]}
SUITES = {
    1: "suite 1: HPKE Base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM; Ed25519 sender signature",
    2: "suite 2: the encryption of suite 1; secp256k1 sender signature with the identity key of the organization",
}


def head(major, argument):
    if argument < 24:
        return bytes([major << 5 | argument])
    for minor, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if argument < 1 << (8 * width):
            return bytes([major << 5 | minor]) + argument.to_bytes(width, "big")
    raise ValueError(argument)


def uint(value):
    return head(0, value)


def bstr(value):
    return head(2, len(value)) + value


def cmap(entries):
    return head(5, len(entries)) + b"".join(k + v for k, v in entries)


def envelope(version=1, suite=1, epoch=7, body=b"sealed"):
    return cmap([(uint(1), uint(version)), (uint(2), uint(suite)), (uint(3), uint(epoch)), (uint(4), bstr(body))])


def cases():
    yield {"name": "suite 1, epoch 7", "hex": envelope(), "suite": 1, "epoch": 7, "body": b"sealed"}
    yield {"name": "an epoch of 2^32 takes a five byte head", "hex": envelope(epoch=1 << 32), "suite": 1, "epoch": 1 << 32, "body": b"sealed"}
    yield {"name": "an empty body", "hex": envelope(body=b""), "suite": 1, "epoch": 7, "body": b""}

    yield {"name": "an unknown version", "hex": envelope(version=2), "error": "UnknownVersion(2)"}
    yield {"name": "an unknown suite", "hex": envelope(suite=3), "error": "UnknownSuite(3)"}
    yield {"name": "a suite of the registry that the format does not take", "hex": envelope(suite=2), "error": "SuiteNotOfFormat(2)"}
    yield {"name": "a suite the format does not take is named before a malformed epoch", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(2)), (uint(3), bstr(b"x")), (uint(4), bstr(b""))]), "error": "SuiteNotOfFormat(2)"}
    yield {"name": "suite 0 is not in the registry", "hex": envelope(suite=0), "error": "UnknownSuite(0)"}
    yield {"name": "the version is checked before the suite", "hex": envelope(version=9, suite=9), "error": "UnknownVersion(9)"}
    yield {"name": "an unknown suite is named before a malformed epoch", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(5)), (uint(3), bstr(b"x")), (uint(4), bstr(b""))]), "error": "UnknownSuite(5)"}
    yield {"name": "no version", "hex": cmap([(uint(2), uint(1)), (uint(3), uint(7)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "no suite", "hex": cmap([(uint(1), uint(1)), (uint(3), uint(7)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "no epoch", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(1)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "a negative epoch", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(1)), (uint(3), b"\x20"), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "the suite as text", "hex": cmap([(uint(1), uint(1)), (uint(2), b"\x61\x31"), (uint(3), uint(7)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "an array, not a map", "hex": head(4, 3) + uint(1) + uint(1) + uint(7), "error": "Malformed"}
    yield {"name": "keys out of order", "hex": cmap([(uint(2), uint(1)), (uint(1), uint(1)), (uint(3), uint(7)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "a repeated key", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(1)), (uint(3), uint(7)), (uint(3), uint(7)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "a text key", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(1)), (uint(3), uint(7)), (b"\x61\x34", bstr(b""))]), "error": "Malformed"}
    yield {"name": "a version in a two byte head", "hex": cmap([(uint(1), b"\x18\x01"), (uint(2), uint(1)), (uint(3), uint(7)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "a map of indefinite length", "hex": b"\xbf" + uint(1) + uint(1) + uint(2) + uint(1) + uint(3) + uint(7) + uint(4) + bstr(b"") + b"\xff", "error": "Malformed"}
    yield {"name": "a byte after the map", "hex": envelope() + b"\x00", "error": "Malformed"}
    yield {"name": "a tag around the map", "hex": b"\xd8\x18" + envelope(), "error": "Malformed"}
    yield {"name": "a map that announces more entries than the bytes hold", "hex": head(5, 1 << 31) + uint(1), "error": "Malformed"}
    yield {"name": "an empty input", "hex": b"", "error": "Malformed"}
    fill = FORMAT["most_bytes"] - len(envelope(body=b"a" * 24)) + 24
    yield {"name": "one byte over the size of the format", "hex": envelope(body=b"a" * (fill + 1)), "error": "TooLarge"}
    yield {"name": "at the size of the format", "hex": envelope(body=b"a" * fill), "suite": 1, "epoch": 7, "body": b"a" * fill}
    # Bez sprawdzenia kolejności te dwie koperty dotarłyby do ponownego kodowania, które wymaga
    # rosnących kluczy (panika na danych z zewnątrz).
    yield {"name": "keys of the format out of order", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(1)), (uint(3), uint(7)), (uint(5), uint(0)), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "a repeated key of the format", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(1)), (uint(3), uint(7)), (uint(4), bstr(b"")), (uint(4), bstr(b""))]), "error": "Malformed"}
    yield {"name": "an unknown key of the format", "hex": cmap([(uint(1), uint(1)), (uint(2), uint(1)), (uint(3), uint(7)), (uint(4), bstr(b"")), (uint(5), uint(0))]), "error": "Malformed"}


def vectors():
    out = []
    for case in cases():
        case = dict(case)
        data = case.pop("hex")
        size = len(data)
        if case["name"] == "at the size of the format":
            assert size == FORMAT["most_bytes"], size
        if case["name"] == "one byte over the size of the format":
            assert size == FORMAT["most_bytes"] + 1, size
        item = {"name": case.pop("name"), "hex": data.hex()}
        if "body" in case:
            case["body"] = case["body"].hex()
        item.update(case)
        out.append(item)
    return {
        "description": "Envelope header (FW-208): one deterministic CBOR map, keys 1 version, 2 suite, 3 epoch, then the keys of the format; "
        "a reader checks size, items, shape, version, suite (registry, then format), epoch, then canonical bytes. Test format: version 1, at most 256 bytes, suite 1, key 4 a byte string.",
        "format": FORMAT,
        "suites": {str(k): v for k, v in SUITES.items()},
        "cases": out,
    }


def main():
    path = pathlib.Path("testdata/envelope/vectors.json")
    text = json.dumps(vectors(), indent=2, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["--check"]:
        sys.exit(0 if path.read_text() == text else 1)
    if sys.argv[1:]:
        print("usage: python3 -B testdata/gen/envelope.py [--check]", file=sys.stderr)
        sys.exit(2)
    path.write_text(text)


if __name__ == "__main__":
    main()
