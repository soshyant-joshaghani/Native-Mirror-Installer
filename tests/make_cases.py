"""Writes the test cases the Java and C++ checks read: tests/fixtures/ed25519_cases.txt and descriptor_cases.txt.

The files are committed; this script is how they were made, and makes the same bytes again (the randomness is
seeded, and Ed25519 signatures are deterministic). It needs Python's `cryptography` package:

    python tests/make_cases.py

ed25519_cases.txt, one case a line:   <public key hex> <message hex> <signature hex> <1 verifies | 0 does not>
descriptor_cases.txt, one case a line: <accept | reject> <platform> <now, unix seconds> <descriptor hex> <why>
"""

from __future__ import annotations

import base64
import json
import random
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = Path(__file__).resolve().parent
FIXTURES = HERE / "fixtures"
L = 2**252 + 27742317777372353535851937790883648493

# RFC 8032, section 7.1, tests 1 to 3.
RFC8032 = [
    (
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


def public_hex(key: Ed25519PrivateKey) -> str:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def flip(hex_text: str, bit: int) -> str:
    raw = bytearray(bytes.fromhex(hex_text))
    raw[bit // 8] ^= 1 << (bit % 8)
    return raw.hex()


def ed25519_cases() -> list[str]:
    rng = random.Random(8032)
    lines: list[str] = []
    for public, message, signature in RFC8032:
        lines.append(f"{public} {message or '-'} {signature} 1")

    vector = json.loads((FIXTURES / "install_descriptor_vector.json").read_text(encoding="utf-8"))
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vector["seed_hex"]))
    lines.append(
        f"{public_hex(key)} {vector['descriptor'].encode('utf-8').hex()} "
        f"{base64.b64decode(vector['signature_base64']).hex()} 1"
    )

    for _ in range(100):
        key = Ed25519PrivateKey.from_private_bytes(rng.randbytes(32))
        message = rng.randbytes(rng.choice([0, 1, 7, 32, 64, 200]))
        signature = key.sign(message).hex()
        public = public_hex(key)
        lines.append(f"{public} {message.hex() or '-'} {signature} 1")
        lines.append(f"{public} {message.hex() or '-'} {flip(signature, rng.randrange(512))} 0")
        if message:
            lines.append(f"{public} {flip(message.hex(), rng.randrange(len(message) * 8))} {signature} 0")
        lines.append(f"{flip(public, rng.randrange(255))} {message.hex() or '-'} {signature} 0")
        # The same signature with S + L: valid in the group, refused as malleable.
        s = int.from_bytes(bytes.fromhex(signature[64:]), "little") + L
        if s < 2**256:
            lines.append(f"{public} {message.hex() or '-'} {signature[:64]}{s.to_bytes(32, 'little').hex()} 0")
    # A public key whose y is not below p, and an all-zero signature.
    lines.append(f"{'ff' * 31}7f - {'00' * 64} 0")
    return lines


def descriptor_cases() -> list[str]:
    vector = json.loads((FIXTURES / "install_descriptor_vector.json").read_text(encoding="utf-8"))
    good = vector["descriptor"]
    now = 1_700_000_000
    lines = good.split("\n")[:-1]

    def text(parts: list[str]) -> str:
        return "\n".join(parts) + "\n"

    def changed(index: int, value: str) -> str:
        parts = list(lines)
        parts[index] = value
        return text(parts)

    def files(*rows: str) -> str:
        return text(lines[:13] + [str(len(rows))] + list(rows))

    data = lines[14]
    exe = lines[15]
    sha = exe.split("\t")[2]
    apk = text(
        lines[:6]
        + ["android", "arm64-v8a", "1.0.3", "apk", "com.example.darius", "a" * 64, "-", "1", f"darius.apk\t5\t{sha}"]
    )
    out = [
        ("accept", "windows", now, good, "the shared vector"),
        ("accept", "android", now, apk, "an apk"),
        ("reject", "windows", 1_893_456_000, good, "expired at that very second"),
        ("reject", "android", now, good, "for windows, not android"),
        ("reject", "windows", now, apk, "for android, not windows"),
        ("reject", "windows", now, good.replace("native-mirror-install-v1", "native-mirror-install-v2"), "tag"),
        ("reject", "windows", now, good[:-1], "no final newline"),
        ("reject", "windows", now, good.replace("\n", "\r\n"), "CRLF"),
        ("reject", "windows", now, changed(4, "Darius "), "trailing space"),
        ("reject", "windows", now, changed(1, "EAB544DEC05B15A4"), "uppercase ticket id"),
        ("reject", "windows", now, changed(9, "zip"), "kind zip"),
        ("reject", "windows", now, changed(13, "3"), "count too high"),
        ("reject", "windows", now, changed(12, "missing.exe"), "entry not among the files"),
        ("reject", "windows", now, changed(12, "-"), "a depot without an entry"),
        ("reject", "windows", now, changed(3, ".."), "app id .."),
        ("reject", "windows", now, files(exe, data), "unsorted"),
        ("reject", "windows", now, files(data, data, exe), "a path twice"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "../data.pak"), exe), "parent part"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "bin\\data.pak"), exe), "backslash"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "/bin/data.pak"), exe), "leading slash"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "C:/data.pak"), exe), "drive"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "bin//data.pak"), exe), "empty part"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "bin/./data.pak"), exe), "dot part"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "bin/con.pak"), exe), "device name"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "bin/data."), exe), "trailing dot"),
        ("reject", "windows", now, files(data.replace("bin/data.pak", "bin/da*ta.pak"), exe), "wildcard"),
        ("reject", "windows", now, files(data.replace("\t11\t", "\t-1\t"), exe), "negative size"),
        ("reject", "windows", now, files(data[:-1] + "G", exe), "sha256 not hex"),
        ("reject", "android", now, apk.replace("darius.apk", "darius.exe"), "an apk that is not .apk"),
        ("reject", "android", now, apk.replace("com.example.darius", "com..darius"), "package name"),
        ("reject", "android", now, apk.replace("a" * 64, "A" * 64), "uppercase signer"),
    ]
    return [f"{verdict} {platform} {when} {body.encode('utf-8').hex()} {why}" for verdict, platform, when, body, why in out]


def main() -> None:
    (FIXTURES / "ed25519_cases.txt").write_text("\n".join(ed25519_cases()) + "\n", encoding="utf-8", newline="\n")
    (FIXTURES / "descriptor_cases.txt").write_text(
        "\n".join(descriptor_cases()) + "\n", encoding="utf-8", newline="\n"
    )
    print("wrote", FIXTURES / "ed25519_cases.txt", "and", FIXTURES / "descriptor_cases.txt")


if __name__ == "__main__":
    main()
