from __future__ import annotations

from modecrypt.attacks.cfb.analyze import analyze_bit_flip, classify
from modecrypt.attacks.cfb.attack import forge_admin
from modecrypt.attacks.cfb.oracle import (
    MAC_LEN,
    AuthenticatedCFBTokenOracle,
    CFBTokenOracle,
)


def main() -> None:
    print("=== 1. CFB bit-flip: escalate admin=0 -> admin=1 ===")
    oracle = CFBTokenOracle()
    blob = oracle.make_token("guest")
    print(f"  normal token  : {oracle.fields(blob)}  admin={oracle.is_admin(blob)}")
    forged = forge_admin(blob)
    print(f"  forged token  : {oracle.fields(forged)}  admin={oracle.is_admin(forged)}")

    print("\n=== 2. Malleability analysis (flip a byte in block 0) ===")
    pt = b"A" * 16 + b"B" * 16 + b"C" * 16
    r = analyze_bit_flip(pt, flip_index=2)
    print(f"  {classify(r)}")

    print("\n=== 3. The fix: authenticated CFB rejects tampering ===")
    auth = AuthenticatedCFBTokenOracle()
    ablob = auth.make_token("guest")
    body_end = len(ablob) - MAC_LEN
    tampered = bytearray(ablob)
    tampered[body_end - 1] ^= ord("0") ^ ord("1")
    try:
        auth.is_admin(bytes(tampered))
        print("  tampered token ACCEPTED (unexpected!)")
    except ValueError as exc:
        print(f"  tampered token rejected: {exc}")


if __name__ == "__main__":
    main()
