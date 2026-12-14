from __future__ import annotations

from modecrypt.attacks.ecb.byte_at_a_time import find_prefix_len, recover_secret
from modecrypt.attacks.ecb.cut_paste import forge_admin_profile
from modecrypt.attacks.ecb.detect import best_candidate, classify, detect_ecb
from modecrypt.attacks.ecb.oracle import ECBOracle, PrefixedECBOracle, ProfileOracle


def section(title: str) -> None:
    print(f"\n=== {title} ===")


def demo_detection() -> None:
    section("1. Repeated-block detection")
    import os

    from Crypto.Cipher import AES

    key = os.urandom(16)
    repeated_ct = AES.new(key, AES.MODE_ECB).encrypt(b"A" * 64)
    random_ct = AES.new(key, AES.MODE_CBC, os.urandom(16)).encrypt(b"A" * 64)

    for label, ct in (("ECB, repetitive plaintext", repeated_ct), ("CBC, same plaintext", random_ct)):
        results = detect_ecb(ct)
        best = best_candidate(results) or results[0]
        print(f"  {label}: {classify(best)}")


def demo_byte_at_a_time() -> None:
    section("2. Byte-at-a-time secret recovery")
    secret = b"flag{ecb_is_not_semantically_secure}"
    oracle = ECBOracle(secret)
    recovered = recover_secret(oracle)
    print(f"  secret:    {secret!r}")
    print(f"  recovered: {recovered!r}")
    print(f"  match: {recovered == secret}")

    section("2b. Same attack with an unknown random prefix")
    oracle2 = PrefixedECBOracle(secret)
    from modecrypt.attacks.ecb.byte_at_a_time import find_block_size_and_extra_len

    block_size, _ = find_block_size_and_extra_len(oracle2)
    prefix_len = find_prefix_len(oracle2, block_size)
    recovered2 = recover_secret(oracle2, prefix_len=prefix_len)
    print(f"  detected prefix length: {prefix_len} (actual: {len(oracle2._prefix)})")
    print(f"  recovered: {recovered2!r}")
    print(f"  match: {recovered2 == secret}")


def demo_cut_paste() -> None:
    section("3. Cut-and-paste role forgery")
    oracle = ProfileOracle()
    forged = forge_admin_profile(oracle)
    fields = oracle.parse_role(forged)
    print(f"  forged profile fields: {fields}")
    print(f"  role == 'admin': {fields.get('role') == 'admin'}")


if __name__ == "__main__":
    demo_detection()
    demo_byte_at_a_time()
    demo_cut_paste()
    print()
