from __future__ import annotations

from Crypto.Util.Padding import pad

from modecrypt.attacks.ecb.oracle import BLOCK_SIZE, ProfileOracle


def forge_admin_profile(oracle: ProfileOracle) -> bytes:
    prefix = "email="
    suffix = "&uid=10&role="
    pad_needed = (-len(prefix + suffix)) % BLOCK_SIZE
    filler_email = "A" * pad_needed
    base_ct = oracle.profile_for(filler_email)

    admin_block_plain = pad(b"admin", BLOCK_SIZE)
    align_email = "A" * (BLOCK_SIZE - len(prefix))
    crafted_email = align_email + admin_block_plain.decode("latin1")
    crafted_ct = oracle.profile_for(crafted_email)
    admin_block_ct = crafted_ct[BLOCK_SIZE:2 * BLOCK_SIZE]

    forged = base_ct[:-BLOCK_SIZE] + admin_block_ct
    return forged
