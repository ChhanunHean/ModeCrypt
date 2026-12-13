from __future__ import annotations

from dataclasses import dataclass

from Crypto.Util.Padding import pad

from modecrypt.attacks.ecb.cut_paste import forge_admin_profile
from modecrypt.attacks.ecb.oracle import BLOCK_SIZE, ProfileOracle

__all__ = [
    "BLOCK_SIZE",
    "DEFAULT_ORIGINAL_ROLE",
    "DEFAULT_PREFIX",
    "DEFAULT_SUFFIX",
    "DEFAULT_TARGET_ROLE",
    "PastePlan",
    "forge_admin_profile",
    "forge_role_profile",
    "pkcs7_pad",
    "plan_paste",
    "splice",
]

DEFAULT_PREFIX = "email="
DEFAULT_SUFFIX = "&uid=10&role="
DEFAULT_ORIGINAL_ROLE = "user"
DEFAULT_TARGET_ROLE = "admin"

copy_and_paste = forge_admin_profile


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    return pad(bytes(data), block_size)


@dataclass(frozen=True)
class PastePlan:

    block_size: int
    prefix: str
    suffix: str
    target_role: str
    filler: str

    pad_needed: int
    base_email: str
    base_email_len: int

    align: int
    align_blocks: int
    padded_target: bytes
    crafted_email: str
    crafted_email_len: int

    split_block: int
    inserted_blocks: int
    capture_offset: int

    @property
    def split_byte(self) -> int:
        return self.split_block * self.block_size

    @property
    def capture_end(self) -> int:
        return self.capture_offset + len(self.padded_target)

    def describe(self) -> dict:
        return {
            "block_size": self.block_size,
            "prefix": self.prefix,
            "suffix": self.suffix,
            "target_role": self.target_role,
            "pad_needed": self.pad_needed,
            "base_email": self.base_email,
            "base_email_len": self.base_email_len,
            "align": self.align,
            "align_blocks": self.align_blocks,
            "padded_target_hex": self.padded_target.hex(),
            "padded_target_len": len(self.padded_target),
            "crafted_email_len": self.crafted_email_len,
            "split_block": self.split_block,
            "split_byte": self.split_byte,
            "inserted_blocks": self.inserted_blocks,
            "capture_offset": self.capture_offset,
            "capture_end": self.capture_end,
        }


def plan_paste(
    target_role: str = DEFAULT_TARGET_ROLE,
    prefix: str = DEFAULT_PREFIX,
    suffix: str = DEFAULT_SUFFIX,
    block_size: int = BLOCK_SIZE,
    filler: str = "A",
    target_role_bytes: bytes | None = None,
) -> PastePlan:
    if block_size <= 0:
        raise ValueError("block_size must be positive")
    if not filler:
        raise ValueError("filler must be a non-empty string")

    prefix_b = prefix.encode("utf-8")
    suffix_b = suffix.encode("utf-8")
    target_b = target_role_bytes if target_role_bytes is not None else target_role.encode("utf-8")

    pad_needed = (-(len(prefix_b) + len(suffix_b))) % block_size
    base_email = filler * pad_needed
    split_block = (len(prefix_b) + pad_needed + len(suffix_b)) // block_size

    align = (-len(prefix_b)) % block_size
    padded_target = pkcs7_pad(target_b, block_size)
    crafted_email = filler * align + padded_target.decode("latin1")
    align_blocks = (len(prefix_b) + align) // block_size
    capture_offset = align_blocks * block_size
    inserted_blocks = len(padded_target) // block_size

    return PastePlan(
        block_size=block_size,
        prefix=prefix,
        suffix=suffix,
        target_role=target_role,
        filler=filler,
        pad_needed=pad_needed,
        base_email=base_email,
        base_email_len=len(base_email),
        align=align,
        align_blocks=align_blocks,
        padded_target=padded_target,
        crafted_email=crafted_email,
        crafted_email_len=len(crafted_email.encode("utf-8")),
        split_block=split_block,
        inserted_blocks=inserted_blocks,
        capture_offset=capture_offset,
    )


def splice(base_ct: bytes, crafted_ct: bytes, plan: PastePlan) -> bytes:
    base_ct = bytes(base_ct)
    crafted_ct = bytes(crafted_ct)
    bs = plan.block_size

    if len(base_ct) % bs != 0 or len(crafted_ct) % bs != 0:
        raise ValueError("ciphertexts must be a multiple of block_size")
    if len(base_ct) < plan.split_byte + bs:
        raise ValueError(
            f"base ciphertext too short: need at least {plan.split_byte + bs} bytes, got {len(base_ct)}"
        )
    if len(crafted_ct) < plan.capture_end:
        raise ValueError(
            f"crafted ciphertext too short: need at least {plan.capture_end} bytes, got {len(crafted_ct)}"
        )

    captured = crafted_ct[plan.capture_offset:plan.capture_end]
    forged = base_ct[:plan.split_byte] + captured
    return forged


def forge_role_profile(
    oracle: ProfileOracle,
    target_role: str = DEFAULT_TARGET_ROLE,
    prefix: str = DEFAULT_PREFIX,
    suffix: str = DEFAULT_SUFFIX,
    block_size: int = BLOCK_SIZE,
    filler: str = "A",
) -> bytes:
    plan = plan_paste(
        target_role=target_role,
        prefix=prefix,
        suffix=suffix,
        block_size=block_size,
        filler=filler,
    )

    base_ct = oracle.profile_for(plan.base_email)
    crafted_ct = oracle.profile_for(plan.crafted_email)
    return splice(base_ct, crafted_ct, plan)
