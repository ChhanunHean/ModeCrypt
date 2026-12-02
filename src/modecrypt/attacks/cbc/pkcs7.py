"""PKCS#7 padding helpers for CBC-mode analysis.

The helpers are deliberately strict: malformed padding is rejected instead of
being silently truncated. That matters for a padding-oracle assessment because
the oracle's behaviour depends on exactly how a server validates the last
block.
"""

BLOCK_SIZE = 16


def pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Return ``data`` with PKCS#7 padding appended."""
    _check_block_size(block_size)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")

    padding_length = block_size - (len(data) % block_size)
    return bytes(data) + bytes([padding_length]) * padding_length


def unpad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
    """Remove PKCS#7 padding, raising ``ValueError`` when it is malformed."""
    _check_block_size(block_size)
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    data = bytes(data)

    if not data or len(data) % block_size:
        raise ValueError("padded data must be a non-empty multiple of the block size")

    padding_length = data[-1]
    if padding_length < 1 or padding_length > block_size:
        raise ValueError("invalid PKCS#7 padding length")
    if data[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("invalid PKCS#7 padding bytes")

    return data[:-padding_length]


def is_valid_padding(data: bytes, block_size: int = BLOCK_SIZE) -> bool:
    """Return ``True`` when ``data`` ends in valid PKCS#7 padding.

    Like most server-side implementations this only inspects the final block,
    so it is suitable for modelling a CBC padding oracle.
    """
    try:
        unpad(data, block_size)
    except (TypeError, ValueError):
        return False
    return True


def _check_block_size(block_size: int) -> None:
    if not 1 <= block_size <= 255:
        raise ValueError("block size must be between 1 and 255 bytes")
