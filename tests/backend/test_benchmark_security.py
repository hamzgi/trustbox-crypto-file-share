import os

import pytest

from benchmark_security import CHUNK, sample
from test_crypto_integration import crypto_keys


@pytest.mark.parametrize("size",[0,1,8388609])
def test_benchmark_fixture_roundtrips_at_chunk_boundaries(crypto_keys,size):
    result=sample(size,crypto_keys,os.urandom(CHUNK))
    assert result["plain_bytes"] == size
    assert result["chunks"] == max(1,(size+CHUNK-1)//CHUNK)
    assert result["cipher_bytes"] == size+16*result["chunks"]
    assert all(value >= 0 for value in result["timings_ms"].values())
