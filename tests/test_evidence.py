import hashlib
from soc_pcap_analyzer.core.evidence import sha256_file

def test_sha256_file(tmp_path):
    target = tmp_path / "evidence.bin"
    target.write_bytes(b"test-evidence")
    assert sha256_file(target) == hashlib.sha256(b"test-evidence").hexdigest()
