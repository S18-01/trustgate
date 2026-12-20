"""Write the demo service's tiny scoring model as safetensors (deterministic, stdlib only).

The model exists so the release pipeline has a real model artifact to scan with
ModelGuard and attest: the same path a production service shipping weights takes.
"""
import json
import struct
from pathlib import Path

W = [0.12, -0.4, 0.33, 0.05, -0.21, 0.6, 0.08, -0.15]   # 8 feature weights
B = [0.01]
data = struct.pack(f"<{len(W)}f", *W) + struct.pack("<f", *B)
header = {"__metadata__": {"format": "pt", "model": "trustgate-demo-risk", "version": "1"},
          "bias": {"dtype": "F32", "shape": [1], "data_offsets": [32, 36]},
          "weight": {"dtype": "F32", "shape": [8], "data_offsets": [0, 32]}}
h = json.dumps(header, separators=(",", ":")).encode()
h += b" " * (-len(h) % 8)  # 8-byte alignment as the reference implementation does
out = Path(__file__).resolve().parent.parent / "app" / "models" / "risk-model.safetensors"
out.write_bytes(struct.pack("<Q", len(h)) + h + data)
print(out)
