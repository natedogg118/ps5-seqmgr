"""Check the serialized fixture and PNG produced by the host tests."""
from pathlib import Path
import json
import struct
import sys
import zlib

root = Path(sys.argv[1])
state = json.loads((root / "state.json").read_text())
assert len(state["sequences"]) == 24 and all(len(q["steps"])==16 for q in state["sequences"])
assert len(state["rules"]) == 32 and state["loaded_count"] == 64
png = (root / "tile.png").read_bytes()
assert png[:8] == b"\x89PNG\r\n\x1a\n"
i = 8
chunks = {}
while i<len(png):
    length, name = struct.unpack_from(">I4s",png,i)
    body = png[i+8:i+8+length]
    crc, = struct.unpack_from(">I",png,i+8+length)
    assert crc == zlib.crc32(name+body)
    chunks[name]=body
    i+=12+length
assert i==len(png) and chunks[b"IEND"]==b""
assert struct.unpack(">IIBBBBB",chunks[b"IHDR"])==(256,256,8,2,0,0,0)
pixels = zlib.decompress(chunks[b"IDAT"])
assert len(pixels)==196864 and not any(pixels[::769])
print("PASS independent JSON round trip, PNG CRC, dimensions and DEFLATE")
