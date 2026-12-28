"""Inspect a PS5 SDK executable without loading it."""
import hashlib
from pathlib import Path
import struct
import sys

path = Path(sys.argv[1] if len(sys.argv)>1 else "seqmgr.elf")
data = path.read_bytes()

def check(condition, message):
    if not condition:
        raise SystemExit("Invalid ELF: " + message)

def chunk(offset, size):
    check(0 <= offset <= len(data) and 0 <= size <= len(data)-offset, "file bounds")
    return data[offset:offset+size]

def unpack(fmt, off):
    return struct.unpack(fmt, chunk(off, struct.calcsize(fmt)))

def cstr(strings, index):
    check(index < len(strings), "string index")
    end = strings.find(b"\0",index)
    check(end >= 0,"unterminated string")
    return strings[index:end].decode("ascii")

check(data[:7] == b"\x7fELF\x02\x01\x01", "expected ELF64 LE header at byte 0")
typ, arch, ver, entry, phoff, shoff, flags, ehsize, phsize, phnum, shsize, shnum, stridx = unpack("<HHIQQQIHHHHHH",16)
check((typ,arch,ver,ehsize,phsize,shsize)==(3,62,1,64,56,64),"ELF header")
check(phnum and shnum and stridx < shnum and shoff+shnum*shsize==len(data),"section table or trailing data")
loads = []
dyn = []
for i in range(phnum):
    kind, attrs, offset, va, _, filesz, memsz, align = unpack("<IIQQQQQQ",phoff+i*phsize)
    chunk(offset,filesz)
    if kind==1:
        check(memsz>=filesz and align==0x4000 and offset%align == va%align,"LOAD size or alignment")
        loads.append((va,offset,filesz,memsz,attrs))
    elif kind==2:
        dyn.append((offset,filesz))
check(len(loads)>=2 and any(v<=entry<v+n and a&1 for v,o,n,m,a in loads),"entry outside executable segment")
for a,b in zip(sorted(loads), sorted(loads)[1:]):
    check(a[0]+a[3]<=b[0],"overlapping LOAD ranges")
headers=[unpack("<IIQQQQIIQQ",shoff+i*shsize) for i in range(shnum)]
def contents(h):
    return chunk(h[4],h[5])
names=contents(headers[stridx])
sections={cstr(names,h[0]):h for h in headers}
for h in headers:
    if h[1]!=8:
        contents(h)
    if h[2]&2 and h[5]:
        check(any(v<=h[3] and h[3]+h[5]<=v+m and
              (h[1]==8 or (h[4]-o==h[3]-v and h[4]+h[5]<=o+n))
              for v,o,n,m,a in loads),"section outside mapped range")
dynamic=sections[".dynamic"]
check(dyn==[(dynamic[4],dynamic[5])] and dynamic[5]%16==0,"PT_DYNAMIC extent")
entries=list(struct.iter_unpack("<qQ",contents(dynamic)))
check(entries[-1][0]==0,"unterminated dynamic table")
libs=[cstr(contents(sections[".dynstr"]),value) for tag,value in entries if tag==1]
check(set(libs)=={"libSceUserService.sprx","libSceSystemService.sprx","libkernel_web.sprx","libSceLibcInternal.sprx","libSceNet.sprx"},"runtime dependencies")
def symbols(table):
    h=sections[table]
    strings=contents(headers[h[6]])
    return {cstr(strings,idx):addr for idx,info,other,section,addr,size in struct.iter_unpack("<IBBHQQ",contents(h))}
syms=symbols(".symtab")
check(syms.get("_start")==entry and "main" in syms,"startup symbols")
check(not ({"kill","sceKernelGetAppInfo"} & symbols(".dynsym").keys()),"unsafe legacy import")
check(b"/api/process/kill" not in data and b"/api/run/status" in data,"route check")
print(f"PASS {path}: {len(data)} bytes, ELF64 x86-64, header 0, _start={entry:#x}, {len(loads)} LOADs, {len(libs)} libraries, valid PT_DYNAMIC")
print("SHA-256",hashlib.sha256(data).hexdigest())
