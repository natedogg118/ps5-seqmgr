"""HTTPS integration with disposable credentials, ephemeral loopback sockets and PS5 stubs."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import string
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from prepare_https import create_bundle,openssl


@contextlib.contextmanager
def server(root, enabled=True):
    with subprocess.Popen([sys.argv[1]], cwd=root, stdout=subprocess.PIPE, text=True) as child:
        try:
            local, remote=map(int,child.stdout.readline().split())
            assert bool(remote)==enabled, "Unexpected HTTPS listener state"
            yield local,remote
            assert child.poll() is None
        finally:
            child.terminate()
            child.wait(timeout=4)


def request(port,path="/",ctx=None,body=None,headers=None):
    ip="127.0.0.1"
    conn=(http.client.HTTPSConnection(ip,port,timeout=6,context=ctx)
          if ctx else http.client.HTTPConnection(ip,port,timeout=6))
    try:
        conn.request("GET" if body is None else "POST",path,body=body,headers=headers or {})
        res=conn.getresponse()
        data=res.read()
        assert int(res.getheader("Content-Length"))==len(data)
        return res.status, data, res.getheader("Set-Cookie")
    finally:
        conn.close()


def check(root):
    folder=root/"state"
    path=folder/"https.bin"
    key="".join(secrets.choice(string.ascii_letters+string.digits) for i in range(48))
    create_bundle(folder,"127.0.0.1",key)
    cert=(folder/"SEQMGR.cer").read_bytes()
    bundle=path.read_bytes()
    assert key.encode() not in bundle and not (path.stat().st_mode & 0o077)
    ctx=ssl.create_default_context(cadata=cert)
    for bad in (b"",os.urandom(32),bundle[:-1],bundle[:4]+socket.inet_aton("127.0.0.2")+bundle[8:]):
        path.write_bytes(bad)
        with server(root,False) as (local,_):
            assert request(local,headers={"Host":"127.0.0.1:8787"})[0]==200
    path.write_bytes(bundle)
    path.chmod(0o644)
    with server(root,False):
        pass
    path.chmod(0o600)
    path.rename(folder/"saved")
    with server(root,False):
        pass
    (folder/"saved").rename(path)
    print("PASS missing, old, mismatched, truncated and public files keep LAN disabled",flush=True)
    with server(root) as (local,port):
        host=f"127.0.0.1:{port}"
        origin=f"https://{host}"
        def req(path="/",body=None,headers=None):
            return request(port,path,ctx,body,headers)
        try:
            request(port,ctx=ssl.create_default_context())
            raise AssertionError("unexpected trust")
        except ssl.SSLCertVerificationError:
            pass
        with socket.create_connection(("127.0.0.1",port),timeout=5) as slow:
            assert request(local,headers={"Host":"127.0.0.1:8787"})[0]==200
            try:
                slow.sendall(b"GET / HTTP/1.1\r\n\r\n")
                assert b"HTTP/" not in slow.recv(100)
            except ConnectionResetError:
                pass
        assert req()[0]==200 and b'id="key"' in req()[1]
        assert req(headers={"Host":"untrusted.test"})[0]==403
        assert req("/run?id=test")[0]==200 and b'id="key"' in req("/run?id=test")[1]
        for route in ["/api/state","/api/run/status","/api/session","/api/processes","/app.js"]:
            assert req(route)[0]==401,route
        # browser_auth.h serves the app icon without a sign-in on purpose.
        for route in ["/icon.png","/favicon.ico"]:
            assert req(route)[0]==200 and req(route)[1][:8]==b"\x89PNG\r\n\x1a\n",route
        assert req("/api/run","id=x",{"Origin":origin})[0]==401
        print("PASS browser TLS chain and IP, plaintext denied, all dashboard data gated",flush=True)
        login={"Origin":origin,"X-Seqmgr-Login":"1","Content-Type":"text/plain"}
        assert req("/api/login",key,{"Origin":origin})[0]==403
        assert req("/api/login",key,{**login,"Origin":"https://other.test"})[0]==403
        for _ in range(3):
            assert req("/api/login",secrets.token_hex(32),login)[0]==401
        assert req("/api/login",key,login)[0]==429
        time.sleep(1.15)
        code,data,cookie=req("/api/login",key,login)
        assert code==200 and cookie and key.encode() not in data
        assert all(x in cookie for x in ["__Host-seqmgr=","Secure","HttpOnly","SameSite=Strict","Path=/"])
        signed={"Cookie":cookie.split(";")[0]}
        assert req("/app.js",headers=signed)[0]==200
        assert len(req("/icon.png",headers=signed)[1])>65536
        csrf=json.loads(req("/api/session",headers=signed)[1])["session"]
        post={**signed,"Origin":origin,"X-Seqmgr":csrf}
        assert req("/api/seq/create","revision=1&name=test",{**post,"X-Seqmgr":"test-only"})[0]==403
        assert req("/api/seq/create","revision=1&name=test",{**post,"Origin":"https://other.test"})[0]==403
        status,data,_=req("/api/seq/create","revision=1&name=test",post)
        assert status==200
        seq=json.loads(data)["id"]
        assert req("/api/seq/create","revision=1&name=stale",post)[0]==409
        assert req("/api/seq/step/add",f"revision=2&id={seq}&slot=local%2Felfldr&delay=0",post)[0]==409
        assert req("/api/run",f"revision=2&id={seq}",post)[0]==409
        assert req("/api/process/kill","revision=2&pid=1",post)[0]!=200
        assert req("/api/logout","",post)[0]==200
        assert req("/api/session",headers=signed)[0]==401
        print("PASS key, throttling, secure cookie, CSRF, edits, safety checks, sign-out",flush=True)
        if "--browser" in sys.argv:
            spki=openssl("x509","-inform","DER","-pubkey","-noout",data=cert)
            pin=openssl("pkey","-pubin","-outform","DER",data=spki)
            import base64,hashlib
            payload=json.dumps(dict(url=origin,key=key,pin=base64.b64encode(hashlib.sha256(pin).digest()).decode()))
            subprocess.run(["node","tests/https_browser.cjs"],input=payload,text=True,check=True)
        else:
            cookie=req("/api/login",key,login)[2]
            time.sleep(10.1)
            assert req("/api/session",headers={"Cookie":cookie.split(";")[0]})[0]==401
            print("PASS absolute session expiry",flush=True)
        path.rename(folder/"old")
        time.sleep(1.2)
        assert request(local,headers={"Host":"127.0.0.1:8787"})[0]==200
        try:
            with socket.create_connection(("127.0.0.1",port),timeout=2):
                raise AssertionError("listener still open after revocation")
        except ConnectionRefusedError:
            pass
        print("PASS removing HTTPS bundle revokes LAN and leaves console available")


with tempfile.TemporaryDirectory(prefix="seqmgr-browser-fixtures-") as d:
    check(Path(d))
