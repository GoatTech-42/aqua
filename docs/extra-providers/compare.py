#!/usr/bin/env python3
"""Behavior diff of two aqua binaries on loopback with dummy providers.
usage: aqua-compare.py OLD_BIN NEW_BIN
Starts each binary with identical synthetic env (fake keys, unreachable upstreams,
temp state), queries read-only endpoints, prints a diff of the normalized JSON.
Never calls an upstream. Exit 0 = identical."""
import json,os,subprocess,sys,tempfile,time,urllib.request,difflib,socket
OLD,NEW=sys.argv[1:3]
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def run(binp):
    port=free(); d=tempfile.mkdtemp()
    env={"PATH":os.environ["PATH"],"AQUA_BIND":f"127.0.0.1:{port}","AQUA_OWNER_KEYS":"luke:ownerkey-test",
      "AQUA_ADMIN_KEY":"adminkey-test","AQUA_SPEND_STATE_PATH":d+"/spend.json",
      "AQUA_AUTO_SHORTLIST":"shared-a,shared-b",
      "AQUA_STATUS_ZAI":"personal","ZAI_API_KEY":"fake","ZAI_MODELS":"glm-4.7-flash=glm-4.7-flash",
      "AQUA_STATUS_INFERBASE":"personal","INFERBASE_API_KEY":"fake","INFERBASE_MODELS":"deepseek-v4-flash=deepseek-v4-flash",
      "AQUA_STATUS_NEXTROUTER":"personal","NEXTROUTER_API_KEY":"fake","NEXTROUTER_MODELS":"kimi-k3.1-pro=kimi-k3.1-pro",
      "AQUA_STATUS_SAMBANOVA":"personal","SAMBANOVA_API_KEY":"fake","SAMBANOVA_MODELS":"gemma-4-31b=gemma-4-31B-it",
      "AQUA_STATUS_POLLINATIONS":"personal","POLLINATIONS_MODELS":"gpt-oss-20b=openai-fast"}
    p=subprocess.Popen([binp],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    for _ in range(50):
        try: socket.create_connection(("127.0.0.1",port),0.2).close(); break
        except OSError: time.sleep(0.1)
    out={}
    def get(path,key):
        r=urllib.request.Request(f"http://127.0.0.1:{port}{path}",headers={"authorization":"Bearer "+key})
        try:
            with urllib.request.urlopen(r,timeout=5) as x: return x.status,json.loads(x.read() or b"null")
        except urllib.error.HTTPError as e: return e.code,e.read().decode()[:200]
        except Exception as e: return "err",str(e)
    for path,key in [("/v1/models","ownerkey-test"),("/v1/admin/providers","adminkey-test"),("/v1/admin/providers","ownerkey-test"),
        ("/v1/admin/resolve?model=auto","adminkey-test"),("/v1/admin/resolve?model=kimi-k3.1-pro","adminkey-test"),
        ("/v1/admin/resolve?model=glm-4.7-flash","adminkey-test"),("/v1/settings","ownerkey-test")]:
        out[f"{path} [{key[:5]}]"]=get(path,key)
    p.terminate(); p.wait(5)
    return json.dumps(out,indent=1,sort_keys=True).splitlines()
a,b=run(OLD),run(NEW)
import re;print("status lines:",[l.strip() for l in a if re.match(r"\s*\"(\d+|err)",l) or l.strip().startswith(("200","401","403"))][:10]) if len(sys.argv)>3 else None
d=list(difflib.unified_diff(a,b,"old","new",lineterm=""))
print("\n".join(d) if d else "IDENTICAL on %d lines"%len(a)); sys.exit(1 if d else 0)
