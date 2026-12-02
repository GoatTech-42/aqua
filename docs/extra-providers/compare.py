#!/usr/bin/env python3
"""Behavior diff of two aqua binaries on loopback with dummy providers.
usage: compare.py OLD_BIN NEW_BIN [--env K=V ...]
--env adds/overrides synthetic env for BOTH binaries (e.g. to match a build that
names its owner/allowlist variables differently). Auth: every request uses the
owner key "ownerkey-test" (account "luke", listed in AQUA_OWNER_KEYS and in
AQUA_GITHUB_OWNERS, which is what a build with a GitHub owner allowlist needs)
or the admin key "adminkey-test". If either binary answers 401 anywhere, the
auth model did not match, nothing meaningful was compared, and exit code is 2.
Starts each binary with identical synthetic env (fake keys, unreachable upstreams,
temp state), queries read-only endpoints, prints a diff of the normalized JSON.
Never calls an upstream. Exit 0 = identical."""
import json,os,subprocess,sys,tempfile,time,urllib.request,difflib,socket
OLD,NEW=sys.argv[1:3]
EXTRA=dict(a.split("=",1) for a in sys.argv[3:] if "=" in a and not a.startswith("-")) if False else {}
args=sys.argv[3:]
for i,a in enumerate(args):
    if a=="--env" and i+1<len(args) and "=" in args[i+1]:
        k,v=args[i+1].split("=",1); EXTRA[k]=v
def free():
    s=socket.socket(); s.bind(('127.0.0.1',0)); p=s.getsockname()[1]; s.close(); return p
def run(binp):
    port=free(); d=tempfile.mkdtemp()
    env={"PATH":os.environ["PATH"],"AQUA_BIND":f"127.0.0.1:{port}","AQUA_OWNER_KEYS":"luke:ownerkey-test",
      "AQUA_ADMIN_KEY":"adminkey-test","AQUA_GITHUB_OWNERS":"luke","AQUA_GITHUB_CLIENT_ID":"dummy","AQUA_GITHUB_CLIENT_SECRET":"dummy","AQUA_SPEND_STATE_PATH":d+"/spend.json",
      "AQUA_AUTO_SHORTLIST":"shared-a,shared-b",
      "AQUA_STATUS_ZAI":"personal","ZAI_API_KEY":"fake","ZAI_MODELS":"glm-4.7-flash=glm-4.7-flash",
      "AQUA_STATUS_INFERBASE":"personal","INFERBASE_API_KEY":"fake","INFERBASE_MODELS":"deepseek-v4-flash=deepseek-v4-flash",
      "AQUA_STATUS_NEXTROUTER":"personal","NEXTROUTER_API_KEY":"fake","NEXTROUTER_MODELS":"kimi-k3.1-pro=kimi-k3.1-pro",
      "AQUA_STATUS_SAMBANOVA":"personal","SAMBANOVA_API_KEY":"fake","SAMBANOVA_MODELS":"gemma-4-31b=gemma-4-31B-it",
      "AQUA_STATUS_POLLINATIONS":"personal","POLLINATIONS_MODELS":"gpt-oss-20b=openai-fast"}
    env.update(EXTRA)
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
    for path,key in [("/v1/models","ownerkey-test"),("/v1/admin/providers","adminkey-test"),
        ("/v1/admin/resolve?model=auto","adminkey-test"),("/v1/admin/resolve?model=kimi-k3.1-pro","adminkey-test"),
        ("/v1/admin/resolve?model=glm-4.7-flash","adminkey-test"),("/v1/settings","ownerkey-test")]:
        out[f"{path} [{key[:5]}]"]=get(path,key)
    p.terminate(); p.wait(5)
    return json.dumps(out,indent=1,sort_keys=True).splitlines(), {k:v[0] for k,v in out.items()}
(a,sa),(b,sb)=run(OLD),run(NEW)
print("status per endpoint (old | new):")
for k in sa: print("  %-52s %s | %s"%(k,sa[k],sb[k]))
if any(v==401 for v in list(sa.values())+list(sb.values())):
    print("GATE NOT MET: a 401 means auth differs from this script's model; nothing compared."); sys.exit(2)
d=list(difflib.unified_diff(a,b,"old","new",lineterm=""))
print("\n".join(d) if d else "IDENTICAL on %d lines"%len(a)); sys.exit(1 if d else 0)
