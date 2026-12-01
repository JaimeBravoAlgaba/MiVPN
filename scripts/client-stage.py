#!/usr/bin/python3 -I
"""Remote helper. Only accepts a restricted WireGuard client config on stdin."""
import base64
import ipaddress
import os
from pathlib import Path
import re
import sys
import tempfile

TARGET = Path("/etc/wireguard/mivpn.conf")

def key(s):
    if len(s)!=44 or len(base64.b64decode(s,validate=True))!=32:
        raise ValueError("invalid key")
    return s

def integer(s, low, high):
    if not re.fullmatch(r"[0-9]{1,5}",s):
        raise ValueError("invalid integer")
    v=int(s)
    if not low<=v<=high:
        raise ValueError("out of range")
    return str(v)

def canonical(raw):
    sections={}
    current=None
    permitted={"Interface":{"PrivateKey","Address","DNS","MTU"},
               "Peer":{"PublicKey","PresharedKey","Endpoint","AllowedIPs","PersistentKeepalive"}}
    for line in raw.splitlines():
        line=line.split("#",1)[0].strip()
        if not line:
            continue
        if line.startswith("["):
            current=line[1:-1]
            if line!="["+current+"]" or current not in permitted or current in sections:
                raise ValueError("invalid section")
            sections[current]={}
            continue
        name,value=map(str.strip,line.split("=",1))
        if current not in permitted or name not in permitted[current] or name in sections[current]:
            raise ValueError("invalid field")
        sections[current][name]=value
    i,p=sections["Interface"],sections["Peer"]
    i["PrivateKey"]=key(i["PrivateKey"])
    i["Address"]=str(ipaddress.IPv4Interface(i["Address"]))
    p["PublicKey"]=key(p["PublicKey"])
    if "PresharedKey" in p:
        p["PresharedKey"]=key(p["PresharedKey"])
    if "DNS" in i:
        i["DNS"]=", ".join(str(ipaddress.ip_address(x.strip())) for x in i["DNS"].split(","))
    if "MTU" in i:
        i["MTU"]=integer(i["MTU"],576,9000)
    if "PersistentKeepalive" in p:
        p["PersistentKeepalive"]=integer(p["PersistentKeepalive"],0,65535)
    endpoint=p["Endpoint"]
    if not re.fullmatch(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):[0-9]{1,5}",endpoint):
        raise ValueError("invalid endpoint")
    integer(endpoint.rsplit(":",1)[1],1,65535)
    p["AllowedIPs"]=", ".join(str(ipaddress.ip_network(x.strip(),strict=True)) for x in p["AllowedIPs"].split(","))
    return "".join("["+name+"]\n"+"".join(k+" = "+v+"\n" for k,v in values.items())+"\n"
                   for name,values in (("Interface",i),("Peer",p)))

def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:
        raise ValueError("requires root and no arguments")
    os.umask(0o077)
    raw=sys.stdin.read(65537)
    if len(raw)>65536:
        raise ValueError("too large")
    config=canonical(raw)
    if not Path("/usr/bin/wg-quick").is_file() or not TARGET.parent.is_dir():
        raise ValueError("WireGuard not prepared")
    if TARGET.is_symlink():
        raise ValueError("symlink not allowed")
    if TARGET.exists():
        previous=TARGET.read_text()
        if canonical(previous)==config:
            return
        if Path("/sys/class/net/mivpn").exists():
            raise ValueError("active tunnel: stop locally first")
        if not (TARGET.parent/"mivpn.conf.previous").exists():
            write(TARGET.parent/"mivpn.conf.previous",previous)
        else:
            raise ValueError("existing backup: review locally before another update")
    elif Path("/sys/class/net/mivpn").exists():
        raise ValueError("active interface")
    write(TARGET,config)

def write(path,content):
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"w") as f:
            os.fchmod(f.fileno(),0o600)
            f.write(content)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

if __name__=="__main__":
    try:
        main()
        print("OK")
    except (ValueError,KeyError,OSError):
        print("Configuración rechazada",file=sys.stderr)
        sys.exit(1)
