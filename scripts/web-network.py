#!/usr/bin/python3 -I
"""Root-only LAN/VPN access setup; manage only MiVPN's TCP 8081 chain."""
import grp
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

DIR=Path("/etc/mivpn")
ACCESS=DIR/"web-access.json"
CERT=DIR/"web.crt"
KEY=DIR/"web.key"
CHAIN="MIVPN_WEB"
PORT="8081"

def run(*args,stdin=None,check=True):
    return subprocess.run(args,input=stdin,text=True,capture_output=True,check=check,
                          timeout=30,env={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"})

def iface(value):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}",value):
        raise ValueError("Interfaz no válida")
    return value

def addresses(dev):
    rows=json.loads(run("ip","-j","-4","addr","show","dev",dev).stdout)
    return [ipaddress.IPv4Interface(f'{a["local"]}/{a["prefixlen"]}')
            for row in rows for a in row.get("addr_info",[]) if a.get("scope")=="global"]

def discover():
    routes=json.loads(run("ip","-j","-4","route","show","default").stdout)
    uplink=iface(min(routes,key=lambda r:r.get("metric",0))["dev"])
    if uplink in ("lo","wg0"):
        raise ValueError("No se encontró la interfaz LAN")
    lan=addresses(uplink)[0]
    private_lans=tuple(ipaddress.IPv4Network(n) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16"))
    if not any(lan.network.subnet_of(n) for n in private_lans):
        raise ValueError("La interfaz LAN debe utilizar una subred privada RFC1918")
    try:
        vpn=addresses("wg0")[0]
    except (subprocess.CalledProcessError,IndexError):
        # The LAN panel must still start if WireGuard is stopped.
        text=Path("/etc/wireguard/wg0.conf").read_text()
        matches=re.findall(r"(?mi)^\s*Address\s*=\s*([^#\n]+)",text)
        vpn=next(ipaddress.IPv4Interface(value.strip()) for entry in matches
                 for value in entry.split(",") if ":" not in value)
    if lan.network.overlaps(vpn.network):
        raise ValueError("La LAN y la VPN se solapan")
    return {"lan":str(lan),"lan_interface":uplink,"vpn":str(vpn),
            "networks":[str(lan.network),str(vpn.network)]}

def write(path,content,mode):
    fd,tmp=tempfile.mkstemp(dir=DIR)
    try:
        with os.fdopen(fd,"w") as f:
            f.write(content)
        os.chown(tmp,0,grp.getgrnam("mivpn").gr_gid)
        os.chmod(tmp,mode)
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def certificate(config):
    ips=["127.0.0.1",str(ipaddress.IPv4Interface(config["lan"]).ip),
         str(ipaddress.IPv4Interface(config["vpn"]).ip)]
    old=json.loads(ACCESS.read_text()) if ACCESS.exists() else {}
    if (CERT.is_file() and KEY.is_file() and old.get("lan")==config["lan"]
        and old.get("vpn")==config["vpn"]
        and run("openssl","x509","-checkend","2592000","-noout","-in",str(CERT),check=False).returncode==0):
        return
    with tempfile.TemporaryDirectory(dir=DIR) as tmp:
        cert=Path(tmp)/"cert.pem"
        key=Path(tmp)/"key.pem"
        run("openssl","req","-x509","-newkey","rsa:3072","-sha256","-nodes","-days","825",
            "-subj","/CN=MiVPN local",
            "-addext","subjectAltName=DNS:localhost,"+",".join("IP:"+x for x in ips),
            "-keyout",str(key),"-out",str(cert))
        write(KEY,key.read_text(),0o640)
        write(CERT,cert.read_text(),0o640)

def rules(config):
    lan=ipaddress.IPv4Interface(config["lan"])
    vpn=ipaddress.IPv4Interface(config["vpn"])
    dev=iface(config["lan_interface"])
    # The chain is reached only for TCP 8081. The firewall otherwise remains unchanged.
    if run("iptables","-w","5","-t","filter","-S",CHAIN,check=False).returncode:
        run("iptables","-w","5","-N",CHAIN)
    body="\n".join(["*filter","-F "+CHAIN,
        "-A "+CHAIN+" -i lo -s 127.0.0.0/8 -j ACCEPT",
        "-A "+CHAIN+" -i "+dev+" -s "+str(lan.network)+" -d "+str(lan.ip)+"/32 -j ACCEPT",
        "-A "+CHAIN+" -i wg0 -s "+str(vpn.network)+" -d "+str(vpn.ip)+"/32 -j ACCEPT",
        "-A "+CHAIN+" -j DROP","COMMIT",""])
    run("iptables-restore","-w","5","--noflush",stdin=body)
    jump=["-p","tcp","--dport",PORT,"-j",CHAIN]
    # Keep one jump at the front; do not touch unrelated INPUT rules.
    first=run("iptables","-w","5","-S","INPUT").stdout.splitlines()
    expected="-A INPUT -p tcp -m tcp --dport "+PORT+" -j "+CHAIN
    entries=[x for x in first if x.startswith("-A INPUT ")]
    if not entries or entries[0]!=expected:
        run("iptables","-w","5","-I","INPUT","1",*jump)
        entries=[x for x in run("iptables","-w","5","-S","INPUT").stdout.splitlines() if x.startswith("-A INPUT ")]
    # Only delete extra copies of our own exact jump, from bottom to top.
    for index in range(len(entries),1,-1):
        if entries[index-1]==expected:
            run("iptables","-w","5","-D","INPUT",str(index))

def main():
    if os.geteuid()!=0 or len(sys.argv)!=1:
        raise SystemExit("Ejecutar como root sin argumentos")
    os.umask(0o077)
    config=discover()
    certificate(config)
    rules(config)
    write(ACCESS,json.dumps(config,indent=2)+"\n",0o640)
    print("MiVPN HTTPS: https://"+str(ipaddress.IPv4Interface(config["lan"]).ip)+":8081")
    print("MiVPN VPN: https://"+str(ipaddress.IPv4Interface(config["vpn"]).ip)+":8081")

if __name__=="__main__":
    try:
        main()
    except (ValueError,KeyError,IndexError,StopIteration,OSError,subprocess.SubprocessError):
        raise SystemExit("No se pudo preparar el acceso HTTPS privado. Revisar interfaces y firewall.")
