"""Isolated UI fixture: no root, no WireGuard changes, no actual SSH."""
import asyncio
import sys
import time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

import app as manager
import backend as b
import remote
from nicegui import ui

KEY="test-peer"
DEST=("192.168.1.50","tester",22,"SHA256:test")
ROW=dict(key=KEY,name="Cliente prueba",address="10.0.0.11",
         server_allowed="10.0.0.11/32",managed=True,editable=True,
         enabled=True,handshake=int(time.time()),rx=10,tx=20,
         config_hash="same",client_endpoint="vpn.example.com:51820",
         routes="0.0.0.0/0",dns="1.1.1.1",keepalive=25,mtu=0,
         server_keepalive=0)
state=dict(active=True,enabled=False,handshake=ROW["handshake"],via="VPN",ssh_host=ROW["address"])
async def monitor_loop():
    b.monitor.snapshot={"up":True,"clients":[ROW],"address":"10.0.0.1/24"}
    while True:
        await asyncio.sleep(10)
async def poll():
    remote.remember(KEY,state.copy())
    while True:
        await asyncio.sleep(10)
def operate(key,action,**kw):
    assert key==KEY
    if action=="boot":
        state["enabled"]=kw["enabled"]
    return state.copy()
def rpc(action,**kw):
    if action=="export":
        return {"config":("[Interface]\nPrivateKey = "+"A"*43+"=\nAddress = 10.0.0.11/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = "+"B"*43+"=\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n"),"id":"test"}
    raise AssertionError("Unexpected mutation: "+action)
b.monitor.loop=monitor_loop
b.deployed=lambda:{KEY:("same",DEST[0],0)}
b.rpc=rpc
remote.poll_status=poll
async def no_ping():
    # Keep browser regression independent of the host's network.
    while True:
        await asyncio.sleep(10)
b.reachability.loop=no_ping
remote.targets=lambda:{KEY:DEST}
remote.target=lambda key:DEST if key==KEY else None
remote.operate=operate
ui.run(host="127.0.0.1",port=8081,storage_secret=manager.CONFIG["secret"],
       show=False,reload=False,fastapi_docs=False)
