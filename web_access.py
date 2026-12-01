"""Restrict the web application to loopback and explicitly configured IPv4 networks."""
import ipaddress
import json
from pathlib import Path

def allowed(host, networks):
    try:
        addr=ipaddress.ip_address(host)
        return addr.version==4 and (addr.is_loopback or any(addr in n for n in networks))
    except (ValueError,TypeError):
        return False

class NetworkGuard:
    def __init__(self, app, networks):
        self.app=app
        self.networks=tuple(ipaddress.IPv4Network(n) for n in networks)

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http","websocket"):
            peer=scope.get("client")
            if not peer or not allowed(peer[0],self.networks):
                if scope["type"]=="websocket":
                    await send({"type":"websocket.close","code":1008})
                else:
                    await send({"type":"http.response.start","status":403,"headers":[(b"content-type",b"text/plain")]})
                    await send({"type":"http.response.body","body":b"MiVPN: private networks only"})
                return
        await self.app(scope,receive,send)

def load(path):
    if not Path(path).exists():
        return {}
    return json.loads(Path(path).read_text())
