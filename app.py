"""MiVPN web UI. HTTPS on private networks; localhost fallback for tests."""
import asyncio
import base64
import csv
import hashlib
import hmac
import io
import os
import json
import secrets
import time
from pathlib import Path

from nicegui import app, ui, run
import qrcode
import backend as b
import remote
import web_access

CONFIG = json.loads(Path(os.environ.get("MIVPN_WEB_CONFIG", "/etc/mivpn/web.json")).read_text())
DEFAULTS_FILE = Path("/etc/mivpn/defaults.json")
DEFAULTS = json.loads(DEFAULTS_FILE.read_text()) if DEFAULTS_FILE.exists() else {}
ACCESS = web_access.load(os.environ.get("MIVPN_ACCESS_CONFIG", "/etc/mivpn/web-access.json"))
if ACCESS:
    app.add_middleware(web_access.NetworkGuard, networks=ACCESS["networks"])
SESSION_EPOCH = secrets.token_hex(16)
attempts = []
task = None
remote_task = None
ping_task = None

def authenticated():
    return (app.storage.user.get("epoch") == SESSION_EPOCH
            and app.storage.user.get("expires", 0) > time.time())

def guard():
    if not authenticated():
        ui.navigate.to("/login")
        return False
    return True

def password_ok(password):
    if not isinstance(password, str) or len(password) > 1024:
        return False
    value = hashlib.scrypt(password.encode(), salt=bytes.fromhex(CONFIG["salt"]), n=16384, r=8, p=1)
    return hmac.compare_digest(value.hex(), CONFIG["hash"])

@app.on_startup
async def startup():
    global task, remote_task, ping_task
    b.init()
    task = asyncio.create_task(b.monitor.loop())
    remote_task = asyncio.create_task(remote.poll_status())
    ping_task = asyncio.create_task(b.reachability.loop())

@app.on_shutdown
async def shutdown():
    for worker in (task, remote_task, ping_task):
        if worker:
            worker.cancel()
    for worker in (task, remote_task, ping_task):
        if worker:
            try:
                await worker
            except asyncio.CancelledError:
                pass

@ui.page("/login")
def login():
    ui.dark_mode().enable()
    if authenticated():
        ui.navigate.to("/")
        return
    with ui.column().classes("w-full items-center q-mt-xl"):
        with ui.card().classes("w-full max-w-sm p-8"):
            ui.label("MiVPN").classes("text-3xl font-bold")
            ui.label("Administración privada de WireGuard").classes("text-grey-5")
            password = ui.input("Contraseña", password=True, password_toggle_button=True).classes("w-full")
            async def submit():
                now = time.time()
                attempts[:] = [x for x in attempts if now - x < 60]
                if len(attempts) >= 5:
                    ui.notify("Demasiados intentos. Prueba en un minuto.", type="negative")
                    return
                attempts.append(now)
                if await run.io_bound(password_ok, password.value):
                    app.storage.user.clear()
                    app.storage.user.update(epoch=SESSION_EPOCH, expires=now + 8*3600)
                    ui.navigate.to("/")
                else:
                    password.value = ""
                    ui.notify("Contraseña incorrecta", type="negative")
            password.on("keydown.enter", submit)
            ui.button("Acceder", on_click=submit).classes("w-full")

def layout(title):
    if not guard():
        return False
    ui.dark_mode().enable()
    ui.colors(primary="#5684e8")
    with ui.header().classes("items-center justify-between bg-slate-900 gap-2 flex-nowrap"):
        with ui.row().classes("items-center gap-2 flex-nowrap min-w-0"):
            ui.button(icon="menu", on_click=lambda: drawer.toggle()).props(
                'flat round aria-label="Menú de navegación"').classes("shrink-0")
            ui.label("MiVPN / " + title).classes("text-base sm:text-xl font-semibold truncate")
        def logout():
            app.storage.user.clear()
            ui.navigate.to("/login")
        ui.button("Salir", icon="logout", on_click=logout).props("flat no-wrap").classes("shrink-0")
    with ui.left_drawer().classes("bg-slate-900 p-3") as drawer:
        ui.label("WIREGUARD MANAGER").classes("text-xs text-grey-5 tracking-widest q-pa-sm")
        def navigate(path):
            def click():
                ui.navigate.to(path)
            return click
        for text, path, icon in [("Dashboard","/","dashboard"),("Clientes","/clients","devices"),
                                  ("Tráfico","/traffic","show_chart"),("Servidor","/server","dns"),
                                  ("Diagnóstico","/diagnostics","health_and_safety")]:
            ui.button(text, icon=icon, on_click=navigate(path)).props("flat align=left").classes("w-full")
    ui.label(title).classes("text-2xl font-bold")
    return True

def size(v):
    for unit in ("B","KB","MB","GB","TB"):
        if v < 1000 or unit == "TB":
            return f"{v:.1f} {unit}"
        v /= 1000

def speed(v):
    return f"{v/1e6:.2f} Mbps"

def client_state(r, destinations):
    key=r["key"]
    managed=key in destinations and r["managed"]
    ping,failure_age=b.reachability.evidence(key)
    return remote.row_status(r,managed,remote.cached(key) if managed else None,
                             key in remote.BUSY,rx_age=b.monitor.rx_age(key),
                             ping=ping,failure_age=failure_age)

def date(t):
    return time.strftime("%d/%m %H:%M:%S", time.localtime(t)) if t else "—"

def chart_options(x, rx, tx, label):
    return {"tooltip":{"trigger":"axis"}, "legend":{"data":["Recibido","Enviado"],"textStyle":{"color":"#9ca3af"}},
            "xAxis":{"type":"category","data":x}, "yAxis":{"type":"value","name":label},
            "grid":{"left":65,"right":25,"bottom":45},
            "series":[{"name":"Recibido","type":"line","data":rx,"showSymbol":False,"smooth":False},
                      {"name":"Enviado","type":"line","data":tx,"showSymbol":False,"smooth":False}]}

@ui.page("/")
def dashboard():
    if not layout("Dashboard"):
        return
    with ui.row().classes("w-full gap-3 flex-wrap"):
        labels = []
        for label in ("Servidor", "Clientes", "Actividad reciente", "Recepción NUC", "Envío NUC"):
            with ui.card().classes("min-w-36 flex-1"):
                ui.label(label).classes("text-grey-5")
                labels.append(ui.label("—").classes("text-2xl font-bold"))
    notice = ui.label().classes("text-amber-400")
    with ui.card().classes("w-full"):
        ui.label("Tráfico en directo · últimos 5 minutos").classes("font-semibold")
        chart = ui.echart(chart_options([], [], [], "Mbps")).classes("w-full h-72")
    columns = [{"name":k,"label":v,"field":k,"align":"left"} for k,v in
               [("name","Cliente"),("ip","IP / rutas"),("status","Estado"),("rx","Recibido"),("tx","Enviado")]]
    table = ui.table(columns=columns, rows=[], row_key="key").classes("w-full")
    def update():
        if not authenticated():
            return
        s = b.monitor.snapshot
        rows = s.get("clients", [])
        destinations=remote.targets()
        states={r["key"]:client_state(r,destinations)["state"] for r in rows}
        values = ["Operativo" if s.get("up") else "No disponible", str(len(rows)),
                  str(sum(value=="Conectado" for value in states.values())),
                  speed(sum(v[0] for v in b.monitor.rates.values())),
                  speed(sum(v[1] for v in b.monitor.rates.values()))]
        for element, value in zip(labels, values):
            element.set_text(value)
        notice.set_text(s.get("error","") or ("Desajuste entre configuración activa y persistente" if s.get("drift") else ""))
        points = list(b.monitor.series)
        chart.options.update(chart_options([date(v[0]) for v in points],
                              [round(v[1]/1e6,3) for v in points], [round(v[2]/1e6,3) for v in points], "Mbps"))
        chart.update()
        table.rows = [dict(key=r["key"], name=r["name"], ip=r.get("address",r["server_allowed"]),
                           status=states[r["key"]], rx=size(r["rx"]), tx=size(r["tx"])) for r in rows]
        table.update()
    update()
    ui.timer(2, update)

async def mutate(action, **kwargs):
    if not guard():
        return False
    try:
        await run.io_bound(b.rpc, action, **kwargs)
    except Exception as e:
        b.event(action, kwargs.get("key",""), False)
        ui.notify(str(e), type="negative")
        return False
    b.event(action, kwargs.get("key",""), True)
    ui.notify("Operación completada", type="positive")
    return True

def ssh_fields(previous=None):
    previous=previous or ("","",22,"")
    host=ui.input("Host SSH (IP local)",value=previous[0]).classes("w-full")
    user=ui.input("Usuario SSH",value=previous[1]).classes("w-full")
    port=ui.number("Puerto SSH",value=previous[2],min=1,max=65535).classes("w-full")
    found=ui.label("Consulta la huella antes de enviar credenciales.").classes("text-sm break-all")
    pin=ui.input("Huella SHA256 verificada",value=previous[3]).classes("w-full")
    ui.label("En el cliente: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub").classes("text-xs text-grey-5 break-all")
    password=ui.input("Contraseña SSH (vacía si ya está preparado)",password=True,password_toggle_button=True).classes("w-full")
    sudo_password=ui.input("Contraseña sudo (si es distinta)",password=True,password_toggle_button=True).classes("w-full")
    ui.label("La contraseña se usa una sola vez; la instalación requiere permiso sudo en Ubuntu/Debian.").classes("text-sm text-grey-5")
    def values():
        return (host.value.strip(),user.value.strip(),int(port.value),pin.value.strip())
    def secrets_once():
        a,c=password.value or "",sudo_password.value or ""
        password.set_value("")
        sudo_password.set_value("")
        return a,c
    async def probe():
        if not guard():
            return
        try:
            h,u,p,_=values()
            result=await run.io_bound(remote.probe,h,u,p)
            found.set_text(result)
        except Exception:
            ui.notify("No se pudo consultar la clave SSH del equipo",type="negative")
    async def check():
        if not guard():
            return
        try:
            h,u,p,f=values()
            if password.value:
                await run.io_bound(remote.verify_password,h,u,p,f,password.value)
            else:
                def test():
                    with remote.session(h,u,p,f):
                        pass
                await run.io_bound(test)
            ui.notify("Identidad y autenticación SSH verificadas",type="positive")
        except Exception as e:
            ui.notify(str(e),type="negative")
    with ui.row().classes("w-full"):
        ui.button("Consultar huella",on_click=probe).props("outline")
        ui.button("Comprobar conexión",on_click=check).props("outline")
    return values,secrets_once

def editor(row=None):
    if not guard():
        return
    row = row or {}
    s = b.monitor.snapshot
    editing = bool(row)
    endpoint_default = DEFAULTS.get("endpoint", "")
    if not editing:
        endpoints = {r.get("client_endpoint") for r in s.get("clients",[]) if r.get("client_endpoint")}
        if not endpoint_default and len(endpoints) == 1:
            endpoint_default = next(iter(endpoints))
    with ui.dialog() as dialog, ui.card().classes("w-full max-w-xl"):
        ui.label("Editar cliente" if editing else "Nuevo cliente").classes("text-xl font-bold")
        name = ui.input("Nombre", value=row.get("name","")).classes("w-full")
        with ui.expansion("Servidor · dirección VPN y opciones avanzadas", value=False).classes("w-full"):
            address = ui.input("IPv4 VPN (vacía = automática)", value=row.get("address","")).classes("w-full")
            ui.label("AllowedIPs en servidor: IP VPN /32.").classes("text-grey-5")
            sk = ui.number("Keepalive servidor (s)", value=row.get("server_keepalive",0), min=0, max=65535).classes("w-full")
            if editing:
                ui.label("Clave pública: " + row["key"]).classes("text-xs break-all")
        with ui.expansion("Dispositivo cliente", value=True).classes("w-full"):
            endpoint = ui.input("Endpoint público host:puerto", value=row.get("client_endpoint",endpoint_default)).classes("w-full")
            routes = ui.input("AllowedIPs / rutas (separadas por comas)", value=row.get("routes","0.0.0.0/0")).classes("w-full")
            with ui.row():
                ui.button("Túnel completo IPv4", on_click=lambda: routes.set_value("0.0.0.0/0")).props("flat")
                ui.button("Solo VPN", on_click=lambda: routes.set_value(s.get("address","10.0.0.1/24") and vpn_route(s.get("address","")))).props("flat")
            dns = ui.input("DNS (direcciones IP)", value=row.get("dns","1.1.1.1")).classes("w-full")
            keepalive = ui.number("Keepalive cliente (s)", value=row.get("keepalive",25), min=0,max=65535).classes("w-full")
            mtu = ui.number("MTU (0 = automática)", value=row.get("mtu",0), min=0,max=9000).classes("w-full")
        ui.label("Los cambios del dispositivo requieren actualizar su perfil.").classes("text-amber-400 text-sm")
        method=None
        if not editing:
            method=ui.radio({"manual":"Descargar .conf / QR","ssh":"Configurar mediante SSH"},value="manual").props("inline")
            with ui.column().classes("w-full") as remote_panel:
                remote_values, remote_passwords=ssh_fields()
                activate=ui.checkbox("Activar conexión (con reversión automática)",value=False)
                boot=ui.checkbox("Conectar automáticamente al arrancar",value=False)
                boot.bind_enabled_from(activate,"value")
            remote_panel.bind_visibility_from(method,"value",backward=lambda v:v=="ssh")
        async def submit():
            if not guard():
                return
            save.disable()
            try:
                args = dict(name=name.value,address=address.value,endpoint=endpoint.value,
                            routes=routes.value,dns=dns.value,keepalive=int(keepalive.value),
                            mtu=int(mtu.value or 0),server_keepalive=int(sk.value))
                if editing:
                    args["key"] = row["key"]
                if not editing and method.value=="ssh":
                    dest=remote_values()
                    password,sudo_password=remote_passwords()
                    try:
                        result=await run.io_bound(remote.create_and_setup,args,*dest,password,sudo_password,activate.value,activate.value and boot.value)
                        b.event("create_ssh",result["key"],not bool(result.get("warning")))
                        ui.notify(result.get("warning","Cliente creado y desplegado"),type="warning" if result.get("warning") else "positive",timeout=12000)
                        dialog.close()
                        ui.navigate.to("/clients")
                    except Exception as e:
                        ui.notify(str(e),type="negative")
                elif await mutate("edit" if editing else "create", **args):
                    dialog.close()
                    ui.navigate.to("/clients")
            except (ValueError,TypeError):
                ui.notify("Revisa los valores numéricos",type="negative")
            finally:
                save.enable()
        with ui.row().classes("w-full justify-end"):
            ui.button("Cancelar", on_click=dialog.close).props("flat")
            save = ui.button("Guardar" if editing else "Crear", on_click=submit)
    dialog.open()

def vpn_route(value):
    import ipaddress
    try:
        return str(ipaddress.ip_interface(value.split(",")[0].strip()).network)
    except ValueError:
        return ""

@ui.page("/clients")
def clients():
    if not layout("Clientes"):
        return
    with ui.row().classes("w-full items-center"):
        ui.button("Nuevo cliente", icon="add", on_click=lambda: editor())
        ui.space()
        ui.label("Actualización automática").classes("text-xs text-grey-5")
    # Dialogs must be siblings, not children of the settings dialog that closes.
    dialog_host = ui.column().classes("w-full gap-0")
    warning = ui.label().classes("text-amber-400")
    cols = [{"name":k,"label":v,"field":k,"align":"left","sortable":True} for k,v in
            [("name","Nombre"),("address","IP / rutas"),("state","Estado"),("handshake_text","Último handshake"),
             ("received","Recibido"),("sent","Enviado"),("action","")]]
    cols[-1]["sortable"]=False
    search = ui.input("Buscar cliente").classes("w-full")
    table = ui.table(columns=cols, rows=[], row_key="key", pagination=15).classes("w-full")
    table.add_slot("body-cell-state", """
      <q-td :props="props">
        <div class="row items-center no-wrap q-gutter-sm">
          <q-icon name="circle" size="10px" :color="props.row.state_color" />
          <span>{{ props.row.state }}</span>
          <q-icon v-if="props.row.ssh_via" name="terminal" color="grey-5" size="14px">
            <q-tooltip>Control SSH por {{ props.row.ssh_via }}</q-tooltip>
          </q-icon>
        </div>
      </q-td>
    """)
    table.add_slot("body-cell-action", """
      <q-td :props="props">
        <div class="row items-center no-wrap justify-end q-gutter-sm">
          <q-btn v-if="props.row.action" dense no-caps outline
            :color="props.row.action === 'start' ? 'positive' : 'primary'"
            :label="props.row.action === 'start' ? 'Conectar' : 'Desconectar'"
            :loading="props.row.busy" :disable="props.row.busy"
            @click.stop="$parent.$emit('client_action', {key: props.row.key, action: props.row.action})" />
          <q-btn v-else-if="props.row.busy" dense flat loading disable />
          <q-btn v-else-if="props.row.remote" dense flat no-caps label="Comprobar"
            @click.stop="$parent.$emit('client_action', {key: props.row.key, action: 'status'})" />
          <q-btn v-else-if="props.row.managed" dense outline no-caps label="Configurar SSH"
            @click.stop="$parent.$emit('client_action', {key: props.row.key, action: 'deploy'})" />
          <q-btn v-if="props.row.managed" dense flat round icon="settings" aria-label="Configuración"
            @click.stop="$parent.$emit('client_action', {key: props.row.key, action: 'settings'})">
            <q-tooltip>Configuración</q-tooltip>
          </q-btn>
        </div>
      </q-td>
    """)
    table.bind_filter_from(search,"value")
    def selected(key):
        return next((r for r in b.monitor.snapshot.get("clients",[]) if r["key"]==key),None)
    def edit(key):
        if not guard():
            return
        r = selected(key)
        if r and r.get("editable"):
            editor(r)
        elif r:
            ui.notify("Cliente no gestionado o configuración avanzada; se conserva sin editar",type="warning")
    async def export(key,qr=False):
        if not guard():
            return
        r = selected(key)
        if not r or not r["managed"]:
            return
        try:
            result = await run.io_bound(b.rpc,"export",key=r["key"])
            if not guard():
                return
            if not qr:
                ui.download.content(result["config"], result["id"]+".conf")
                return
            buf = io.BytesIO()
            code = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,
                                 box_size=10,border=4)
            code.add_data(result["config"])
            code.make(fit=True)
            code.make_image(fill_color="black",back_color="white").save(buf,format="PNG")
            source="data:image/png;base64,"+base64.b64encode(buf.getvalue()).decode("ascii")
            with dialog_host:
                with ui.dialog() as d, ui.card().classes("w-full max-w-xl items-center"):
                    ui.label("QR WireGuard · "+r["name"]).classes("text-xl font-bold")
                    ui.label("Escanea desde la aplicación WireGuard.").classes("text-sm")
                    ui.label("Contiene la clave privada. No compartir.").classes("text-amber-400")
                    ui.image(source).props("fit=contain").classes("w-full max-w-[480px] bg-white mivpn-wireguard-qr").style("image-rendering: pixelated")
                    ui.button("Cerrar",on_click=d.close)
                d.open()
        except Exception as e:
            ui.notify(str(e),type="negative")
    def confirm(key,action):
        if not guard():
            return
        r = selected(key)
        if not r or not r["managed"]:
            return
        with ui.dialog() as d, ui.card():
            ui.label({"enable":"Habilitar acceso","disable":"Revocar temporalmente","remove":"Eliminar cliente"}[action] + ": " + r["name"]).classes("text-lg")
            ui.label("La operación modifica el acceso VPN. Verifica que no dependes de este túnel.")
            async def yes():
                button.disable()
                if await mutate(action,key=r["key"]):
                    d.close()
                    ui.navigate.to("/clients")
                else:
                    button.enable()
            with ui.row():
                ui.button("Cancelar",on_click=d.close).props("flat")
                button=ui.button("Confirmar",on_click=yes).props("color=negative" if action=="remove" else "")
        d.open()
    def deploy_dialog(key):
        if not guard():
            return
        r=selected(key)
        if not r or not r["managed"]:
            return
        with ui.dialog() as d, ui.card().classes("w-full max-w-xl"):
            ui.label("Configurar mediante SSH · "+r["name"]).classes("text-xl")
            ui.label("Instala WireGuard y prepara el equipo si proporcionas su contraseña. No se activa el túnel todavía.").classes("text-grey-5")
            values,passwords=ssh_fields(remote.target(r["key"]))
            async def submit():
                if not guard():
                    return
                button.disable()
                try:
                    dest=values()
                    password,sudo_password=passwords()
                    result=await run.io_bound(remote.setup,r["key"],*dest,password,sudo_password)
                    remote.remember(key,result)
                    b.event("deploy",r["key"],True)
                    ui.notify("Perfil instalado. Usa Conectar para activarlo.",type="positive")
                    d.close()
                except Exception as e:
                    b.event("deploy",r["key"],False)
                    ui.notify(str(e),type="negative")
                finally:
                    button.enable()
            with ui.row():
                ui.button("Cancelar",on_click=d.close).props("flat")
                button=ui.button("Instalar configuración",on_click=submit)
        d.open()
    def settings(key):
        if not guard():
            return
        r=selected(key)
        if not r or not r["managed"]:
            return
        dest=remote.target(key)
        delivery=b.deployed().get(key)
        with ui.dialog() as d, ui.card().classes("w-full max-w-lg gap-3"):
            with ui.row().classes("w-full items-center justify-between"):
                with ui.column().classes("gap-0"):
                    ui.label(r["name"]).classes("text-xl font-bold")
                    ui.label(r.get("address",r["server_allowed"])).classes("text-grey-5")
                ui.button(icon="close",on_click=d.close).props("flat round dense aria-label=Cerrar")
            def launch(fn):
                # A zero-argument callback: NiceGUI must not inject a click event
                # into a default parameter that holds our function.
                def click():
                    if guard():
                        d.close()
                        with dialog_host:
                            fn()
                return click

            edit_button=ui.button("Editar perfil",icon="edit",on_click=launch(lambda:edit(key))).props("flat no-caps align=left").classes("w-full")
            if not r.get("editable"):
                edit_button.disable()
            ui.separator()
            ui.label("Dispositivo").classes("font-semibold")
            profile_pending=bool(delivery and delivery[0]!=r.get("config_hash"))
            ui.label("Perfil pendiente de actualizar" if profile_pending
                     else "Perfil entregado por SSH" if delivery else "Perfil local / sin verificar").classes("text-sm text-grey-5")
            if dest:
                ui.label(f"{dest[1]}@{dest[0]}:{dest[2]}").classes("text-xs text-grey-5")
                info=ui.label("Consultando estado remoto…").classes("text-sm break-all")
                controls=[]
                current=remote.cached(key)
                boot=None
                boot_state=None
                def display(result):
                    nonlocal boot_state
                    if not result:
                        boot_state=None
                        info.set_text("SSH no disponible. El estado de la VPN se muestra en la tabla.")
                        boot.disable()
                        return
                    info.set_text(("Túnel activo" if result["active"] else "Túnel detenido")
                                  +" · SSH "+result.get("via","LAN")
                                  +" · "+result.get("ssh_host",dest[0]))
                    boot_state=bool(result["enabled"])
                    boot.set_text("Desactivar arranque automático" if boot_state else "Activar arranque automático")
                    boot.enable()
                async def perform(action,**kwargs):
                    if not guard() or key in remote.BUSY:
                        ui.notify("Hay una operación en curso",type="warning")
                        return
                    remote.BUSY.add(key)
                    for control in controls:
                        control.disable()
                    boot.disable()
                    info.set_text("Ejecutando operación SSH…")
                    result=None
                    try:
                        result=await run.io_bound(remote.operate,key,action,**kwargs)
                        remote.remember(key,result)
                        display(result)
                        b.event("remote_"+action,key,True)
                        if action=="update":
                            ui.notify("Configuración instalada",type="positive")
                            d.close()
                        elif action=="boot":
                            ui.notify("Arranque automático actualizado",type="positive")
                    except Exception as exc:
                        remote.remember(key,None)
                        info.set_text(str(exc))
                        b.event("remote_"+action,key,False)
                        ui.notify("No se pudo completar la operación SSH",type="negative")
                    finally:
                        remote.BUSY.discard(key)
                        for control in controls:
                            control.enable()
                        if result is None:
                            boot.disable()
                async def check():
                    await perform("status")
                async def apply_boot():
                    if boot_state is None:
                        return
                    await perform("boot",enabled=not boot_state)
                async def update_profile():
                    await perform("update")
                with ui.row().classes("w-full items-center flex-wrap"):
                    boot=ui.button("Arranque automático",on_click=apply_boot).props("outline no-caps")
                    boot.disable()
                    controls.append(ui.button("Comprobar SSH",icon="refresh",on_click=check).props("flat no-caps"))
                if profile_pending:
                    ui.label("Detén el túnel antes de instalar el perfil actualizado.").classes("text-xs text-amber-400")
                    controls.append(ui.button("Actualizar perfil en dispositivo",on_click=update_profile).props("outline no-caps"))
                ui.button("Reconfigurar SSH",icon="terminal",on_click=launch(lambda:deploy_dialog(key))).props("flat no-caps align=left").classes("w-full")
                if current is not None:
                    display(current)
                else:
                    ui.timer(0.1,check,once=True)
            else:
                ui.button("Configurar SSH",icon="terminal",on_click=launch(lambda:deploy_dialog(key))).props("outline no-caps").classes("w-full")
            with ui.expansion("Exportar configuración",icon="download").classes("w-full"):
                async def download_profile():
                    await export(key)
                async def qr_profile():
                    d.close()
                    await export(key,True)
                ui.button("Descargar .conf",icon="download",on_click=download_profile).props("flat no-caps align=left").classes("w-full")
                ui.button("Mostrar QR",icon="qr_code",on_click=qr_profile).props("flat no-caps align=left").classes("w-full")
            with ui.expansion("Acceso y eliminación",icon="security").classes("w-full"):
                action="disable" if r["enabled"] else "enable"
                ui.label("Revocar el acceso impide que este dispositivo se conecte, aunque WireGuard siga activo.").classes("text-xs text-grey-5")
                ui.button("Revocar acceso VPN" if r["enabled"] else "Habilitar acceso VPN",icon="vpn_key",
                          on_click=launch(lambda:confirm(key,action))).props("flat no-caps align=left").classes("w-full")
                ui.button("Eliminar cliente",icon="delete",on_click=launch(lambda:confirm(key,"remove"))).props("flat no-caps align=left color=negative").classes("w-full")
        d.open()
    async def action_event(e):
        if not guard() or not isinstance(e.args,dict):
            return
        key,action=e.args.get("key"),e.args.get("action")
        r=selected(key)
        if not r or not r["managed"]:
            return
        if action=="settings":
            with dialog_host:
                settings(key)
            return
        if action=="deploy":
            with dialog_host:
                deploy_dialog(key)
            return
        if action not in ("start","stop","status") or key in remote.BUSY or not remote.target(key):
            return
        if action=="start" and not r["enabled"]:
            ui.notify("Habilita primero el acceso VPN",type="warning")
            return
        remote.BUSY.add(key)
        update()
        try:
            if action!="status":
                # Never toggle blindly from an outdated cached state.
                actual=await run.io_bound(remote.operate,key,"status")
                if actual["active"]==(action=="start"):
                    result=actual
                else:
                    result=await run.io_bound(remote.operate,key,action)
            else:
                result=await run.io_bound(remote.operate,key,"status")
            remote.remember(key,result)
            if action!="status":
                b.event("remote_"+action,key,True)
            if result.get("pending"):
                ui.notify("Desconexión programada por VPN; pendiente de verificar",type="warning")
            else:
                ui.notify(("Túnel activo" if result["active"] else "Túnel detenido")+" · SSH "+result.get("via","LAN"),type="positive")
        except Exception as exc:
            remote.remember(key,None)
            b.event("remote_"+action,key,False)
            ui.notify(str(exc),type="negative",timeout=8000)
        finally:
            remote.BUSY.discard(key)
            update()
    table.on("client_action",action_event)
    def update():
        if not authenticated():
            return
        s=b.monitor.snapshot
        warning.set_text(s.get("error","") or ("Configuración desincronizada: operaciones de red bloqueadas." if s.get("drift") else ""))
        destinations=remote.targets()
        rows=[]
        for r in s.get("clients",[]):
            key=r["key"]
            is_remote=key in destinations and r["managed"]
            state=client_state(r,destinations)
            rows.append(dict(key=key,name=r["name"],address=r.get("address",r["server_allowed"]),
                             handshake_text=date(r["handshake"]),received=size(r["rx"]),sent=size(r["tx"]),
                             remote=is_remote,managed=r["managed"],
                             ssh_via=(remote.cached(key) or {}).get("via",""),**state))
        table.rows=rows
        table.update()
    update()
    ui.timer(2,update)

@ui.page("/traffic")
def traffic():
    if not layout("Tráfico"):
        return
    choices={r["key"]:r["name"] for r in b.monitor.snapshot.get("clients",[])}
    choices={"all":"Todos",**choices}
    with ui.row().classes("w-full"):
        period=ui.select({1:"1 hora",24:"24 horas",168:"7 días",720:"30 días"},value=24,label="Periodo").classes("w-40")
        peer=ui.select(choices,value="all",label="Cliente").classes("w-64")
    total=ui.label()
    chart=ui.echart(chart_options([],[],[],"MB / intervalo")).classes("w-full h-96")
    def query():
        return b.history(int(period.value),None if peer.value=="all" else peer.value)
    def refresh():
        if not authenticated():
            return
        rows=query()
        total.set_text("Recibido: "+size(sum(r[1] for r in rows))+" · Enviado: "+size(sum(r[2] for r in rows)))
        chart.options.update(chart_options([date(r[0]) for r in rows],[round(r[1]/1e6,3) for r in rows],
                                          [round(r[2]/1e6,3) for r in rows],"MB / intervalo"))
        chart.update()
    def export():
        if not guard():
            return
        out=io.StringIO()
        w=csv.writer(out)
        w.writerow(["unix_timestamp","rx_bytes","tx_bytes"])
        w.writerows(query())
        ui.download.content(out.getvalue(),"traffic.csv")
    period.on_value_change(refresh)
    peer.on_value_change(refresh)
    ui.button("Exportar CSV",icon="download",on_click=export)
    refresh()
    ui.timer(10,refresh)

@ui.page("/server")
def server():
    if not layout("Servidor"):
        return
    s=b.monitor.snapshot
    with ui.card().classes("w-full"):
        for label,k in (("Dirección VPN","address"),("Puerto UDP","port"),("Clave pública","public"),("SaveConfig","saveconfig")):
            ui.label(label).classes("text-grey-5")
            ui.label(str(s.get(k,"—"))).classes("break-all")
        ui.label("Interfaz wg0 · configuración de infraestructura en solo lectura en esta versión.")
        ui.label("Los endpoints públicos se configuran al editar cada cliente.")
    ui.button("Actualizar",on_click=lambda: ui.navigate.to("/server"))

@ui.page("/diagnostics")
def diagnostics():
    if not layout("Diagnóstico"):
        return
    s=b.monitor.snapshot
    ui.label("WireGuard: "+("Operativo" if s.get("up") else "No disponible"))
    ui.label("Persistencia: "+("Revisar desajuste" if s.get("drift") else "Peers coherentes"))
    ui.label(s.get("error",""))
    ui.label("Registro administrativo").classes("text-lg")
    ui.table(columns=[{"name":k,"label":k,"field":k,"align":"left"} for k in ("Fecha","Acción","Peer","Resultado")],
             rows=[{"Fecha":date(t),"Acción":a,"Peer":p[:12],"Resultado":"OK" if ok else "Error"} for t,a,p,ok in b.events()],
             pagination=15).classes("w-full")
    ui.button("Actualizar",on_click=lambda: ui.navigate.to("/diagnostics"))

tls = {"ssl_certfile":os.environ.get("MIVPN_TLS_CERT","/etc/mivpn/web.crt"),
       "ssl_keyfile":os.environ.get("MIVPN_TLS_KEY","/etc/mivpn/web.key")} if ACCESS else {}
if __name__ in {"__main__", "__mp_main__"}:
    ui.run(host="0.0.0.0" if ACCESS else "127.0.0.1",port=8081,storage_secret=CONFIG["secret"],title="MiVPN",
           show=False,reload=False,fastapi_docs=False,proxy_headers=False,**tls)
