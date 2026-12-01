# MiVPN

Panel NiceGUI para WireGuard (Ubuntu/Debian, interfaz wg0).
Instala desde cero o conserva una instalación existente. Versión 0.8, pendiente
de validación en el NUC real. No subas claves, archivos .conf, registros ni backups a GitHub.

## Instalar en el NUC

```bash
mkdir -p ~/Server
cd ~/Server
git clone https://github.com/JaimeBravoAlgaba/MiVPN.git
cd MiVPN
sudo bash scripts/install.sh
```

La instalación crea un usuario de servicio no privilegiado, un helper root limitado,
un entorno virtual en /opt/mivpn y un servicio systemd independiente. Solicita una
contraseña de administrador.

Si no existe /etc/wireguard/wg0.conf, genera una clave nueva, configura wg0 con
10.0.0.1/24 y UDP 51820, detecta la interfaz de la ruta IPv4 por defecto y
habilita WireGuard. No genera clientes automáticamente. Si ya existe wg0.conf,
lo conserva; las instalaciones anteriores ajenas a MiVPN no se modifican.

Reutiliza el NAT y las reglas UFW/iptables existentes que reconoce. Solo añade
las reglas necesarias que falten; no cambia políticas, no vacía el firewall,
no sobrescribe /etc/iptables/rules.v4 ni rules.v6 y no toca File Browser ni SSH.
En una instalación nueva, mivpn-network.service garantiza las reglas aditivas
al arrancar, después del firewall persistente y antes de WireGuard.
No administra reglas nftables nativas ni políticas de firewall complejas; deben
revisarse manualmente. El instalador no configura el router ni resuelve CG-NAT.

Opcionalmente, establece un endpoint predeterminado para los clientes:
`sudo bash scripts/install.sh --endpoint vpn.example.com:51820`.
Si no lo indicas, puedes rellenarlo al crear cada cliente. Para importar una
instalación anterior, añade la ruta de clientes como argumento posicional:
`sudo bash scripts/install.sh "$HOME/Server/clients"`.

Comprueba el estado antes de probar una modificación:

```bash
sudo systemctl status mivpn
sudo journalctl -u mivpn -n 50 --no-pager
sudo wg show
python3 scripts/mivpn list
```

## Acceder al panel

El instalador imprime las dos direcciones HTTPS del NUC:

- LAN: `https://IP_LOCAL_NUC:8081`
- VPN: `https://10.0.0.1:8081`

No necesitas túnel SSH. MiVPN crea un certificado autofirmado con ambas IP,
persistente entre reinicios mientras las direcciones no cambien. Antes de
confiar en él, verifica su huella SHA256 en el NUC:

```bash
sudo openssl x509 -in /etc/mivpn/web.crt -noout -fingerprint -sha256
```

Compara con la huella que muestra el navegador; si coincide, puedes confiar en
ese certificado local. No aceptes certificados distintos sin comprobarlos.
Si quieres utilizar el túnel SSH anterior, usa ahora https://localhost:8081.

El servicio escucha por IPv4. Una cadena dedicada de iptables admite TCP 8081
solo por loopback, desde la subred LAN detectada por su interfaz física y
desde wg0 con origen de la subred VPN. La aplicación comprueba además la IP de
origen y no confía en cabeceras de proxy. No redirijas TCP 8081 en el router.
File Browser mantiene TCP 8080 y sus reglas. Si cambias la IP o la interfaz
LAN, reinicia MiVPN para actualizar las direcciones y el certificado.
Si recargas el firewall, reinicia MiVPN para reinstalar su cadena de acceso.

## Página Clientes

Cada fila incluye un indicador de actividad, una acción Conectar/Desconectar
si se ha verificado el estado por SSH, y un único botón de configuración.
El menú de configuración agrupa edición (incluido nombre), estado SSH y arranque
local, preparación SSH, exportación (.conf/QR) y acceso/eliminación. Solo muestra
Actualizar perfil cuando la configuración entregada difiere de la del servidor.
Conectar y Desconectar están únicamente en la fila; no hay menú de control duplicado.
Verde significa tráfico recibido o handshake en los últimos 60 segundos,
no una sesión permanente. La interfaz y WireGuard se consultan cada 2 s,
el sondeo SSH se inicia aproximadamente cada 5 s con timeout TCP de 3 s
(y límites por fase SSH), y su caché caduca a los 15 s. Si SSH confirma
que el túnel está detenido, el estado cambia inmediatamente en el siguiente
refresco. Sin actividad VPN ni SSH se muestra No disponible, no Desconectado.
Con un túnel activo sin evidencia reciente se muestra Sin respuesta. En clientes
manuales sin keepalive, el silencio puede ser normal; no se presupone desconexión.
Los clientes manuales conservan la opción de configurar SSH y sus indicadores
de handshake. No pueden ser conectados o desconectados remotamente sin SSH.

## Funciones

- Dashboard con estado, handshakes recientes y tráfico RX/TX desde el NUC.
- Inventario de peers activos/persistentes e importación de clientes existentes.
- Crear, renombrar, editar, deshabilitar, habilitar, revocar, descargar .conf y QR.
- Editor de ambos extremos: IPv4 VPN (AllowedIPs del servidor /32), keepalive
  del servidor, endpoint, rutas, DNS, MTU y keepalive del dispositivo.
- Histórico SQLite (10 s durante 7 días, agregado horario), CSV y auditoría.
- Backups privados previos a cambios y rollback ante errores detectados.
- CLI común e instalador local de clientes Linux.

## Administración

```bash
python3 scripts/mivpn list
python3 scripts/mivpn create --name Portatil --endpoint vpn.example.com:51820
python3 scripts/mivpn disable CLAVE_PUBLICA
python3 scripts/mivpn enable CLAVE_PUBLICA
python3 scripts/mivpn export CLAVE_PUBLICA
```

Export imprime JSON con configuración privada; no lo compartas ni lo copies a logs.
Usa la descarga del panel para obtener un archivo .conf. La clave pública identifica
al cliente. Los scripts antiguos quedan intactos, pero no se recomienda volver a
ejecutarlos tras migrar: no usan el bloqueo ni la base de datos de MiVPN.

Importación posterior (solo administradores del sistema):

```bash
sudo /usr/local/sbin/mivpn-admin --import "$HOME/Server/clients"
```

Si hay peers en wg0.conf distintos de los activos, MiVPN bloquea cambios de red.
Inspecciona sudo wg show y la configuración persistente localmente. No fuerces
un reinicio desde una sesión que dependa de la VPN. No se resuelve el desajuste
automáticamente. Los peers sin configuración local se muestran en solo lectura.
Configuraciones con múltiples direcciones, peers o parámetros avanzados no se
editan automáticamente; se conservan.

## Instalar un cliente sin SSH

Para un cliente ya creado: **Clientes → ⚙️ → Exportar configuración → Descargar .conf**.
Transfiere el archivo de forma segura al nuevo equipo y guárdalo como `mivpn.conf`.

### Ubuntu / Debian

```bash
sudo apt update
sudo apt install -y wireguard resolvconf
sudo install -m 600 mivpn.conf /etc/wireguard/mivpn.conf
```

Ejecuta los comandos desde la carpeta que contiene el archivo descargado.
No sobrescribas un perfil existente de otro cliente.

```bash
sudo systemctl start wg-quick@mivpn    # Conectar
sudo systemctl stop wg-quick@mivpn     # Desconectar
sudo wg show mivpn                     # Estado
sudo systemctl enable wg-quick@mivpn  # Arranque automático (opcional)
sudo systemctl disable wg-quick@mivpn # Desactivar arranque automático
```

Alternativamente, usa `sudo bash install_client.sh mivpn.conf` con
[`scripts/install_client.sh`](scripts/install_client.sh) descargado del repositorio.

### Windows / macOS

Instala [WireGuard](https://www.wireguard.com/install/), importa el archivo
`.conf` y activa el túnel.

### Android / iOS

Instala WireGuard e importa el archivo `.conf` o escanea el QR:
**Clientes → ⚙️ → Exportar configuración → Mostrar QR**.

### Desde fuera de la red local

No necesitas SSH ni acceso LAN. El endpoint público del perfil debe ser accesible.
Para descargar el perfil desde fuera, usa otro dispositivo ya conectado a la VPN
(`https://10.0.0.1:8081`) o llévalo contigo previamente.
Un perfil por dispositivo; no compartas los archivos ni los QR (contienen claves privadas).

## Configuración automática por SSH (Linux)

En el dispositivo cliente Ubuntu/Debian solo es necesario tener SSH activo y un
usuario autorizado a usar sudo:

```bash
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
hostname -I
whoami
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

En MiVPN, Nuevo cliente → Configurar mediante SSH. Introduce la IP local,
usuario y puerto. Consulta la huella y compárala con la que muestra el cliente;
copia la huella SHA256 verificada en el campo correspondiente. Solo después
introduce la contraseña SSH y, si difiere, la de sudo.

El asistente instala WireGuard, resolvconf y el helper restringido, autoriza
una clave SSH dedicada con comando forzado (sin shell ni reenvíos), crea el
peer y entrega el perfil. No guarda las contraseñas en disco. Si falla el
despliegue después de crear el peer, conserva el perfil para reintentar mediante
Configurar SSH sin crear otro cliente.

Opcionalmente selecciona Activar conexión y arranque automático. La activación
requiere ruta IPv4 directa de administración, programa un rollback de 90 s
antes de arrancar y confirma mediante una nueva conexión SSH y un handshake
WireGuard. No habilita el arranque hasta confirmar. Si no se confirma,
el servicio nuevo se detiene. Mantén acceso local de recuperación.

Para clientes existentes, selecciona Configurar SSH. Una vez preparados, usa
Control remoto para diagnosticar, conectar, desconectar, activar/desactivar
arranque o actualizar el perfil. Las actualizaciones distintas requieren que
el túnel esté detenido; el helper no sobrescribe perfiles de otra identidad.
La desconexión no deshabilita el arranque automático.

Se necesita que el NUC pueda acceder al SSH del dispositivo. Esta versión
soporta servidores SSH con clave de host Ed25519 y autenticación inicial
por contraseña; no modifica sshd ni abre el puerto 22 en el router.
No soporta MFA SSH ni sudo que requiera un terminal o autenticación adicional.
No se recomienda la activación remota a través de una conexión que dependa
de la VPN. Las claves de gestión se guardan bajo el usuario de servicio mivpn.

## Actualizar

```bash
cd ~/Server/MiVPN
git pull
sudo bash scripts/install.sh
```

Esto reinicia solamente MiVPN y comprueba la red si fue creada por el instalador.
No reinicia un túnel WireGuard activo. Para detener el panel: sudo systemctl stop mivpn.
WireGuard sigue funcionando independientemente.

## Datos y límites

- /var/lib/mivpn/private: registro y backups root-only, hasta 30 snapshots.
- /var/lib/mivpn/web: SQLite y sesiones; permisos exclusivos del usuario mivpn.
- /etc/mivpn/web.json: hash de contraseña y secreto de sesión.
- /etc/wireguard/wg0.conf: fuente persistente de peers.
- No se almacenan contenidos de comunicaciones. El tráfico histórico empieza
  al instalar el gestor; reinicios de contadores pueden causar subestimaciones.
- Edición de red limitada a peers IPv4 /32 en la subred del servidor; no gestiona
  rutas site-to-site ni cambios de infraestructura desde la interfaz web.
  El instalador sí prepara NAT y firewall para la configuración inicial IPv4.
- Deshabilitar conserva las claves y reserva la IP; eliminar revoca el peer y
  borra el registro activo, pero backups y originales importados pueden conservar
  copias privadas. Los backups deben protegerse.
- El asistente SSH permite preparación, entrega, control y diagnóstico de clientes
  Ubuntu/Debian. La actualización de túneles activos, gestión
  avanzada y recuperación automática tras un corte de energía quedan pendientes.
  La protección de activación depende de systemd y no reemplaza el acceso local.
- El bloqueo coordina MiVPN, no procesos externos. No edites wg0.conf ni ejecutes
  wg set simultáneamente. Valida en un entorno de prueba antes del uso real.

## Pruebas

```bash
python3 -m unittest discover -s tests -v
python3 -m compileall -q app.py backend.py mivpn_admin.py
bash -n scripts/install.sh scripts/install_client.sh
```

CI ejecuta pruebas unitarias, no modifica interfaces de red reales.

## Administración SSH por LAN o VPN

El gestor comprueba el SSH por la IP VPN propia del peer (/32) y por la IP LAN registrada, usando la misma huella SSH verificada. El diagnóstico indica la vía utilizada. El sondeo prefiere VPN cuando hay actividad reciente y LAN en otro caso. La activación y su confirmación siguen requiriendo LAN independiente. Para desconectar y configurar el arranque se prefiere LAN; si solo hay VPN, se requiere el helper actualizado: Configurar SSH con contraseña inicial vuelve a instalar el helper sin regenerar las claves ni cambiar el perfil. La desconexión por VPN se programa en systemd y no se marca confirmada si se pierde el único canal SSH. El cliente debe permitir SSH entrante en su interfaz mivpn; si usa UFW, autoriza únicamente el origen VPN del servidor (10.0.0.1) al puerto SSH. No abras SSH en el router.

## Comprobación activa de conectividad VPN

El NUC comprueba por ICMP las IP /32 únicas de clientes habilitados dentro de
la subred de wg0, aproximadamente cada 5 s, en paralelo (máximo 8 sondas),
con timeout de respuesta de 1 s. Si un dispositivo que ya respondió a ping
falla dos veces consecutivas, pasa a Sin respuesta sin esperar los 60 s del
handshake/tráfico antiguo, salvo que haya evidencia de tráfico entrante nuevo.
Un ping satisfactorio restablece Conectado. Si el dispositivo nunca respondió
a ping (p. ej. ICMP bloqueado), se conserva la detección pasiva de 60 s.
Un error local de ping no se interpreta como desconexión. Desconectado solo
se usa cuando SSH confirma el túnel detenido. Los sondeos generan una pequeña
cantidad de tráfico VPN contabilizado. No requiere actualizar los clientes.
