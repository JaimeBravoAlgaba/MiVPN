"""Browser regression: exercise real NiceGUI click handlers with a fake backend."""
from playwright.sync_api import sync_playwright, expect
import io
from PIL import Image
import zxingcpp

with sync_playwright() as pw:
    browser=pw.chromium.launch(headless=True)
    page=browser.new_page(accept_downloads=True)
    page.goto("http://127.0.0.1:8081/login")
    page.locator("input[type=password]").fill("test-password")
    page.get_by_role("button",name="Acceder",exact=True).click()
    page.wait_for_url("http://127.0.0.1:8081/")
    page.wait_for_load_state("networkidle")
    # Narrow screens must always have a way to open and close navigation.
    page.set_viewport_size({"width":390,"height":844})
    page.goto("http://127.0.0.1:8081/")
    menu=page.get_by_role("button",name="Menú de navegación",exact=True)
    clients_link=page.get_by_role("button",name="Clientes",exact=True)
    expect(menu).to_be_in_viewport()
    expect(clients_link).not_to_be_in_viewport()
    menu.click()
    expect(clients_link).to_be_in_viewport()
    menu.click()
    expect(clients_link).not_to_be_in_viewport()
    menu.click()
    expect(clients_link).to_be_in_viewport()
    clients_link.click()
    page.wait_for_url("http://127.0.0.1:8081/clients")
    page.set_viewport_size({"width":1280,"height":900})
    page.reload()
    def settings():
        page.get_by_role("button",name="Configuración",exact=True).click()
        expect(page.get_by_role("button",name="Editar perfil",exact=True)).to_be_visible()
    settings()
    page.get_by_role("button",name="Editar perfil",exact=True).click()
    expect(page.get_by_text("Editar cliente",exact=True)).to_be_visible()
    page.get_by_role("button",name="Cancelar",exact=True).click()
    settings()
    page.get_by_role("button",name="Reconfigurar SSH",exact=True).click()
    expect(page.get_by_text("Configurar mediante SSH · Cliente prueba",exact=True)).to_be_visible()
    page.get_by_role("button",name="Cancelar",exact=True).click()
    settings()
    page.get_by_role("button",name="Comprobar SSH",exact=True).click()
    expect(page.get_by_text("Túnel activo · SSH VPN · 10.0.0.11",exact=True)).to_be_visible()
    page.get_by_role("button",name="Activar arranque automático",exact=True).click()
    expect(page.get_by_role("button",name="Desactivar arranque automático",exact=True)).to_be_visible()
    page.get_by_text("Exportar configuración",exact=True).click()
    with page.expect_download() as downloaded:
        page.get_by_role("button",name="Descargar .conf",exact=True).click()
    assert downloaded.value.suggested_filename=="test.conf"
    expected=downloaded.value.path().read_bytes()
    page.get_by_role("button",name="Mostrar QR",exact=True).click()
    expect(page.get_by_text("Contiene la clave privada. No compartir.",exact=True)).to_be_visible()
    image=page.locator(".mivpn-wireguard-qr")
    expect(image).to_be_visible()
    page.wait_for_function("() => Array.from(document.querySelectorAll('.mivpn-wireguard-qr img')).some(i => i.complete && i.naturalWidth > 0)")
    # Read the actual rendered QR, not the source text or merely its title.
    decoded=zxingcpp.read_barcode(Image.open(io.BytesIO(image.screenshot())))
    assert decoded is not None, "QR not readable"
    assert decoded.bytes==expected, "QR differs from exported profile"
    page.get_by_role("button",name="Cerrar",exact=True).click()
    settings()
    page.get_by_text("Acceso y eliminación",exact=True).click()
    page.get_by_role("button",name="Revocar acceso VPN",exact=True).click()
    expect(page.get_by_text("Revocar temporalmente: Cliente prueba",exact=True)).to_be_visible()
    page.get_by_role("button",name="Cancelar",exact=True).click()
    settings()
    page.get_by_text("Acceso y eliminación",exact=True).click()
    page.get_by_role("button",name="Eliminar cliente",exact=True).click()
    expect(page.get_by_text("Eliminar cliente: Cliente prueba",exact=True)).to_be_visible()
    browser.close()
