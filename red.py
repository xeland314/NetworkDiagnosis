#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NetworkDiagnosis / red.py - port a Python 3 de Red.ps1.

Inspección de los equipos de red desde Linux o macOS: router, switches, access points, impresoras de red,
cámaras y grabadores, y la conexión a internet. Reporte HTML y JSON (esquema audit-kit/inspeccion@1).

Sin dependencias (solo biblioteca estándar, Python 3.8+): ping, puertos TCP, cabeceras HTTP, RTSP y
SNMP v2c (implementado aquí mismo).
  - Impresoras (SNMP, Printer-MIB): nivel de cada suministro, contador de páginas, errores (atasco, sin papel...).
  - Router, switch, AP: pérdida de paquetes, SNMP con comunidad de fábrica, Telnet/FTP/HTTP sin cifrar,
    tiempo encendido (caídas), puertos con errores.
  - Cámaras y grabadores: RTSP y web responden, desfase de hora.
  - Internet: velocidad de descarga frente a lo contratado, latencia y DNS.
No prueba claves ni hace ataques: solo lee lo que los equipos publican. Úsalo solo en redes que administras.

Uso:
  python3 red.py
  python3 red.py --barrer --contratado-mbps 100
  python3 red.py --objetivos "192.168.1.30:impresora,192.168.1.50:camara,192.168.1.2"
  curl -fsSL https://raw.githubusercontent.com/xeland314/NetworkDiagnosis/main/red.py | python3 - --barrer

Código de salida: 0 todo ok, 1 alertas, 2 críticos.
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import email.utils
import html
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.request

VERSION = "1.0.0"
PUERTOS = [21, 22, 23, 80, 443, 515, 554, 631, 8000, 8080, 8443, 9100, 34567, 37777]


def info(msg, color="36"):
    if sys.stderr.isatty():
        sys.stderr.write("\033[%sm%s\033[0m\n" % (color, msg))
    else:
        sys.stderr.write(msg + "\n")
    sys.stderr.flush()


def new_ind(actividad, indicador, valor, unidad, umbral, estado, accion, detalle):
    return {"actividad": actividad, "indicador": indicador, "valor": valor, "unidad": unidad,
            "umbral": umbral, "estado": estado, "accion": accion, "detalle": detalle}


def get_resumen(lista):
    r = {"ok": 0, "alerta": 0, "critico": 0, "no_verificado": 0, "no_aplica": 0}
    for i in lista:
        r[i["estado"]] = r.get(i["estado"], 0) + 1
    return r


def esc(s):
    return html.escape("" if s is None else str(s), quote=True)


def ejecutar(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return None, ""


# ================================================================ SNMP v2c mínimo (BER)
def ber_len(n):
    if n < 128:
        return bytes([n])
    b = []
    while n > 0:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(b)] + b)


def tlv(tag, value=b""):
    return bytes([tag]) + ber_len(len(value)) + value


def ber_int(v, tag=0x02):
    n = max(1, (v.bit_length() + 8) // 8)
    return tlv(tag, v.to_bytes(n, "big", signed=True))


def ber_oid(oid):
    p = [int(x) for x in oid.strip(".").split(".")]
    out = [40 * p[0] + p[1]]
    for v in p[2:]:
        tmp = [v & 0x7F]
        v >>= 7
        while v > 0:
            tmp.insert(0, (v & 0x7F) | 0x80)
            v >>= 7
        out.extend(tmp)
    return tlv(0x06, bytes(out))


def read_tlv(buf, pos):
    tag = buf[pos]
    pos += 1
    ln = buf[pos]
    pos += 1
    if ln & 0x80:
        nb = ln & 0x7F
        ln = 0
        for _ in range(nb):
            ln = (ln << 8) | buf[pos]
            pos += 1
    return tag, pos, ln, pos + ln


def oid_desde_ber(buf, start, ln):
    p = [buf[start] // 40, buf[start] % 40]
    v = 0
    for i in range(start + 1, start + ln):
        v = (v << 7) | (buf[i] & 0x7F)
        if not buf[i] & 0x80:
            p.append(v)
            v = 0
    return ".".join(str(x) for x in p)


def valor_desde_ber(buf, tag, start, ln):
    if tag == 0x04:
        return bytes(buf[start:start + ln])
    if tag == 0x06:
        return oid_desde_ber(buf, start, ln)
    if tag == 0x40:
        return ".".join(str(b) for b in buf[start:start + 4])
    if tag in (0x02, 0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(buf[start:start + ln], "big", signed=(tag == 0x02)) if ln else 0
    return None   # NULL, noSuchObject, noSuchInstance, endOfMibView


class Snmp:
    def __init__(self, comunidad, puerto):
        self.comunidad = comunidad
        self.puerto = puerto

    def consulta(self, ip, oid, siguiente=False, timeout=1.2):
        """Devuelve (oid, valor, tag) o None si no hay respuesta."""
        vb = tlv(0x30, ber_oid(oid) + tlv(0x05))
        pdu = tlv(0xA1 if siguiente else 0xA0,
                  ber_int(random.randint(0, 2147483646)) + ber_int(0) + ber_int(0) + tlv(0x30, vb))
        msg = tlv(0x30, ber_int(1) + tlv(0x04, self.comunidad.encode("ascii", "replace")) + pdu)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(timeout)
            s.connect((ip, self.puerto))
            s.send(msg)
            r = s.recv(65535)
        except OSError:
            return None
        finally:
            s.close()
        try:
            _, p, _, _ = read_tlv(r, 0)
            p = read_tlv(r, p)[3]                 # version
            p = read_tlv(r, p)[3]                 # community
            _, p, _, _ = read_tlv(r, p)           # PDU
            p = read_tlv(r, p)[3]                 # request-id
            tag, st, ln, p = read_tlv(r, p)       # error-status
            err = valor_desde_ber(r, tag, st, ln)
            p = read_tlv(r, p)[3]                 # error-index
            if err != 0:
                return None
            _, lst, _, _ = read_tlv(r, p)
            _, vst, _, _ = read_tlv(r, lst)
            _, ost, oln, onx = read_tlv(r, vst)
            vtag, vst2, vln, _ = read_tlv(r, onx)
            if vtag >= 0x80:
                return None
            return oid_desde_ber(r, ost, oln), valor_desde_ber(r, vtag, vst2, vln), vtag
        except (IndexError, ValueError):
            return None

    def valor(self, ip, oid):
        r = self.consulta(ip, oid)
        return r[1] if r else None

    def walk(self, ip, raiz, maximo=200):
        res = {}
        oid = raiz
        for _ in range(maximo):
            r = self.consulta(ip, oid, siguiente=True)
            if not r or not r[0].startswith(raiz + "."):
                break
            res[r[0]] = r[1]
            oid = r[0]
        return res


def a_texto(v):
    if isinstance(v, (bytes, bytearray)):
        return re.sub(r"[\x00-\x1F]", " ", bytes(v).decode("utf-8", "replace")).strip()
    return "" if v is None else str(v)


# ================================================================ red local
def puerta_enlace():
    gw, dev = "", ""
    if shutil.which("ip"):
        _, out = ejecutar(["ip", "-4", "route", "show", "default"], 5)
        m = re.search(r"default via (\S+)(?: dev (\S+))?", out)
        if m:
            return m.group(1), m.group(2) or ""
    try:
        with open("/proc/net/route") as f:
            for ln in f.readlines()[1:]:
                c = ln.split()
                if len(c) > 2 and c[1] == "00000000" and int(c[3], 16) & 2:
                    g = int(c[2], 16)
                    return socket.inet_ntoa(g.to_bytes(4, "little")), c[0]
    except (OSError, ValueError):
        pass
    if sys.platform == "darwin" and shutil.which("route"):
        _, out = ejecutar(["route", "-n", "get", "default"], 5)
        m = re.search(r"gateway:\s*(\S+)", out)
        if m:
            gw = m.group(1)
        m = re.search(r"interface:\s*(\S+)", out)
        if m:
            dev = m.group(1)
    return gw, dev


def mi_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 80))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def vecinos():
    """ip -> (mac, estado) desde la tabla ARP."""
    res = {}
    if shutil.which("ip"):
        _, out = ejecutar(["ip", "-4", "neigh", "show"], 5)
        for ln in out.splitlines():
            c = ln.split()
            if not c:
                continue
            mac = c[c.index("lladdr") + 1] if "lladdr" in c else ""
            res[c[0]] = (mac.upper(), c[-1].upper())
        if res:
            return res
    try:
        with open("/proc/net/arp") as f:
            for ln in f.readlines()[1:]:
                c = ln.split()
                if len(c) >= 4:
                    res[c[0]] = (c[3].upper(), "REACHABLE" if c[2] == "0x2" else "FAILED")
    except OSError:
        pass
    if not res and shutil.which("arp"):
        _, out = ejecutar(["arp", "-an"], 5)
        for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\) at ([0-9a-fA-F:]+)", out):
            res[m.group(1)] = (m.group(2).upper(), "REACHABLE")
    return res


def mac_de(ip):
    if shutil.which("ip"):
        _, out = ejecutar(["ip", "-4", "neigh", "show", ip], 5)
        m = re.search(r"lladdr (\S+)", out)
        if m:
            return m.group(1).upper()
    v = vecinos().get(ip)
    return v[0] if v and v[0] not in ("", "00:00:00:00:00:00") else ""


def ping_cmd(ip, n, intervalo=True):
    cmd = ["ping", "-n", "-c", str(n)]
    if sys.platform == "darwin":
        cmd += ["-W", "1000"]
    else:
        cmd += ["-W", "1"]
    if intervalo and n > 1:
        cmd += ["-i", "0.2"]
    return cmd + [ip]


def ping_uno(ip):
    if not shutil.which("ping"):
        return False
    rc, _ = ejecutar(ping_cmd(ip, 1), 5)
    return rc == 0


def get_ping(ip, n=10):
    """{'perdida': %, 'media': ms o None}; perdida None si no hay comando ping."""
    if not shutil.which("ping"):
        return {"perdida": None, "media": None}
    rc, out = ejecutar(ping_cmd(ip, n), 30)
    if rc not in (0, 1) or not re.search(r"(\d+) (?:packets )?received", out):
        rc, out = ejecutar(ping_cmd(ip, n, intervalo=False), 40)
    m = re.search(r"(\d+) (?:packets )?received", out)
    ok = int(m.group(1)) if m else 0
    m = re.search(r"= [\d.]+/([\d.]+)/", out)
    media = round(float(m.group(1)), 1) if (m and ok) else None
    return {"perdida": round((1 - ok / n) * 100), "media": media}


# ================================================================ inspección por equipo
def puerto_abierto(ip, p):
    try:
        with socket.create_connection((ip, p), timeout=1.5):
            return True
    except OSError:
        return False


def test_puertos(ip):
    with cf.ThreadPoolExecutor(max_workers=len(PUERTOS)) as ex:
        res = dict(zip(PUERTOS, ex.map(lambda p: puerto_abierto(ip, p), PUERTOS)))
    return sorted(p for p, ok in res.items() if ok)


def get_http_info(ip, puerto):
    import http.client
    https = puerto in (443, 8443)
    try:
        if https:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            c = http.client.HTTPSConnection(ip, puerto, timeout=3, context=ctx)
        else:
            c = http.client.HTTPConnection(ip, puerto, timeout=3)
        c.request("GET", "/", headers={"User-Agent": "audit-kit"})
        r = c.getresponse()
        titulo = ""
        try:
            body = r.read(65536).decode("utf-8", "replace")
            m = re.search(r"<title[^>]*>([^<]{1,80})", body, re.I)
            if m:
                titulo = m.group(1).strip()
        except Exception:
            pass
        info_ = {"servidor": r.getheader("Server") or "", "fecha": r.getheader("Date") or "", "titulo": titulo}
        c.close()
        return info_
    except Exception:
        return None


def test_rtsp(ip):
    try:
        with socket.create_connection((ip, 554), timeout=1.5) as c:
            c.settimeout(2)
            c.sendall(("OPTIONS rtsp://%s:554/ RTSP/1.0\r\nCSeq: 1\r\n\r\n" % ip).encode("ascii"))
            return c.recv(256).decode("ascii", "replace").startswith("RTSP/1.0")
    except OSError:
        return False


BITS_ERROR = ["poco papel", "sin papel", "poco tóner", "sin tóner", "puerta abierta", "atasco", "fuera de línea",
              "requiere servicio", "falta bandeja de entrada", "falta bandeja de salida", "falta suministro",
              "bandeja de salida casi llena", "bandeja de salida llena", "bandeja de entrada vacía",
              "mantenimiento preventivo vencido"]


def inspeccionar(ip, declarado, snmp, comunidad):
    l = []
    ping = get_ping(ip)
    abiertos = test_puertos(ip)
    r = snmp.consulta(ip, "1.3.6.1.2.1.1.1.0")
    hay_snmp = bool(r)
    descr = a_texto(r[1]) if r else ""
    nombre = a_texto(snmp.valor(ip, "1.3.6.1.2.1.1.5.0")) if hay_snmp else ""
    es_impresora_mib = hay_snmp and bool(snmp.consulta(ip, "1.3.6.1.2.1.43.10.2.1.4.1.1"))
    mac = mac_de(ip)
    web = None
    for wp in (80, 443, 8080, 8443, 8000):
        if wp in abiertos:
            web = get_http_info(ip, wp)
            if web:
                break

    # Tipo
    tipo = declarado
    if not tipo:
        texto_web = ("%s %s" % (web["titulo"], web["servidor"])) if web else ""
        if es_impresora_mib or 9100 in abiertos or 515 in abiertos:
            tipo = "impresora"
        elif 554 in abiertos or 37777 in abiertos or 34567 in abiertos:
            tipo = "camara"
        elif re.search(r"switch|catalyst|procurve|aruba|netgear gs|tl-sg", descr, re.I):
            tipo = "switch"
        elif re.search(r"access point|unifi|uap|eap\d|omada|ubiquiti", descr, re.I):
            tipo = "access_point"
        elif re.search(r"router|mikrotik|routeros|tp-link|huawei|zte|fiberhome|openwrt", texto_web, re.I):
            tipo = "router"
        else:
            tipo = "otro"
    es_red = tipo in ("router", "switch", "access_point")

    # Conectividad
    if es_red:
        act = "Velocidad y caídas"
    elif tipo in ("camara", "grabador"):
        act = "Imagen en el grabador"
    else:
        act = "Puertos y cables"
    perdida = ping["perdida"]
    if perdida is None:
        l.append(new_ind(act, "Pérdida de paquetes (10 pings)", None, "%", "> 1 % → alerta", "no_verificado",
                         "Revisar cable, conector y puerto", "No está el comando ping en este equipo."))
    elif perdida >= 100 and not abiertos and not hay_snmp:
        l.append(new_ind(act, "Responde en la red", "no", "", "sin respuesta → correctivo (F3)",
                         "critico" if declarado else "alerta", "Revisar energía, cable y puerto del switch",
                         "Sin respuesta a ping, puertos ni SNMP."))
    else:
        det = ("Latencia media %s ms" % ping["media"]) if ping["media"] is not None else "No responde a ping (puede estar bloqueado)."
        l.append(new_ind(act, "Pérdida de paquetes (10 pings)", perdida, "%", "> 1 % → alerta",
                         "alerta" if perdida > 1 else "ok", "Revisar cable, conector y puerto", det))

    # Seguridad de acceso
    inseguros = []
    if 23 in abiertos:
        inseguros.append("Telnet (23)")
    if 21 in abiertos:
        inseguros.append("FTP (21)")
    if es_red and 80 in abiertos and 443 not in abiertos:
        inseguros.append("web sin HTTPS (80)")
    l.append(new_ind("Clave", "Acceso de administración sin cifrar", ", ".join(inseguros) if inseguros else "ninguno", "",
                     "Telnet, FTP o web sin cifrar → alerta", "alerta" if inseguros else "ok",
                     "Desactivar o cambiar a SSH/HTTPS", "Puertos abiertos: " + ", ".join(str(p) for p in abiertos)))
    if hay_snmp:
        com_def = comunidad in ("public", "private")
        l.append(new_ind("Clave", "SNMP con comunidad «%s»" % comunidad, "responde", "", "comunidad de fábrica → alerta",
                         "alerta" if com_def else "ok", "Cambiar la comunidad SNMP o desactivarlo", descr))
        up = snmp.valor(ip, "1.3.6.1.2.1.1.3.0")
        if isinstance(up, int) and es_red:
            dias = round(up / 100 / 86400, 1)
            l.append(new_ind("Velocidad y caídas", "Tiempo encendido", dias, "días", "< 1 día → revisar caídas",
                             "alerta" if dias < 1 else "ok", "Revisar cortes de energía o reinicios",
                             "Si se reinicia solo, conectar a UPS o revisar el equipo."))
        if es_red:
            errs = snmp.walk(ip, "1.3.6.1.2.1.2.2.1.14", 64)
            malos = [k for k, v in errs.items() if isinstance(v, int) and v > 1000]
            if errs:
                l.append(new_ind("Puertos y conectores de red", "Puertos con errores de recepción", len(malos), "",
                                 "> 1000 errores en un puerto → alerta", "alerta" if malos else "ok",
                                 "Revisar cable y conector; limpiar con limpiador de contactos",
                                 "Interfaces revisadas: %d. Con errores: %s" % (len(errs), ", ".join(k.split(".")[-1] for k in malos))))
    else:
        l.append(new_ind("Clave", "SNMP con comunidad «%s»" % comunidad, "no responde", "", "comunidad de fábrica → alerta",
                         "ok", "", "No expone SNMP con esa comunidad."))
    if es_red:
        l.append(new_ind("Firmware", "Versión de firmware", descr or None, "", "versión nueva disponible → actualizar",
                         "no_verificado", "Actualizar si el fabricante publica una versión nueva", "Comparar con la página del fabricante."))

    # Impresoras: suministros, contador y errores
    if tipo == "impresora":
        if es_impresora_mib:
            desc = snmp.walk(ip, "1.3.6.1.2.1.43.11.1.1.6.1", 24)
            for o, v in desc.items():
                idx = o.split(".")[-1]
                nom = a_texto(v)
                maximo = snmp.valor(ip, "1.3.6.1.2.1.43.11.1.1.8.1." + idx)
                niv = snmp.valor(ip, "1.3.6.1.2.1.43.11.1.1.9.1." + idx)
                if isinstance(niv, int) and niv >= 0 and isinstance(maximo, int) and maximo > 0:
                    pct = round(niv / maximo * 100)
                    est = "alerta" if (pct < 15 and not re.search(r"residu|waste|desecho", nom, re.I)) else "ok"
                    l.append(new_ind("Tinta o tóner", nom, pct, "%", "< 15 % → pedir repuesto", est, "Pedir repuesto", ""))
                else:
                    txt = "queda algo (la impresora no da el porcentaje)" if niv == -3 else "desconocido"
                    l.append(new_ind("Tinta o tóner", nom, txt, "", "< 15 % → pedir repuesto", "no_verificado",
                                     "Pedir repuesto", "Ver el nivel en el panel."))
            cont = snmp.valor(ip, "1.3.6.1.2.1.43.10.2.1.4.1.1")
            l.append(new_ind("Contador de páginas y red", "Contador de páginas", cont if isinstance(cont, int) else None,
                             "páginas", "informativo", "ok", "Anotar y comparar con el anterior", ""))
            eb = snmp.valor(ip, "1.3.6.1.2.1.25.3.5.1.2.1")
            errores = []
            if isinstance(eb, (bytes, bytearray)):
                for i in range(min(len(eb) * 8, len(BITS_ERROR))):
                    if eb[i // 8] & (0x80 >> (i % 8)):
                        errores.append(BITS_ERROR[i])
            graves = [e for e in errores if not e.startswith("poco")]
            l.append(new_ind("Panel y atascos", "Errores informados", ", ".join(errores) if errores else "ninguno", "",
                             "atasco, sin papel, puerta abierta, servicio → alerta", "alerta" if graves else "ok",
                             "Revisar la impresora", ""))
        else:
            l.append(new_ind("Tinta o tóner", "Nivel de tinta o tóner", None, "%", "< 15 % → pedir repuesto", "no_verificado",
                             "Pedir repuesto", "La impresora no responde SNMP con la comunidad «%s»: ver en el panel o en su página web." % comunidad))

    # Cámaras y grabadores
    if tipo in ("camara", "grabador"):
        rtsp = test_rtsp(ip)
        est = "ok" if (rtsp or web or 37777 in abiertos or 34567 in abiertos) else "critico"
        val = "RTSP responde" if rtsp else ("servicio responde" if est == "ok" else "no")
        l.append(new_ind("Imagen en el grabador", "Video (RTSP) o servicio responde", val, "", "no responde → correctivo (F3)",
                         est, "Revisar energía, cable y configuración", "Confirmar la imagen en el grabador (Nivel 1)."))
        agregado = False
        if web and web["fecha"]:
            try:
                f = email.utils.parsedate_to_datetime(web["fecha"])
                if f.tzinfo is None:
                    f = f.replace(tzinfo=dt.timezone.utc)
                dif = round(abs((dt.datetime.now(dt.timezone.utc) - f).total_seconds()))
                l.append(new_ind("Fecha y hora del grabador", "Desfase de hora", dif, "s", "> 60 s → corregir",
                                 "alerta" if dif > 60 else "ok", "Corregir la hora o activar NTP", "Según la cabecera de su página web."))
                agregado = True
            except (TypeError, ValueError):
                agregado = True   # igual que Red.ps1: si la fecha no se puede leer, no se agrega el indicador
        if not agregado:
            l.append(new_ind("Fecha y hora del grabador", "Desfase de hora", None, "s", "> 60 s → corregir", "no_verificado",
                             "Corregir la hora", "Comparar la hora del video con la real."))
        l.append(new_ind("Grabación guardada y disco del grabador", "Días de grabación guardados", None, "días", "< 15 → revisar disco",
                         "no_verificado", "Revisar disco y configuración", "Ver en el grabador la grabación más antigua."))

    eq = {"tipo": tipo, "nombre": nombre or (web["titulo"] if web and web["titulo"] else ip), "modelo": descr,
          "direccion": ip, "mac": mac, "servidor_web": web["servidor"] if web else ""}
    return {"equipo": eq, "indicadores": l, "resumen": get_resumen(l)}


# ================================================================ internet
def inspeccionar_internet(gw, sin_velocidad, contratado):
    l = []
    pi = get_ping("1.1.1.1", 10)
    if pi["perdida"] is None:
        l.append(new_ind("Velocidad y caídas", "Pérdida de paquetes a internet (1.1.1.1)", None, "%", "> 1 % → alerta",
                         "no_verificado", "Reportar al proveedor", "No está el comando ping en este equipo."))
    else:
        p = pi["perdida"]
        est = "critico" if p >= 100 else ("alerta" if p > 1 else "ok")
        l.append(new_ind("Velocidad y caídas", "Pérdida de paquetes a internet (1.1.1.1)", p, "%", "> 1 % → alerta", est,
                         "Reportar al proveedor", ("Latencia media %s ms" % pi["media"]) if pi["media"] is not None else ""))
    t0 = time.monotonic()
    try:
        socket.getaddrinfo("www.google.com", None)
        dns_ok = True
    except OSError:
        dns_ok = False
    ms = int((time.monotonic() - t0) * 1000)
    est = "critico" if not dns_ok else ("alerta" if ms > 500 else "ok")
    l.append(new_ind("Velocidad y caídas", "Resolución DNS", ms if dns_ok else "falla", "ms" if dns_ok else "",
                     "falla → crítico; > 500 ms → alerta", est, "Revisar DNS del router", ""))
    if not sin_velocidad:
        mbps = None
        try:
            nbytes = 25000000
            t0 = time.monotonic()
            req = urllib.request.Request("https://speed.cloudflare.com/__down?bytes=%d" % nbytes,
                                         headers={"User-Agent": "audit-kit"})
            total = 0
            with urllib.request.urlopen(req, timeout=60) as r:
                while True:
                    b = r.read(262144)
                    if not b:
                        break
                    total += len(b)
            seg = time.monotonic() - t0
            if total > 0 and seg > 0:
                mbps = round(total * 8 / seg / 1e6, 1)
        except Exception:
            mbps = None
        if mbps is not None:
            if contratado > 0:
                pct = round(mbps / contratado * 100)
                l.append(new_ind("Velocidad y caídas", "Velocidad de descarga", mbps, "Mbps",
                                 "< 70 %% de lo contratado (%s Mbps) → reportar" % fmt_num(contratado),
                                 "alerta" if pct < 70 else "ok", "Reportar al proveedor",
                                 "%d %% de lo contratado. Medido desde este equipo: si va por Wi-Fi, repetir por cable." % pct))
            else:
                l.append(new_ind("Velocidad y caídas", "Velocidad de descarga", mbps, "Mbps", "< 70 % de lo contratado",
                                 "no_verificado", "Reportar al proveedor",
                                 "Indica --contratado-mbps para comparar. Medido desde este equipo."))
        else:
            l.append(new_ind("Velocidad y caídas", "Velocidad de descarga", None, "Mbps", "< 70 % de lo contratado",
                             "no_verificado", "Reportar al proveedor", "No se pudo descargar el archivo de prueba."))
    return {"equipo": {"tipo": "internet", "nombre": "Conexión a internet", "direccion": gw},
            "indicadores": l, "resumen": get_resumen(l)}


def fmt_num(x):
    return str(int(x)) if float(x).is_integer() else str(x)


# ================================================================ salida
def carpeta_por_defecto():
    if shutil.which("xdg-user-dir"):
        _, out = ejecutar(["xdg-user-dir", "DESKTOP"], 5)
        d = out.strip()
        if d and os.path.isdir(d):
            return d
    d = os.path.join(os.path.expanduser("~"), "Desktop")
    if sys.platform == "darwin" and os.path.isdir(d):
        return d
    return os.path.expanduser("~") or os.getcwd()


def generar_html(doc, equipos, resumen, ahora, origen_nombre, mi, gw, json_nombre):
    etq = {"ok": "OK", "alerta": "Alerta", "critico": "Crítico", "no_verificado": "No verificado", "no_aplica": "No aplica"}
    cards = "".join("<div class='card s-%s'><span>%s</span><b>%d</b></div>" % (k, etq[k], resumen[k])
                    for k in ("critico", "alerta", "ok", "no_verificado"))
    cuerpo = ""
    for e in equipos:
        q = e["equipo"]
        filas = ""
        for i in e["indicadores"]:
            v = "—" if (i["valor"] is None or str(i["valor"]) == "") else "%s %s" % (esc(i["valor"]), esc(i["unidad"]))
            acc = ("<strong>" + esc(i["accion"]) + "</strong><br>") if i["estado"] in ("alerta", "critico") else ""
            filas += ("<tr class='e-%s'><td class='m'>%s</td><td>%s</td><td class='v'>%s</td><td><span class='b %s'>%s</span></td>"
                      "<td class='m'>%s</td><td>%s<span class='m'>%s</span></td></tr>") % (
                i["estado"], esc(i["actividad"]), esc(i["indicador"]), v, i["estado"], etq[i["estado"]],
                esc(i["umbral"]), acc, esc(i["detalle"]))
        modelo = ("<p class='m'>%s</p>" % esc(q["modelo"])) if q.get("modelo") else ""
        cuerpo += ("<h2>%s <small>%s · %s %s</small></h2>%s<div class='tbl'><table><thead><tr><th>Actividad</th><th>Indicador</th>"
                   "<th>Valor</th><th>Estado</th><th>Umbral</th><th>Acción / detalle</th></tr></thead><tbody>%s</tbody></table></div>") % (
            esc(q.get("nombre")), esc(q.get("tipo")), esc(q.get("direccion")), esc(q.get("mac", "")), modelo, filas)
    return """<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Inspección de red - %(fecha)s</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--bd:#334155;--tx:#f8fafc;--m:#94a3b8;--ac:#38bdf8;--ok:#22c55e;--al:#eab308;--cr:#ef4444;--nv:#a78bfa}
*{box-sizing:border-box;margin:0;padding:0;font-family:'Segoe UI',Ubuntu,Cantarell,'DejaVu Sans',Tahoma,sans-serif}
body{background:var(--bg);color:var(--tx);padding:24px;line-height:1.45;font-size:14px}
h1{color:var(--ac);font-size:22px}h2{color:var(--ac);font-size:17px;margin:26px 0 6px;border-bottom:1px solid var(--bd);padding-bottom:6px}h2 small{color:var(--m);font-size:12px;font-weight:400}
.sub{color:var(--m);margin:4px 0 18px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:8px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:10px 14px}.card span{display:block;color:var(--m);font-size:12px}.card b{font-size:24px}
.s-critico b{color:var(--cr)}.s-alerta b{color:var(--al)}.s-ok b{color:var(--ok)}.s-no_verificado b{color:var(--nv)}
.tbl{overflow-x:auto}table{width:100%%;border-collapse:collapse;background:var(--card);margin-top:6px}
th{text-align:left;color:var(--m);font-size:12px;padding:8px;border-bottom:1px solid var(--bd)}td{padding:8px;border-bottom:1px solid var(--bd);vertical-align:top;overflow-wrap:anywhere}
td.v{font-weight:600}.m{color:var(--m);font-size:12px}
.b{display:inline-block;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700;white-space:nowrap;border:1px solid}
.b.ok{color:var(--ok)}.b.alerta{color:var(--al)}.b.critico{color:var(--cr)}.b.no_verificado{color:var(--nv)}.b.no_aplica{color:var(--m)}
tr.e-critico{background:rgba(239,68,68,.10)}tr.e-alerta{background:rgba(234,179,8,.07)}
.pie{color:var(--m);font-size:12px;margin-top:24px;text-align:center}
@media print{body{background:#fff;color:#000;padding:0}:root{--card:#fff;--bd:#ccc;--tx:#000;--m:#555;--ac:#0b4a6f}tr{break-inside:avoid}}
</style></head><body>
<h1>Inspección de equipos de red</h1>
<p class="sub">Desde %(origen)s (%(mi)s) · puerta de enlace %(gw)s · %(fecha_hora)s · NetworkDiagnosis %(version)s</p>
<div class="cards">%(cards)s</div>
%(cuerpo)s
<p class="pie">Solo se lee lo que los equipos publican (no se prueban claves). Lo físico (polvo, cables, óxido, luces) se revisa en el Nivel 1. JSON: %(json)s</p>
</body></html>
""" % {"fecha": ahora.strftime("%Y-%m-%d"), "origen": esc(origen_nombre), "mi": esc(mi), "gw": esc(gw),
       "fecha_hora": ahora.strftime("%Y-%m-%d %H:%M"), "version": VERSION, "cards": cards, "cuerpo": cuerpo,
       "json": esc(json_nombre)}


def abrir(ruta):
    try:
        if sys.platform == "darwin":
            subprocess.Popen(["open", ruta], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif shutil.which("xdg-open") and (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            subprocess.Popen(["xdg-open", ruta], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    except OSError:
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(prog="red.py", description="Inspección de equipos de red e internet (audit-kit).")
    ap.add_argument("--objetivos", default="", help="IPs separadas por coma; opcional :tipo (impresora, camara, grabador, router, switch, access_point)")
    ap.add_argument("--barrer", action="store_true", help="Busca todos los equipos de la /24 (ping y tabla ARP)")
    ap.add_argument("--subred", default="", help="Subred a barrer (por defecto la del adaptador con puerta de enlace)")
    ap.add_argument("--comunidad", default="public", help="Comunidad SNMP (por defecto public)")
    ap.add_argument("--contratado-mbps", type=float, default=0, help="Velocidad contratada, para comparar")
    ap.add_argument("--sin-velocidad", action="store_true", help="No descarga el archivo de prueba (25 MB)")
    ap.add_argument("--salida", default="", help="Carpeta del JSON y el HTML (por defecto el Escritorio o $HOME)")
    ap.add_argument("--no-abrir", action="store_true", help="No abre el HTML al terminar")
    ap.add_argument("--json-solo", action="store_true", help="Solo genera el JSON")
    ap.add_argument("--puerto-snmp", type=int, default=161, help=argparse.SUPPRESS)
    a = ap.parse_args(argv)

    ahora = dt.datetime.now().astimezone()
    snmp = Snmp(a.comunidad, a.puerto_snmp)

    info("[1/5] Red local...")
    gw, _dev = puerta_enlace()
    mi = mi_ip()
    subred = a.subred
    if not subred and mi:
        subred = re.sub(r"\.\d+$", ".0", mi) + "/24"

    objs = {}   # ip -> tipo declarado ("" = detectar); conserva el orden
    if gw:
        objs[gw] = "router"
    for o in [x for x in re.split(r"[,; ]+", a.objetivos) if x]:
        partes = o.split(":")
        objs[partes[0]] = partes[1] if len(partes) > 1 else ""

    m = re.match(r"^(\d+\.\d+\.\d+)\.\d+/(\d+)$", subred or "")
    if a.barrer and m:
        pref = m.group(1)
        if int(m.group(2)) < 24:
            info("Solo se barre una /24 (se usa %s.0/24)." % pref, "33")
        info("[2/5] Buscando equipos en %s.0/24..." % pref)
        ips = ["%s.%d" % (pref, h) for h in range(1, 255) if "%s.%d" % (pref, h) != mi]
        with cf.ThreadPoolExecutor(max_workers=64) as ex:
            vivos = dict(zip(ips, ex.map(ping_uno, ips)))
        for ip in ips:
            if vivos.get(ip) and ip not in objs:
                objs[ip] = ""
        # Equipos que no responden ping pero están en la tabla ARP
        for ip, (mac, estado) in vecinos().items():
            if ip.startswith(pref + ".") and estado in ("REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT") \
                    and ip not in objs and ip != mi and not ip.endswith(".255"):
                objs[ip] = ""
    elif a.barrer:
        info("[2/5] No se pudo determinar la subred para barrer (usa --subred 192.168.1.0/24).", "33")
    else:
        info("[2/5] Sin barrido (usa --barrer para buscar todos los equipos de la red).", "90")

    equipos = []
    total = len(objs)
    for k, ip in enumerate(list(objs.keys()), 1):
        info("[3/5] (%d/%d) %s..." % (k, total, ip))
        equipos.append(inspeccionar(ip, objs[ip], snmp, a.comunidad))

    info("[4/5] Internet...")
    equipos.append(inspeccionar_internet(gw, a.sin_velocidad, a.contratado_mbps))

    info("[5/5] Generando reporte...")
    todos = [i for e in equipos for i in e["indicadores"]]
    resumen = get_resumen(todos)
    codigo = 2 if resumen["critico"] else (1 if resumen["alerta"] else 0)
    origen_nombre = socket.gethostname()
    doc = {
        "esquema": "audit-kit/inspeccion@1",
        "herramienta": "NetworkDiagnosis/red",
        "version": VERSION,
        "fecha": ahora.isoformat(timespec="seconds"),
        "nivel": "N2",
        "origen": {"equipo": origen_nombre, "direccion": mi, "puerta_enlace": gw, "subred": subred},
        "resumen": resumen,
        "equipos": equipos,
    }
    salida = a.salida or carpeta_por_defecto()
    os.makedirs(salida, exist_ok=True)
    base = os.path.join(os.path.abspath(salida), "Inspeccion_Red_" + ahora.strftime("%Y%m%d-%H%M"))
    with open(base + ".json", "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False, indent=2)
        f.write("\n")
    if not a.json_solo:
        with open(base + ".html", "w", encoding="utf-8") as f:
            f.write(generar_html(doc, equipos, resumen, ahora, origen_nombre, mi, gw, os.path.basename(base + ".json")))

    print("")
    print("Equipos: %d · %d crítico(s), %d alerta(s), %d ok, %d no verificado(s)" % (
        len(equipos), resumen["critico"], resumen["alerta"], resumen["ok"], resumen["no_verificado"]))
    for e in equipos:
        for i in e["indicadores"]:
            if i["estado"] in ("critico", "alerta"):
                print(" - %s [%s] %s: %s %s -> %s" % (e["equipo"].get("direccion"), i["estado"], i["indicador"],
                                                      "" if i["valor"] is None else i["valor"], i["unidad"], i["accion"]))
    print("JSON: " + base + ".json")
    if not a.json_solo:
        print("HTML: " + base + ".html")
        if not a.no_abrir:
            abrir(base + ".html")
    return codigo


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.stderr.write("\nCancelado.\n")
        sys.exit(130)
