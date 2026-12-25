# NetworkDiagnosis

Inspección de los equipos de red **sin instalar nada y sin memoria USB**: router, switches, access points,
impresoras de red, cámaras y grabadores, y la conexión a internet. Genera un reporte **HTML** portable y un
**JSON** con el esquema común del kit (`audit-kit/inspeccion@1`, ver
[audit-kit/ESQUEMA.md](https://github.com/xeland314/audit-kit/blob/main/ESQUEMA.md)).

| Archivo | Sistema | Uso |
|---|---|---|
| `Red.ps1` | Windows 10/11 (PowerShell 5.1+) | `irm xeland314.github.io/win \| iex` → opción 6 |
| `red.py` | Linux / macOS (Python 3, solo biblioteca estándar) | `curl -fsSL xeland314.github.io/linux \| bash` → opción 2 |

## Qué revisa

| Equipo | Indicador | Umbral → estado | Acción |
|---|---|---|---|
| Todos | Pérdida de paquetes (10 pings) | > 1 % → alerta; sin respuesta → crítico si lo declaraste | Revisar cable, conector y puerto |
| | Telnet, FTP o web sin HTTPS abiertos | abierto → alerta | Desactivar o pasar a SSH/HTTPS |
| | SNMP con comunidad `public`/`private` | responde → alerta | Cambiar la comunidad o desactivar SNMP |
| Router, switch, AP | Tiempo encendido (SNMP) | < 1 día → alerta | Revisar cortes o reinicios |
| | Puertos con errores de recepción (SNMP) | > 1000 en un puerto → alerta | Revisar cable y conector |
| Impresora (SNMP, Printer-MIB) | Nivel de cada tinta o tóner | < 15 % → alerta | Pedir repuesto |
| | Errores (atasco, sin papel, puerta abierta, servicio) | cualquiera → alerta | Revisar la impresora |
| | Contador de páginas | informativo | Anotar y comparar |
| Cámara / grabador | RTSP o servicio responde | no → crítico | Correctivo |
| | Desfase de hora (cabecera HTTP) | > 60 s → alerta | Corregir hora / NTP |
| Internet | Velocidad de descarga | < 70 % de lo contratado → alerta | Reportar al proveedor |
| | Pérdida a 1.1.1.1 y resolución DNS | > 1 % / falla → alerta / crítico | Reportar o revisar DNS |

El tipo de cada equipo se detecta por sus puertos y por SNMP; se puede declarar con `ip:tipo`.

**Solo lee lo que los equipos publican: no prueba claves ni hace ataques.** Úsalo únicamente en redes que
administras o con autorización.

## Uso (Windows)

```powershell
# Menú del kit
irm xeland314.github.io/win | iex

# Directo
powershell -ExecutionPolicy Bypass -File .\Red.ps1                      # router e internet
.\Red.ps1 -Barrer -ContratadoMbps 100                                   # toda la /24 y compara con el plan
.\Red.ps1 -Objetivos "192.168.1.30:impresora,192.168.1.50:camara"       # equipos concretos
```

| Parámetro | Detalle |
|---|---|
| `-Objetivos` | IPs separadas por coma; opcional `:tipo` (`impresora`, `camara`, `grabador`, `router`, `switch`, `access_point`). Un equipo declarado que no responde sale **crítico** |
| `-Barrer` | Busca todos los equipos de la /24 (ping y tabla ARP) |
| `-Subred` | Subred a barrer (por defecto la del adaptador con puerta de enlace) |
| `-Comunidad` | Comunidad SNMP (por defecto `public`) |
| `-ContratadoMbps` | Velocidad contratada, para comparar |
| `-SinVelocidad` | No descarga el archivo de prueba (25 MB) |
| `-OutputPath`, `-NoOpen`, `-JsonOnly` | Igual que en WindowsDiagnosis |

## Uso (Linux / macOS)

```bash
# Menú del kit
curl -fsSL xeland314.github.io/linux | bash                             # opción 2

# Directo (Python 3.8+, solo biblioteca estándar)
curl -fsSL https://raw.githubusercontent.com/xeland314/NetworkDiagnosis/main/red.py | python3 - --barrer
python3 red.py --objetivos "192.168.1.30:impresora,192.168.1.50:camara" --contratado-mbps 100
```

| Parámetro | Equivale a | Detalle |
|---|---|---|
| `--objetivos` | `-Objetivos` | IPs con `:tipo` opcional |
| `--barrer` | `-Barrer` | Barre la /24 con `ping -c1 -W1` en paralelo y la tabla ARP (`ip neigh`) |
| `--subred` | `-Subred` | Por defecto la del adaptador con puerta de enlace (`ip route`) |
| `--comunidad` | `-Comunidad` | Comunidad SNMP |
| `--contratado-mbps` | `-ContratadoMbps` | Velocidad contratada |
| `--sin-velocidad` | `-SinVelocidad` | No descarga el archivo de prueba |
| `--salida <dir>`, `--no-abrir`, `--json-solo` | `-OutputPath`, `-NoOpen`, `-JsonOnly` | Carpeta (por defecto el Escritorio o `$HOME`), no abrir, solo JSON |

Código de salida: `0` todo ok, `1` alertas, `2` críticos.

## Limitaciones

- La velocidad se mide desde el equipo que ejecuta: si va por Wi-Fi, repetir por cable.
- Muchas impresoras domésticas no responden SNMP o no dan el porcentaje: salen «No verificado».
- La versión de firmware se muestra, pero hay que compararla a mano con la del fabricante.
- Lo físico (polvo, cables, óxido, luces) sigue en el Nivel 1.
