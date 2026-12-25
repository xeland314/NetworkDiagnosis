<#
.SYNOPSIS
    Inspeccion de los equipos de red desde Windows: router, switches, access points, impresoras de red,
    camaras y grabadores, y la conexion a internet. Reporte HTML y JSON (esquema audit-kit/inspeccion@1).
.DESCRIPTION
    Sin dependencias: ping, puertos TCP, cabeceras HTTP, RTSP y SNMP v2c (implementado aqui mismo).
    - Impresoras (SNMP, Printer-MIB): nivel de cada suministro, contador de paginas, errores (atasco, sin papel...).
    - Router, switch, AP: perdida de paquetes, SNMP con comunidad de fabrica, Telnet/FTP/HTTP sin cifrar,
      tiempo encendido (caidas), puertos con errores.
    - Camaras y grabadores: RTSP y web responden, desfase de hora.
    - Internet: velocidad de descarga frente a lo contratado, latencia y DNS.
    No prueba claves ni hace ataques: solo lee lo que los equipos publican. Usalo solo en redes que administras.
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\Red.ps1
    .\Red.ps1 -Barrer -ContratadoMbps 100
    .\Red.ps1 -Objetivos "192.168.1.30:impresora,192.168.1.50:camara,192.168.1.2"
.NOTES
    PowerShell 5.1+. Codigo de salida: 0 todo ok, 1 alertas, 2 criticos.
#>

#Requires -Version 5.1

param(
    [string]$Objetivos = "",
    [switch]$Barrer,
    [string]$Subred = "",
    [string]$Comunidad = "public",
    [double]$ContratadoMbps = 0,
    [switch]$SinVelocidad,
    [string]$OutputPath = "",
    [switch]$NoOpen,
    [switch]$JsonOnly,
    [int]$PuertoSnmp = 161
)

$Version = "1.0.0"
$ErrorActionPreference = "SilentlyContinue"
$now = Get-Date
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}

function New-Ind {
    param([string]$Actividad, [string]$Indicador, $Valor, [string]$Unidad, [string]$Umbral, [string]$Estado, [string]$Accion, [string]$Detalle)
    [ordered]@{ actividad = $Actividad; indicador = $Indicador; valor = $Valor; unidad = $Unidad; umbral = $Umbral; estado = $Estado; accion = $Accion; detalle = $Detalle }
}
function Get-Resumen {
    param($Lista)
    $r = [ordered]@{ ok = 0; alerta = 0; critico = 0; no_verificado = 0; no_aplica = 0 }
    foreach ($i in $Lista) { $r[$i.estado]++ }
    $r
}
function Esc { param($s) [System.Net.WebUtility]::HtmlEncode("$s") }

# ================================================================ SNMP v2c minimo (BER)
function ConvertTo-BerLength {
    param([int]$n)
    if ($n -lt 128) { return , [byte[]]@($n) }
    $b = New-Object System.Collections.Generic.List[byte]
    while ($n -gt 0) { $b.Insert(0, [byte]($n -band 0xFF)); $n = $n -shr 8 }
    , [byte[]](@([byte](0x80 -bor $b.Count)) + $b.ToArray())
}
function New-Tlv { param([byte]$Tag, [byte[]]$Value) if (-not $Value) { $Value = [byte[]]@() }; , [byte[]](@($Tag) + (ConvertTo-BerLength $Value.Length) + $Value) }
function ConvertTo-BerInt {
    param([long]$v)
    $b = New-Object System.Collections.Generic.List[byte]
    do { $b.Insert(0, [byte]($v -band 0xFF)); $v = $v -shr 8 } while ($v -gt 0 -and $v -ne -1)
    if ($b[0] -band 0x80) { $b.Insert(0, 0) }
    New-Tlv 0x02 $b.ToArray()
}
function ConvertTo-BerOid {
    param([string]$Oid)
    $p = $Oid.Trim('.').Split('.') | ForEach-Object { [long]$_ }
    $b = New-Object System.Collections.Generic.List[byte]
    $b.Add([byte](40 * $p[0] + $p[1]))
    for ($i = 2; $i -lt $p.Count; $i++) {
        $v = $p[$i]; $tmp = New-Object System.Collections.Generic.List[byte]
        $tmp.Insert(0, [byte]($v -band 0x7F)); $v = $v -shr 7
        while ($v -gt 0) { $tmp.Insert(0, [byte](($v -band 0x7F) -bor 0x80)); $v = $v -shr 7 }
        $b.AddRange($tmp)
    }
    New-Tlv 0x06 $b.ToArray()
}
function Read-Tlv {
    param([byte[]]$Buf, [int]$Pos)
    $tag = $Buf[$Pos]; $Pos++
    $len = [int]$Buf[$Pos]; $Pos++
    if ($len -band 0x80) { $nb = $len -band 0x7F; $len = 0; for ($i = 0; $i -lt $nb; $i++) { $len = ($len -shl 8) -bor $Buf[$Pos]; $Pos++ } }
    [pscustomobject]@{ Tag = $tag; Start = $Pos; Len = $len; Next = $Pos + $len }
}
function ConvertFrom-BerOid {
    param([byte[]]$Buf, [int]$Start, [int]$Len)
    $p = @([math]::Floor($Buf[$Start] / 40), ($Buf[$Start] % 40)); $v = [long]0
    for ($i = $Start + 1; $i -lt $Start + $Len; $i++) { $v = ($v -shl 7) -bor ($Buf[$i] -band 0x7F); if (-not ($Buf[$i] -band 0x80)) { $p += $v; $v = 0 } }
    $p -join '.'
}
function ConvertFrom-BerValue {
    param([byte[]]$Buf, $T)
    switch ($T.Tag) {
        0x04 { $raw = [byte[]]$Buf[$T.Start..($T.Start + $T.Len - 1)]; if ($T.Len -eq 0) { return "" }; return , $raw }
        0x06 { return (ConvertFrom-BerOid $Buf $T.Start $T.Len) }
        0x40 { return ($Buf[$T.Start..($T.Start + 3)] -join '.') }
        { $_ -in 0x02, 0x41, 0x42, 0x43, 0x46 } {
            $v = [long]0; for ($i = 0; $i -lt $T.Len; $i++) { $v = ($v -shl 8) -bor $Buf[$T.Start + $i] }
            if ($T.Tag -eq 0x02 -and $T.Len -gt 0 -and ($Buf[$T.Start] -band 0x80)) { $v -= [math]::Pow(2, 8 * $T.Len) }
            return $v
        }
        default { return $null }   # NULL, noSuchObject, noSuchInstance, endOfMibView
    }
}
function Invoke-Snmp {
    # Devuelve @(oid, valor, tag) o $null si no hay respuesta
    param([string]$Ip, [string]$Oid, [switch]$Next, [int]$TimeoutMs = 1200)
    $vb = New-Tlv 0x30 ([byte[]]((ConvertTo-BerOid $Oid) + (New-Tlv 0x05 @())))
    $pdu = New-Tlv ([byte]$(if ($Next) { 0xA1 } else { 0xA0 })) ([byte[]]((ConvertTo-BerInt (Get-Random -Maximum 2147483647)) + (ConvertTo-BerInt 0) + (ConvertTo-BerInt 0) + (New-Tlv 0x30 $vb)))
    $msg = New-Tlv 0x30 ([byte[]]((ConvertTo-BerInt 1) + (New-Tlv 0x04 ([Text.Encoding]::ASCII.GetBytes($Comunidad))) + $pdu))
    $udp = New-Object System.Net.Sockets.UdpClient
    try {
        $udp.Client.ReceiveTimeout = $TimeoutMs
        $udp.Connect($Ip, $PuertoSnmp)
        [void]$udp.Send($msg, $msg.Length)
        $ep = New-Object System.Net.IPEndPoint ([Net.IPAddress]::Any), 0
        $r = $udp.Receive([ref]$ep)
    } catch { return $null } finally { $udp.Close() }
    try {
        $m = Read-Tlv $r 0; $p = $m.Start
        $p = (Read-Tlv $r $p).Next          # version
        $p = (Read-Tlv $r $p).Next          # community
        $pd = Read-Tlv $r $p; $p = $pd.Start
        $p = (Read-Tlv $r $p).Next          # request-id
        $es = Read-Tlv $r $p; $err = ConvertFrom-BerValue $r $es; $p = $es.Next
        $p = (Read-Tlv $r $p).Next          # error-index
        if ($err -ne 0) { return $null }
        $l = Read-Tlv $r $p; $v = Read-Tlv $r $l.Start
        $o = Read-Tlv $r $v.Start; $val = Read-Tlv $r $o.Next
        if ($val.Tag -ge 0x80) { return $null }
        return , @((ConvertFrom-BerOid $r $o.Start $o.Len), (ConvertFrom-BerValue $r $val), $val.Tag)
    } catch { return $null }
}
function Get-SnmpWalk {
    param([string]$Ip, [string]$Raiz, [int]$Max = 200)
    $res = [ordered]@{}; $oid = $Raiz
    for ($i = 0; $i -lt $Max; $i++) {
        $r = Invoke-Snmp -Ip $Ip -Oid $oid -Next
        if (-not $r -or -not $r[0].StartsWith("$Raiz.")) { break }
        $res[$r[0]] = $r[1]; $oid = $r[0]
    }
    $res
}
function ConvertTo-Texto { param($v) if ($v -is [byte[]]) { ([Text.Encoding]::UTF8.GetString($v) -replace '[\x00-\x1F]', ' ').Trim() } else { "$v" } }

# ================================================================ red local
Write-Host "[1/5] Red local..." -ForegroundColor Cyan
$cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq "Up" } | Select-Object -First 1
$gw = if ($cfg) { "$($cfg.IPv4DefaultGateway[0].NextHop)" } else { "" }
$miIp = if ($cfg) { "$($cfg.IPv4Address[0].IPAddress)" } else { "" }
if (-not $Subred -and $miIp) { $Subred = ($miIp -replace '\.\d+$', '.0') + "/24" }

$objs = [ordered]@{}   # ip -> tipo declarado ("" = detectar)
if ($gw) { $objs[$gw] = "router" }
foreach ($o in ($Objetivos -split '[,; ]+' | Where-Object { $_ })) {
    $ip, $t = $o.Split(':'); $objs[$ip] = "$t"
}

if ($Barrer -and $Subred -match '^(\d+\.\d+\.\d+)\.\d+/(\d+)$') {
    $pref = [int]$Matches[2]
    if ($pref -lt 24) { Write-Host "Solo se barre una /24 (se usa $($Matches[1]).0/24)." -ForegroundColor Yellow }
    Write-Host "[2/5] Buscando equipos en $($Matches[1]).0/24..." -ForegroundColor Cyan
    $tareas = @{}
    foreach ($h in 1..254) {
        $ip = "$($Matches[1]).$h"
        if ($ip -eq $miIp) { continue }
        $tareas[$ip] = (New-Object System.Net.NetworkInformation.Ping).SendPingAsync($ip, 800)
    }
    try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($tareas.Values), 5000) } catch {}
    foreach ($ip in $tareas.Keys) { if ($tareas[$ip].Status -eq "RanToCompletion" -and $tareas[$ip].Result.Status -eq "Success" -and -not $objs.Contains($ip)) { $objs[$ip] = "" } }
    # Equipos que no responden ping pero estan en la tabla ARP
    foreach ($n in @(Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in @("Reachable", "Stale") -and $_.IPAddress -like "$($Matches[1]).*" })) {
        if (-not $objs.Contains($n.IPAddress) -and $n.IPAddress -ne $miIp -and $n.IPAddress -notmatch '\.255$') { $objs[$n.IPAddress] = "" }
    }
} else {
    Write-Host "[2/5] Sin barrido (usa -Barrer para buscar todos los equipos de la red)." -ForegroundColor DarkGray
}

# ================================================================ inspeccion por equipo
$puertos = @(21, 22, 23, 80, 443, 515, 554, 631, 8000, 8080, 8443, 9100, 34567, 37777)
function Test-Puertos {
    param([string]$Ip)
    $t = @{}
    foreach ($p in $puertos) { $c = New-Object System.Net.Sockets.TcpClient; $t[$p] = @($c, $c.ConnectAsync($Ip, $p)) }
    try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($t.Values | ForEach-Object { $_[1] }), 1500) } catch {}
    $abiertos = @($t.Keys | Where-Object { $t[$_][1].Status -eq "RanToCompletion" -and $t[$_][0].Connected } | Sort-Object)
    foreach ($v in $t.Values) { $v[0].Close() }
    , $abiertos
}
function Get-HttpInfo {
    param([string]$Ip, [int]$Puerto)
    $esq = if ($Puerto -in 443, 8443) { "https" } else { "http" }
    try {
        $req = [Net.HttpWebRequest]::Create("${esq}://${Ip}:$Puerto/")
        $req.Timeout = 3000; $req.AllowAutoRedirect = $false; $req.Method = "GET"
        if ($esq -eq "https") { $req.ServerCertificateValidationCallback = { $true } }
        $resp = $null
        try { $resp = $req.GetResponse() } catch [Net.WebException] { $resp = $_.Exception.Response }
        if (-not $resp) { return $null }
        $titulo = ""
        try { $sr = New-Object IO.StreamReader($resp.GetResponseStream()); $body = $sr.ReadToEnd(); if ($body -match '<title[^>]*>([^<]{1,80})') { $titulo = $Matches[1].Trim() } } catch {}
        $i = [pscustomobject]@{ Servidor = "$($resp.Headers['Server'])"; Fecha = "$($resp.Headers['Date'])"; Titulo = $titulo }
        $resp.Close(); $i
    } catch { $null }
}
function Test-Rtsp {
    param([string]$Ip)
    try {
        $c = New-Object System.Net.Sockets.TcpClient; $c.ReceiveTimeout = 2000
        if (-not $c.ConnectAsync($Ip, 554).Wait(1500)) { return $false }
        $s = $c.GetStream(); $msg = [Text.Encoding]::ASCII.GetBytes("OPTIONS rtsp://${Ip}:554/ RTSP/1.0`r`nCSeq: 1`r`n`r`n")
        $s.Write($msg, 0, $msg.Length); $buf = New-Object byte[] 256; $n = $s.Read($buf, 0, 256); $c.Close()
        return ([Text.Encoding]::ASCII.GetString($buf, 0, $n) -like "RTSP/1.0*")
    } catch { $false }
}
function Get-Ping {
    param([string]$Ip, [int]$N = 10)
    $ok = 0; $ms = @(); $p = New-Object System.Net.NetworkInformation.Ping
    for ($i = 0; $i -lt $N; $i++) { $r = $p.Send($Ip, 1000); if ($r.Status -eq "Success") { $ok++; $ms += $r.RoundtripTime } }
    [pscustomobject]@{ Perdida = [math]::Round((1 - $ok / $N) * 100); Media = $(if ($ms) { [math]::Round(($ms | Measure-Object -Average).Average, 1) } else { $null }) }
}

$equipos = New-Object System.Collections.ArrayList
$total = $objs.Count; $k = 0
foreach ($ip in @($objs.Keys)) {
    $k++
    Write-Host "[3/5] ($k/$total) $ip..." -ForegroundColor Cyan
    $declarado = $objs[$ip]
    $l = New-Object System.Collections.ArrayList
    $ping = Get-Ping $ip
    $abiertos = Test-Puertos $ip
    $snmpDescr = Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.1.1.0"
    $snmp = [bool]$snmpDescr
    $descr = if ($snmp) { ConvertTo-Texto $snmpDescr[1] } else { "" }
    $nombre = if ($snmp) { ConvertTo-Texto (Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.1.5.0")[1] } else { "" }
    $esImpresoraMib = $snmp -and [bool](Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.43.10.2.1.4.1.1")
    $mac = "$((Get-NetNeighbor -IPAddress $ip | Select-Object -First 1).LinkLayerAddress)".Replace("-", ":")
    $web = $null; foreach ($wp in @(80, 443, 8080, 8443, 8000)) { if ($abiertos -contains $wp) { $web = Get-HttpInfo $ip $wp; if ($web) { break } } }

    # Tipo
    $tipo = $declarado
    if (-not $tipo) {
        if ($esImpresoraMib -or ($abiertos -contains 9100) -or ($abiertos -contains 515)) { $tipo = "impresora" }
        elseif (($abiertos -contains 554) -or ($abiertos -contains 37777) -or ($abiertos -contains 34567)) { $tipo = "camara" }
        elseif ($descr -match 'switch|catalyst|procurve|aruba|netgear gs|tl-sg') { $tipo = "switch" }
        elseif ($descr -match 'access point|unifi|uap|eap\d|omada|ubiquiti') { $tipo = "access_point" }
        elseif ("$($web.Titulo) $($web.Servidor)" -match 'router|mikrotik|routeros|tp-link|huawei|zte|fiberhome|openwrt') { $tipo = "router" }
        else { $tipo = "otro" }
    }
    $esRed = $tipo -in @("router", "switch", "access_point")

    # Conectividad
    $act = if ($esRed) { "Velocidad y caídas" } elseif ($tipo -in @("camara", "grabador")) { "Imagen en el grabador" } else { "Puertos y cables" }
    if ($ping.Perdida -ge 100 -and -not $abiertos.Count -and -not $snmp) {
        $est = if ($declarado) { "critico" } else { "alerta" }
        [void]$l.Add((New-Ind $act "Responde en la red" "no" "" "sin respuesta → correctivo (F3)" $est "Revisar energía, cable y puerto del switch" "Sin respuesta a ping, puertos ni SNMP."))
    } else {
        $est = if ($ping.Perdida -gt 1) { "alerta" } else { "ok" }
        [void]$l.Add((New-Ind $act "Pérdida de paquetes (10 pings)" $ping.Perdida "%" "> 1 % → alerta" $est "Revisar cable, conector y puerto" $(if ($null -ne $ping.Media) { "Latencia media $($ping.Media) ms" } else { "No responde a ping (puede estar bloqueado)." })))
    }

    # Seguridad de acceso
    $inseguros = @()
    if ($abiertos -contains 23) { $inseguros += "Telnet (23)" }
    if ($abiertos -contains 21) { $inseguros += "FTP (21)" }
    if ($esRed -and ($abiertos -contains 80) -and -not ($abiertos -contains 443)) { $inseguros += "web sin HTTPS (80)" }
    [void]$l.Add((New-Ind "Clave" "Acceso de administración sin cifrar" $(if ($inseguros) { $inseguros -join ", " } else { "ninguno" }) "" "Telnet, FTP o web sin cifrar → alerta" $(if ($inseguros) { "alerta" } else { "ok" }) "Desactivar o cambiar a SSH/HTTPS" "Puertos abiertos: $($abiertos -join ', ')"))
    if ($snmp) {
        $comDef = $Comunidad -in @("public", "private")
        [void]$l.Add((New-Ind "Clave" "SNMP con comunidad «$Comunidad»" "responde" "" "comunidad de fábrica → alerta" $(if ($comDef) { "alerta" } else { "ok" }) "Cambiar la comunidad SNMP o desactivarlo" $descr))
        $up = Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.1.3.0"
        if ($up -and $esRed) {
            $dias = [math]::Round($up[1] / 100 / 86400, 1)
            [void]$l.Add((New-Ind "Velocidad y caídas" "Tiempo encendido" $dias "días" "< 1 día → revisar caídas" $(if ($dias -lt 1) { "alerta" } else { "ok" }) "Revisar cortes de energía o reinicios" "Si se reinicia solo, conectar a UPS o revisar el equipo."))
        }
        if ($esRed) {
            $errs = Get-SnmpWalk -Ip $ip -Raiz "1.3.6.1.2.1.2.2.1.14" -Max 64
            $malos = @($errs.Keys | Where-Object { [long]$errs[$_] -gt 1000 })
            if ($errs.Count) {
                [void]$l.Add((New-Ind "Puertos y conectores de red" "Puertos con errores de recepción" $malos.Count "" "> 1000 errores en un puerto → alerta" $(if ($malos.Count) { "alerta" } else { "ok" }) "Revisar cable y conector; limpiar con limpiador de contactos" "Interfaces revisadas: $($errs.Count). Con errores: $(($malos | ForEach-Object { $_.Split('.')[-1] }) -join ', ')"))
            }
        }
    } else {
        [void]$l.Add((New-Ind "Clave" "SNMP con comunidad «$Comunidad»" "no responde" "" "comunidad de fábrica → alerta" "ok" "" "No expone SNMP con esa comunidad."))
    }
    if ($esRed) {
        [void]$l.Add((New-Ind "Firmware" "Versión de firmware" $(if ($descr) { $descr } else { $null }) "" "versión nueva disponible → actualizar" "no_verificado" "Actualizar si el fabricante publica una versión nueva" "Comparar con la página del fabricante."))
    }

    # Impresoras: suministros, contador y errores
    if ($tipo -eq "impresora") {
        if ($esImpresoraMib) {
            $desc = Get-SnmpWalk -Ip $ip -Raiz "1.3.6.1.2.1.43.11.1.1.6.1" -Max 24
            foreach ($o in $desc.Keys) {
                $idx = $o.Split('.')[-1]
                $nom = ConvertTo-Texto $desc[$o]
                $max = (Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.43.11.1.1.8.1.$idx")[1]
                $niv = (Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.43.11.1.1.9.1.$idx")[1]
                if ($null -ne $niv -and $niv -ge 0 -and $max -gt 0) {
                    $pct = [math]::Round($niv / $max * 100)
                    $est = if ($pct -lt 15 -and $nom -notmatch 'residu|waste|desecho') { "alerta" } else { "ok" }
                    [void]$l.Add((New-Ind "Tinta o tóner" $nom $pct "%" "< 15 % → pedir repuesto" $est "Pedir repuesto" ""))
                } else {
                    $txt = if ($niv -eq -3) { "queda algo (la impresora no da el porcentaje)" } else { "desconocido" }
                    [void]$l.Add((New-Ind "Tinta o tóner" $nom $txt "" "< 15 % → pedir repuesto" "no_verificado" "Pedir repuesto" "Ver el nivel en el panel."))
                }
            }
            $cont = (Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.43.10.2.1.4.1.1")[1]
            [void]$l.Add((New-Ind "Contador de páginas y red" "Contador de páginas" $cont "páginas" "informativo" "ok" "Anotar y comparar con el anterior" ""))
            $eb = (Invoke-Snmp -Ip $ip -Oid "1.3.6.1.2.1.25.3.5.1.2.1")[1]
            $bits = @("poco papel", "sin papel", "poco tóner", "sin tóner", "puerta abierta", "atasco", "fuera de línea", "requiere servicio", "falta bandeja de entrada", "falta bandeja de salida", "falta suministro", "bandeja de salida casi llena", "bandeja de salida llena", "bandeja de entrada vacía", "mantenimiento preventivo vencido")
            $errores = @()
            if ($eb -is [byte[]]) { for ($i = 0; $i -lt [math]::Min($eb.Length * 8, $bits.Count); $i++) { if ($eb[[math]::Floor($i / 8)] -band (0x80 -shr ($i % 8))) { $errores += $bits[$i] } } }
            [void]$l.Add((New-Ind "Panel y atascos" "Errores informados" $(if ($errores) { $errores -join ", " } else { "ninguno" }) "" "atasco, sin papel, puerta abierta, servicio → alerta" $(if ($errores | Where-Object { $_ -notmatch '^poco' }) { "alerta" } else { "ok" }) "Revisar la impresora" ""))
        } else {
            [void]$l.Add((New-Ind "Tinta o tóner" "Nivel de tinta o tóner" $null "%" "< 15 % → pedir repuesto" "no_verificado" "Pedir repuesto" "La impresora no responde SNMP con la comunidad «$Comunidad»: ver en el panel o en su página web."))
        }
    }

    # Camaras y grabadores
    if ($tipo -in @("camara", "grabador")) {
        $rtsp = Test-Rtsp $ip
        $hayWeb = [bool]$web
        $est = if ($rtsp -or $hayWeb -or ($abiertos -contains 37777) -or ($abiertos -contains 34567)) { "ok" } else { "critico" }
        [void]$l.Add((New-Ind "Imagen en el grabador" "Video (RTSP) o servicio responde" $(if ($rtsp) { "RTSP responde" } elseif ($est -eq "ok") { "servicio responde" } else { "no" }) "" "no responde → correctivo (F3)" $est "Revisar energía, cable y configuración" "Confirmar la imagen en el grabador (Nivel 1)."))
        if ($web -and $web.Fecha) {
            try {
                $dif = [math]::Round([math]::Abs(((Get-Date).ToUniversalTime() - [datetime]::Parse($web.Fecha).ToUniversalTime()).TotalSeconds))
                [void]$l.Add((New-Ind "Fecha y hora del grabador" "Desfase de hora" $dif "s" "> 60 s → corregir" $(if ($dif -gt 60) { "alerta" } else { "ok" }) "Corregir la hora o activar NTP" "Según la cabecera de su página web."))
            } catch {}
        } else {
            [void]$l.Add((New-Ind "Fecha y hora del grabador" "Desfase de hora" $null "s" "> 60 s → corregir" "no_verificado" "Corregir la hora" "Comparar la hora del video con la real."))
        }
        [void]$l.Add((New-Ind "Grabación guardada y disco del grabador" "Días de grabación guardados" $null "días" "< 15 → revisar disco" "no_verificado" "Revisar disco y configuración" "Ver en el grabador la grabación más antigua."))
    }

    $eq = [ordered]@{ tipo = $tipo; nombre = $(if ($nombre) { $nombre } elseif ($web.Titulo) { $web.Titulo } else { $ip }); modelo = $descr; direccion = $ip; mac = $mac; servidor_web = "$($web.Servidor)" }
    [void]$equipos.Add([ordered]@{ equipo = $eq; indicadores = @($l); resumen = (Get-Resumen $l) })
}

# ================================================================ internet
Write-Host "[4/5] Internet..." -ForegroundColor Cyan
$l = New-Object System.Collections.ArrayList
$pi = Get-Ping "1.1.1.1" 10
[void]$l.Add((New-Ind "Velocidad y caídas" "Pérdida de paquetes a internet (1.1.1.1)" $pi.Perdida "%" "> 1 % → alerta" $(if ($pi.Perdida -ge 100) { "critico" } elseif ($pi.Perdida -gt 1) { "alerta" } else { "ok" }) "Reportar al proveedor" $(if ($null -ne $pi.Media) { "Latencia media $($pi.Media) ms" } else { "" })))
$sw = [Diagnostics.Stopwatch]::StartNew()
$dnsOk = $true; try { [void][Net.Dns]::GetHostAddresses("www.google.com") } catch { $dnsOk = $false }
$sw.Stop()
[void]$l.Add((New-Ind "Velocidad y caídas" "Resolución DNS" $(if ($dnsOk) { $sw.ElapsedMilliseconds } else { "falla" }) $(if ($dnsOk) { "ms" } else { "" }) "falla → crítico; > 500 ms → alerta" $(if (-not $dnsOk) { "critico" } elseif ($sw.ElapsedMilliseconds -gt 500) { "alerta" } else { "ok" }) "Revisar DNS del router" ""))
if (-not $SinVelocidad) {
    $mbps = $null
    try {
        $bytes = 25000000
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $wc = New-Object Net.WebClient
        $data = $wc.DownloadData("https://speed.cloudflare.com/__down?bytes=$bytes")
        $sw.Stop()
        $mbps = [math]::Round($data.Length * 8 / $sw.Elapsed.TotalSeconds / 1e6, 1)
    } catch {}
    if ($null -ne $mbps) {
        if ($ContratadoMbps -gt 0) {
            $pct = [math]::Round($mbps / $ContratadoMbps * 100)
            [void]$l.Add((New-Ind "Velocidad y caídas" "Velocidad de descarga" $mbps "Mbps" "< 70 % de lo contratado ($ContratadoMbps Mbps) → reportar" $(if ($pct -lt 70) { "alerta" } else { "ok" }) "Reportar al proveedor" "$pct % de lo contratado. Medido desde este equipo: si va por Wi-Fi, repetir por cable."))
        } else {
            [void]$l.Add((New-Ind "Velocidad y caídas" "Velocidad de descarga" $mbps "Mbps" "< 70 % de lo contratado" "no_verificado" "Reportar al proveedor" "Indica -ContratadoMbps para comparar. Medido desde este equipo."))
        }
    } else {
        [void]$l.Add((New-Ind "Velocidad y caídas" "Velocidad de descarga" $null "Mbps" "< 70 % de lo contratado" "no_verificado" "Reportar al proveedor" "No se pudo descargar el archivo de prueba."))
    }
}
[void]$equipos.Add([ordered]@{ equipo = [ordered]@{ tipo = "internet"; nombre = "Conexión a internet"; direccion = $gw }; indicadores = @($l); resumen = (Get-Resumen $l) })

# ================================================================ salida
Write-Host "[5/5] Generando reporte..." -ForegroundColor Cyan
$todos = @($equipos | ForEach-Object { $_.indicadores })
$resumen = Get-Resumen $todos
$codigo = if ($resumen.critico) { 2 } elseif ($resumen.alerta) { 1 } else { 0 }
$doc = [ordered]@{
    esquema     = "audit-kit/inspeccion@1"
    herramienta = "NetworkDiagnosis/Red"
    version     = $Version
    fecha       = $now.ToString("yyyy-MM-ddTHH:mm:sszzz")
    nivel       = "N2"
    origen      = [ordered]@{ equipo = $env:COMPUTERNAME; direccion = $miIp; puerta_enlace = $gw; subred = $Subred }
    resumen     = $resumen
    equipos     = @($equipos)
}
if (-not $OutputPath) { $OutputPath = [Environment]::GetFolderPath("Desktop"); if (-not $OutputPath -or -not (Test-Path $OutputPath)) { $OutputPath = $env:USERPROFILE } }
if (-not $OutputPath) { $OutputPath = (Get-Location).Path }
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
$base = Join-Path $OutputPath ("Inspeccion_Red_{0:yyyyMMdd-HHmm}" -f $now)
$utf8 = New-Object Text.UTF8Encoding $false
[IO.File]::WriteAllText("$base.json", ($doc | ConvertTo-Json -Depth 8), $utf8)

if (-not $JsonOnly) {
    $etq = @{ ok = "OK"; alerta = "Alerta"; critico = "Crítico"; no_verificado = "No verificado"; no_aplica = "No aplica" }
    $cards = ""
    foreach ($k in @("critico", "alerta", "ok", "no_verificado")) { $cards += "<div class='card s-$k'><span>$($etq[$k])</span><b>$($resumen[$k])</b></div>" }
    $cuerpo = ""
    foreach ($e in $equipos) {
        $q = $e.equipo
        $filas = ""
        foreach ($i in $e.indicadores) {
            $v = if ($null -eq $i.valor -or "$($i.valor)" -eq "") { "—" } else { "$(Esc $i.valor) $(Esc $i.unidad)" }
            $filas += "<tr class='e-$($i.estado)'><td class='m'>$(Esc $i.actividad)</td><td>$(Esc $i.indicador)</td><td class='v'>$v</td><td><span class='b $($i.estado)'>$($etq[$i.estado])</span></td><td class='m'>$(Esc $i.umbral)</td><td>$(if ($i.estado -in @('alerta','critico')) { '<strong>' + (Esc $i.accion) + '</strong><br>' })<span class='m'>$(Esc $i.detalle)</span></td></tr>"
        }
        $cuerpo += "<h2>$(Esc $q.nombre) <small>$(Esc $q.tipo) · $(Esc $q.direccion) $(Esc $q.mac)</small></h2>$(if ($q.modelo) { "<p class='m'>$(Esc $q.modelo)</p>" })<div class='tbl'><table><thead><tr><th>Actividad</th><th>Indicador</th><th>Valor</th><th>Estado</th><th>Umbral</th><th>Acción / detalle</th></tr></thead><tbody>$filas</tbody></table></div>"
    }
    $html = @"
<!DOCTYPE html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Inspección de red - $($now.ToString("yyyy-MM-dd"))</title>
<style>
:root{--bg:#0f172a;--card:#1e293b;--bd:#334155;--tx:#f8fafc;--m:#94a3b8;--ac:#38bdf8;--ok:#22c55e;--al:#eab308;--cr:#ef4444;--nv:#a78bfa}
*{box-sizing:border-box;margin:0;padding:0;font-family:'Segoe UI',Tahoma,sans-serif}
body{background:var(--bg);color:var(--tx);padding:24px;line-height:1.45;font-size:14px}
h1{color:var(--ac);font-size:22px}h2{color:var(--ac);font-size:17px;margin:26px 0 6px;border-bottom:1px solid var(--bd);padding-bottom:6px}h2 small{color:var(--m);font-size:12px;font-weight:400}
.sub{color:var(--m);margin:4px 0 18px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:8px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:8px;padding:10px 14px}.card span{display:block;color:var(--m);font-size:12px}.card b{font-size:24px}
.s-critico b{color:var(--cr)}.s-alerta b{color:var(--al)}.s-ok b{color:var(--ok)}.s-no_verificado b{color:var(--nv)}
.tbl{overflow-x:auto}table{width:100%;border-collapse:collapse;background:var(--card);margin-top:6px}
th{text-align:left;color:var(--m);font-size:12px;padding:8px;border-bottom:1px solid var(--bd)}td{padding:8px;border-bottom:1px solid var(--bd);vertical-align:top;overflow-wrap:anywhere}
td.v{font-weight:600}.m{color:var(--m);font-size:12px}
.b{display:inline-block;padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700;white-space:nowrap;border:1px solid}
.b.ok{color:var(--ok)}.b.alerta{color:var(--al)}.b.critico{color:var(--cr)}.b.no_verificado{color:var(--nv)}.b.no_aplica{color:var(--m)}
tr.e-critico{background:rgba(239,68,68,.10)}tr.e-alerta{background:rgba(234,179,8,.07)}
.pie{color:var(--m);font-size:12px;margin-top:24px;text-align:center}
@media print{body{background:#fff;color:#000;padding:0}:root{--card:#fff;--bd:#ccc;--tx:#000;--m:#555;--ac:#0b4a6f}tr{break-inside:avoid}}
</style></head><body>
<h1>Inspección de equipos de red</h1>
<p class="sub">Desde $(Esc $env:COMPUTERNAME) ($(Esc $miIp)) · puerta de enlace $(Esc $gw) · $($now.ToString("yyyy-MM-dd HH:mm")) · NetworkDiagnosis $Version</p>
<div class="cards">$cards</div>
$cuerpo
<p class="pie">Solo se lee lo que los equipos publican (no se prueban claves). Lo físico (polvo, cables, óxido, luces) se revisa en el Nivel 1. JSON: $(Esc (Split-Path "$base.json" -Leaf))</p>
</body></html>
"@
    [IO.File]::WriteAllText("$base.html", $html, $utf8)
}

Write-Host ""
Write-Host ("Equipos: {0} · {1} crítico(s), {2} alerta(s), {3} ok, {4} no verificado(s)" -f $equipos.Count, $resumen.critico, $resumen.alerta, $resumen.ok, $resumen.no_verificado) -ForegroundColor $(if ($codigo -eq 2) { "Red" } elseif ($codigo -eq 1) { "Yellow" } else { "Green" })
foreach ($e in $equipos) { foreach ($i in @($e.indicadores | Where-Object { $_.estado -in @("critico", "alerta") })) { Write-Host (" - {0} [{1}] {2}: {3} {4} -> {5}" -f $e.equipo.direccion, $i.estado, $i.indicador, $i.valor, $i.unidad, $i.accion) } }
Write-Host "JSON: $base.json"
if (-not $JsonOnly) { Write-Host "HTML: $base.html"; if (-not $NoOpen) { Start-Process "$base.html" } }
exit $codigo
