<#
  StreamproofDetector.ps1
  Detecta ventanas ocultas a la captura (streamproof) y archivos que usan esa API.

  Modo 1 (en vivo, por defecto): recorre todas las ventanas de nivel superior y
  pregunta a Windows su "display affinity". Un cheat streamproof llama a
  SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE | WDA_MONITOR) y eso queda
  registrado en la ventana: se lee con GetWindowDisplayAffinity desde cualquier proceso.

  Modo 2 (estatico): -Path <archivo/carpeta> busca la API en EXE/DLL/JAR (incluye
  las DLL nativas metidas dentro de un .jar).

  Uso:
    powershell -ExecutionPolicy Bypass -File StreamproofDetector.ps1
    powershell -ExecutionPolicy Bypass -File StreamproofDetector.ps1 -Path C:\Users\x\Downloads
    ... -ShowOverlays   (lista tambien overlays click-through siempre encima)
#>
param(
    [string[]]$Path,
    [switch]$ShowOverlays
)

Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class SPD {
    public delegate bool EnumProc(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb, IntPtr l);
    [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] static extern int GetWindowLong(IntPtr h, int i);

    public class Win {
        public long Handle; public uint Pid; public uint Affinity; public bool Visible;
        public string Title; public string Class; public long ExStyle;
    }

    public static List<Win> Scan() {
        var list = new List<Win>();
        EnumWindows((h, l) => {
            uint aff; GetWindowDisplayAffinity(h, out aff);
            uint pid; GetWindowThreadProcessId(h, out pid);
            var t = new StringBuilder(256); GetWindowText(h, t, 256);
            var c = new StringBuilder(256); GetClassName(h, c, 256);
            list.Add(new Win {
                Handle = h.ToInt64(), Pid = pid, Affinity = aff, Visible = IsWindowVisible(h),
                Title = t.ToString(), Class = c.ToString(),
                ExStyle = (long)(uint)GetWindowLong(h, -20)
            });
            return true;
        }, IntPtr.Zero);
        return list;
    }
}
'@

function Get-ProcInfo([uint32]$ProcessId) {
    $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    $exe = $null; try { $exe = $p.Path } catch {}
    $sig = 'n/a'
    if ($exe -and (Test-Path -LiteralPath $exe)) {
        $s = Get-AuthenticodeSignature -LiteralPath $exe
        $sig = if ($s.Status -eq 'Valid') { "Firmado: $($s.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1')" } else { "SIN FIRMA VALIDA ($($s.Status))" }
    }
    [pscustomobject]@{ Name = $p.ProcessName; Path = $exe; Signature = $sig }
}

function Format-Affinity([uint32]$a) {
    switch ($a) {
        0x11 { 'WDA_EXCLUDEFROMCAPTURE (invisible en captura)' }
        0x01 { 'WDA_MONITOR (sale en negro en captura)' }
        default { ('0x{0:X}' -f $a) }
    }
}

# ---------------- Modo estatico ----------------
function Test-Bytes([byte[]]$b) {
    $hits = @()
    $ascii = [Text.Encoding]::ASCII.GetString($b)
    $uni   = [Text.Encoding]::Unicode.GetString($b)
    foreach ($s in 'SetWindowDisplayAffinity', 'NtUserSetWindowDisplayAffinity', 'WDA_EXCLUDEFROMCAPTURE') {
        if ($ascii.Contains($s) -or $uni.Contains($s)) { $hits += $s }
    }
    $hits
}

if ($Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $files = foreach ($p in $Path) {
        if (Test-Path -LiteralPath $p -PathType Container) {
            Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -in '.exe', '.dll', '.jar', '.zip', '.sys', '.bin', '.ps1', '.py', '.ahk' }
        } else { Get-Item -LiteralPath $p }
    }
    $found = 0
    foreach ($f in $files) {
        try {
            $hits = @()
            if ($f.Extension -eq '.jar' -or $f.Extension -eq '.zip') {
                $zip = [IO.Compression.ZipFile]::OpenRead($f.FullName)
                foreach ($e in $zip.Entries) {
                    if ($e.Length -eq 0 -or $e.Length -gt 64MB) { continue }
                    $ms = New-Object IO.MemoryStream; $st = $e.Open(); $st.CopyTo($ms); $st.Close()
                    $h = Test-Bytes $ms.ToArray()
                    if ($h) { $hits += ($h | ForEach-Object { "$_  [dentro: $($e.FullName)]" }) }
                }
                $zip.Dispose()
            } else {
                if ($f.Length -gt 256MB) { continue }
                $hits = Test-Bytes ([IO.File]::ReadAllBytes($f.FullName))
            }
            if ($hits) {
                $found++
                Write-Host "[!] $($f.FullName)" -ForegroundColor Red
                $hits | ForEach-Object { Write-Host "      $_" -ForegroundColor Yellow }
            }
        } catch { Write-Host "[?] No se pudo leer $($f.FullName): $($_.Exception.Message)" -ForegroundColor DarkGray }
    }
    Write-Host ""
    Write-Host "Archivos revisados: $(@($files).Count)  |  Con API de streamproof: $found"
    Write-Host "Nota: si el cheat ofusca/cifra sus strings o resuelve la API por hash, no aparecera aqui; usa el modo en vivo con el cheat abierto." -ForegroundColor DarkGray
    return
}

# ---------------- Modo en vivo ----------------
$wins = [SPD]::Scan()
$hidden = $wins | Where-Object { $_.Affinity -ne 0 }

Write-Host "Ventanas revisadas: $($wins.Count)" -ForegroundColor Cyan
Write-Host ""
if (-not $hidden) {
    Write-Host "No hay ninguna ventana con proteccion anti-captura ahora mismo." -ForegroundColor Green
} else {
    Write-Host "VENTANAS OCULTAS A LA CAPTURA (streamproof):" -ForegroundColor Red
    foreach ($w in $hidden) {
        $pi = Get-ProcInfo $w.Pid
        Write-Host ""
        Write-Host ("  Proceso : {0} (PID {1})" -f $pi.Name, $w.Pid) -ForegroundColor Yellow
        Write-Host ("  Ruta    : {0}" -f $pi.Path)
        Write-Host ("  Firma   : {0}" -f $pi.Signature)
        Write-Host ("  Modo    : {0}" -f (Format-Affinity $w.Affinity))
        Write-Host ("  Titulo  : '{0}'  Clase: {1}  Visible: {2}  HWND: 0x{3:X}" -f $w.Title, $w.Class, $w.Visible, $w.Handle)
    }
    Write-Host ""
    Write-Host "Ojo: algunas apps legitimas tambien lo usan (gestores de contrasenas, apps bancarias," -ForegroundColor DarkGray
    Write-Host "Teams/Zoom con proteccion de contenido). Revisa la ruta y la firma." -ForegroundColor DarkGray
}

if ($ShowOverlays) {
    # WS_EX_TOPMOST 0x8 | WS_EX_TRANSPARENT 0x20 | WS_EX_LAYERED 0x80000 = overlay click-through
    $ov = $wins | Where-Object { $_.Visible -and (($_.ExStyle -band 0x80028) -eq 0x80028) }
    Write-Host ""
    Write-Host "OVERLAYS click-through siempre encima (tipico de menus externos ImGui; tambien Discord/NVIDIA/Steam):" -ForegroundColor Cyan
    foreach ($w in $ov) {
        $pi = Get-ProcInfo $w.Pid
        Write-Host ("  {0} (PID {1})  '{2}'  [{3}]  {4}" -f $pi.Name, $w.Pid, $w.Title, $w.Class, $pi.Path)
    }
}
