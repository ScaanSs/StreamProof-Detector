<#
  StreamproofDetector.ps1  v2
  Detecta cheats/clickers con streamproof y las formas tipicas de esquivar la deteccion.

  EN VIVO (por defecto), con el cheat abierto:
    1. Display affinity: ventanas con WDA_EXCLUDEFROMCAPTURE / WDA_MONITOR (invisibles
       o negras en OBS, Discord, AnyDesk, capturas). Se revisan TODOS los escritorios,
       no solo el visible, y tambien las ventanas ocultas.
    2. Ventanas secuestradas: affinity puesta en procesos que nunca la usan (explorer,
       NVIDIA overlay, Discord, Steam, javaw...) = cheat inyectado dibujando ahi.
    3. Procesos disfrazados: nombre de proceso de Windows (SearchFilterHost, svchost...)
       ejecutado fuera de System32.
    4. Ocultos de la barra de tareas (WS_EX_TOOLWINDOW), overlays click-through siempre
       encima, ventanas "cloaked" por DWM y ventanas con transparencia total.
    5. Ejecutable empaquetado/protegido (VMProtect, Themida, UPX...) y strings de menus
       de cheat ("Recording Proof", "Hide From Taskbar", "Right Clicker"...).
    6. DLL sin firmar inyectadas en Minecraft (javaw) o en los grabadores (OBS,
       Discord, NVIDIA, Medal) para tapar la captura desde dentro.
    7. -Watch <seg>: vigila durante N segundos y avisa si alguna ventana activa el
       streamproof en ese rato (pilla a quien lo enciende/apaga con una tecla).

  ESTATICO: -Path <archivo/carpeta> analiza EXE/DLL/JAR sin ejecutarlos (API de
  streamproof, empaquetado, nombre disfrazado y strings de cheat).

  Uso:
    powershell -ExecutionPolicy Bypass -File StreamproofDetector.ps1
    powershell -ExecutionPolicy Bypass -File StreamproofDetector.ps1 -Watch 30
    powershell -ExecutionPolicy Bypass -File StreamproofDetector.ps1 -Path C:\Users\x\Downloads
  Desde CMD sin descargar:
    powershell -NoProfile -ExecutionPolicy Bypass -Command "irm 'https://raw.githubusercontent.com/ScaanSs/StreamProof-Detector/main/StreamproofDetector.ps1' | iex"
#>
param(
    [string[]]$Path,
    [int]$Watch = 0,
    [switch]$ShowOverlays,   # v1 compatibility: overlays are always analysed now
    [switch]$All             # also list low-score processes
)

# A neutral console title: some cheats look for the detector's window and switch off.
try { $Host.UI.RawUI.WindowTitle = 'Windows PowerShell' } catch {}

Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;

public static class SPD {
    public delegate bool EnumWinProc(IntPtr h, IntPtr l);
    [UnmanagedFunctionPointer(CallingConvention.Winapi, CharSet = CharSet.Unicode)]
    public delegate bool EnumDeskProc(string name, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWinProc cb, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumDesktopWindows(IntPtr desk, EnumWinProc cb, IntPtr l);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern bool EnumDesktops(IntPtr winsta, EnumDeskProc cb, IntPtr l);
    [DllImport("user32.dll")] static extern IntPtr GetProcessWindowStation();
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr OpenDesktop(string name, uint flags, bool inherit, uint access);
    [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr h);
    [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(IntPtr h, out uint a);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongW")] static extern int GetWindowLong(IntPtr h, int i);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] static extern bool GetLayeredWindowAttributes(IntPtr h, out uint key, out byte alpha, out uint flags);
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr h, int attr, out int val, int size);
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder s, ref int size);

    // Path of any process, also elevated ones from a non-admin console (PROCESS_QUERY_LIMITED_INFORMATION).
    public static string ProcPath(uint pid) {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return null;
        try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : null; }
        finally { CloseHandle(h); }
    }

    public class Win {
        public long Handle; public uint Pid; public uint Affinity; public bool Visible; public string Desktop;
        public string Title; public string Class; public long ExStyle; public long Style;
        public int Cloaked; public int Alpha = 255; public int W, H;
    }

    static Win Read(IntPtr h, string desk) {
        var w = new Win { Handle = h.ToInt64(), Desktop = desk };
        uint aff; GetWindowDisplayAffinity(h, out aff); w.Affinity = aff;
        uint pid; GetWindowThreadProcessId(h, out pid); w.Pid = pid;
        w.Visible = IsWindowVisible(h);
        var t = new StringBuilder(256); GetWindowText(h, t, 256); w.Title = t.ToString();
        var c = new StringBuilder(256); GetClassName(h, c, 256); w.Class = c.ToString();
        w.ExStyle = (long)(uint)GetWindowLong(h, -20);
        w.Style = (long)(uint)GetWindowLong(h, -16);
        int cl = 0; try { DwmGetWindowAttribute(h, 14, out cl, 4); } catch { } w.Cloaked = cl;   // DWMWA_CLOAKED
        if ((w.ExStyle & 0x80000) != 0) {   // WS_EX_LAYERED
            uint key, flags; byte a;
            if (GetLayeredWindowAttributes(h, out key, out a, out flags) && (flags & 2) != 0) w.Alpha = a;   // LWA_ALPHA
        }
        RECT r; if (GetWindowRect(h, out r)) { w.W = r.R - r.L; w.H = r.B - r.T; }
        return w;
    }

    // Top-level windows of every desktop in this window station (a cheat can live on a desktop you don't see).
    public static List<Win> Scan() {
        var list = new List<Win>();
        var seen = new HashSet<long>();
        // Desktop by desktop first, so every window is labelled with the desktop it really lives on.
        foreach (var d in Desktops()) {
            IntPtr hd = OpenDesktop(d, 0, false, 0x0041);   // DESKTOP_READOBJECTS | DESKTOP_ENUMERATE
            if (hd == IntPtr.Zero) continue;
            try { EnumDesktopWindows(hd, (h, l) => { if (seen.Add(h.ToInt64())) list.Add(Read(h, d)); return true; }, IntPtr.Zero); }
            finally { CloseDesktop(hd); }
        }
        // Safety net: anything the desktop enumeration could not open.
        EnumWindows((h, l) => { if (seen.Add(h.ToInt64())) list.Add(Read(h, "Default")); return true; }, IntPtr.Zero);
        return list;
    }

    public static List<string> Desktops() {
        var desks = new List<string>();
        try { EnumDesktops(GetProcessWindowStation(), (n, l) => { desks.Add(n); return true; }, IntPtr.Zero); } catch { }
        return desks;
    }

    // ---- PE: sections with entropy and number of imported functions (static, never executes) ----
    public class PeInfo { public bool Ok; public string Sections = ""; public double MaxEntropy; public int Imports; public bool OddSections; public bool HighEntropyBig; }

    static double Entropy(byte[] b, int off, int len) {
        if (len <= 0) return 0;
        var cnt = new int[256];
        for (int i = off; i < off + len && i < b.Length; i++) cnt[b[i]]++;
        double e = 0;
        foreach (var c in cnt) if (c > 0) { double p = (double)c / len; e -= p * Math.Log(p, 2); }
        return e;
    }

    public static PeInfo Pe(string path) {
        var r = new PeInfo();
        try {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length < 1024 || fi.Length > 300L * 1024 * 1024) return r;
            byte[] b = File.ReadAllBytes(path);
            if (b[0] != 'M' || b[1] != 'Z') return r;
            int pe = BitConverter.ToInt32(b, 0x3C);
            if (pe <= 0 || pe + 24 > b.Length || BitConverter.ToUInt32(b, pe) != 0x4550) return r;
            int nsec = BitConverter.ToUInt16(b, pe + 6);
            int optSize = BitConverter.ToUInt16(b, pe + 20);
            int opt = pe + 24;
            bool pe64 = BitConverter.ToUInt16(b, opt) == 0x20B;
            int dirs = opt + (pe64 ? 112 : 96);
            uint impRva = BitConverter.ToUInt32(b, dirs + 8);
            int sec = opt + optSize;
            var std = new HashSet<string> { ".text", ".rdata", ".data", ".pdata", ".rsrc", ".reloc", ".idata", ".edata", ".tls", ".bss", ".crt", ".didat", "CODE", "DATA", ".gfids", ".00cfg", ".fptable", "_RDATA", ".xdata", ".CRT", ".orpc", ".retplne", ".voltbl" };
            var sb = new StringBuilder();
            var secs = new List<int[]>();
            for (int i = 0; i < nsec; i++) {
                int s = sec + i * 40;
                string name = Encoding.ASCII.GetString(b, s, 8).TrimEnd('\0');
                int vsz = BitConverter.ToInt32(b, s + 8), va = BitConverter.ToInt32(b, s + 12);
                int rsz = BitConverter.ToInt32(b, s + 16), rptr = BitConverter.ToInt32(b, s + 20);
                secs.Add(new[] { va, Math.Max(vsz, rsz), rptr });
                double e = (rsz > 0 && rptr > 0 && rptr + rsz <= b.Length) ? Entropy(b, rptr, rsz) : 0;
                if (e > r.MaxEntropy) r.MaxEntropy = e;
                if (e > 7.2 && rsz > 200 * 1024) r.HighEntropyBig = true;
                if (!std.Contains(name) && rsz > 0) r.OddSections = true;
                sb.Append(name).Append('(').Append(e.ToString("0.0")).Append(") ");
            }
            r.Sections = sb.ToString().Trim();
            // Count imported functions (thunks) across all import descriptors.
            Func<uint, int> off = rva => {
                foreach (var s in secs) if (rva >= s[0] && rva < s[0] + s[1]) return (int)(rva - s[0] + s[2]);
                return -1;
            };
            int d = off(impRva);
            int count = 0;
            for (int k = 0; d > 0 && k < 512 && d + 20 <= b.Length; k++, d += 20) {
                uint oft = BitConverter.ToUInt32(b, d), ft = BitConverter.ToUInt32(b, d + 16);
                if (oft == 0 && ft == 0) break;
                int t = off(oft != 0 ? oft : ft);
                for (int j = 0; t > 0 && j < 4096 && t + 8 <= b.Length; j++) {
                    ulong v = pe64 ? BitConverter.ToUInt64(b, t) : BitConverter.ToUInt32(b, t);
                    if (v == 0) break;
                    count++; t += pe64 ? 8 : 4;
                }
            }
            r.Imports = count;
            r.Ok = true;
        } catch { }
        return r;
    }
}
'@

# ============================================================ helpers

$WinDir = $env:windir.ToLower()
$sigCache = @{}
function Get-Sig([string]$file) {
    if (-not $file) { return $null }
    if ($sigCache.ContainsKey($file)) { return $sigCache[$file] }
    $r = [pscustomobject]@{ Valid = $false; Signer = ''; Status = 'n/a' }
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop
        $r.Status = "$($s.Status)"
        if ($s.Status -eq 'Valid') { $r.Valid = $true; $r.Signer = ($s.SignerCertificate.Subject -replace '^CN="?([^,"]+)"?.*', '$1') }
    } catch {}
    $sigCache[$file] = $r
    return $r
}

# Windows process names that cheats copy to blend in (normalised: lower case, no extension, no " (1)").
$WinNames = 'searchfilterhost','searchprotocolhost','searchindexer','searchhost','svchost','csrss','lsass','winlogon','services','smss',
            'wininit','explorer','dwm','conhost','runtimebroker','taskhostw','sihost','ctfmon','dllhost','rundll32','spoolsv','fontdrvhost',
            'audiodg','wmiprvse','backgroundtaskhost','startmenuexperiencehost','shellexperiencehost','textinputhost','securityhealthservice',
            'msmpeng','smartscreen','applicationframehost','systemsettings','lockapp','wudfhost','dashost','unsecapp','taskmgr','regedit','notepad'
function Get-NormName([string]$n) { (($n -replace '\.exe$', '') -replace '\s*\(\d+\)$', '' -replace '[\s_\-]', '').ToLower() }

# Processes that never set display affinity themselves: if one of their windows has it, something was injected.
$HostNames = 'explorer','svchost','conhost','dwm','rundll32','dllhost','notepad','javaw','java','nvidia share','nvcontainer','nvoverlay',
             'discord','discordcanary','discordptb','steam','steamwebhelper','gameoverlayui','gameoverlayui64','medal','obs64','obs32',
             'streamlabs obs','gamebar','gamebarftserver','xboxgamebar','overwolf','lunarclient','badlion client','feather launcher'
# Interpreters: signed by Microsoft/Python/etc. but they run whatever script they are given (AHK, Python, PS clickers).
$Interpreters = 'powershell','pwsh','powershell_ise','python','pythonw','py','autohotkey','autohotkey32','autohotkey64','autohotkeyu64','autohotkeyux',
                'wscript','cscript','mshta','node','electron','java','javaw','cmd'
# Recorders / overlays that a cheat can inject into to blank its own window out of the capture.
$RecorderNames = 'obs64','obs32','streamlabs obs','discord','discordcanary','discordptb','nvidia share','medal','gamebar','gamebarftserver','anydesk','xsplit.core'

# Text found in clicker / cheat menus.
# Only phrases that legit programs don't use (generic words like "Reach" or "Velocity" gave false positives).
$CheatStrings = 'Recording Proof','Stream Proof','Streamproof','StreamProof','Hide From Taskbar','Hide from taskbar','Self Destruct','Self-Destruct',
                'SelfDestruct','Right Clicker','Left Clicker','Autoclicker','AutoClicker','Auto Clicker','Blockhit','Break Blocks',
                'CPS Spike','AimAssist','Aim Assist','Triggerbot','TriggerBot','Bridge Assist','Fast Place','Minecraft version found'
$ApiStrings = 'SetWindowDisplayAffinity','NtUserSetWindowDisplayAffinity','WDA_EXCLUDEFROMCAPTURE'

function Test-UserPath([string]$p) {
    if (-not $p) { return $false }
    $l = $p.ToLower()
    return ($l -match '\\(downloads|descargas|desktop|escritorio|documents|documentos|temp|appdata\\local\\temp|onedrive)\\') -or
           ($l -match '\\appdata\\') -or ($l -notmatch '^[a-z]:\\(program files|windows|programdata)')
}

$strCache = @{}
function Get-FileStrings([string]$file) {
    if (-not $file) { return @() }
    if ($strCache.ContainsKey($file)) { return $strCache[$file] }
    $hits = New-Object System.Collections.Generic.List[string]
    try {
        $fi = Get-Item -LiteralPath $file -ErrorAction Stop
        if ($fi.Length -le 150MB) {
            $b = [IO.File]::ReadAllBytes($file)
            $a = [Text.Encoding]::ASCII.GetString($b); $u = [Text.Encoding]::Unicode.GetString($b)
            foreach ($s in $ApiStrings) { if ($a.Contains($s) -or $u.Contains($s)) { $hits.Add("API:$s") } }
            foreach ($s in $CheatStrings) { if ($a.Contains($s) -or $u.Contains($s)) { $hits.Add($s) } }
            if ($a.Contains('ImGui') -or $u.Contains('ImGui') -or $a.Contains('imgui')) { $hits.Add('ImGui') }
            # Writes into other processes + reads keys / fakes clicks: clickers and injectors.
            if ($a.Contains('WriteProcessMemory') -and ($a.Contains('GetAsyncKeyState') -or $a.Contains('SendInput') -or $a.Contains('mouse_event'))) { $hits.Add('MEM') }
        }
    } catch {}
    $r = @($hits | Select-Object -Unique)
    $strCache[$file] = $r
    return $r
}

function Format-Affinity([uint32]$a) {
    switch ($a) { 0x11 { 'WDA_EXCLUDEFROMCAPTURE (invisible en captura)' } 0x01 { 'WDA_MONITOR (negra en captura)' } default { ('0x{0:X}' -f $a) } }
}

# ============================================================ static mode

if ($Path) {
    Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
    $exts = '.exe', '.dll', '.jar', '.zip', '.sys', '.bin', '.scr', '.ps1', '.py', '.ahk'
    $files = foreach ($p in $Path) {
        if (Test-Path -LiteralPath $p -PathType Container) {
            Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $exts -contains $_.Extension.ToLower() }
        } else { Get-Item -LiteralPath $p -ErrorAction SilentlyContinue }
    }
    $found = 0
    foreach ($f in $files) {
        $reasons = New-Object System.Collections.Generic.List[string]
        $score = 0
        try {
            if ($f.Extension -eq '.jar' -or $f.Extension -eq '.zip') {
                $zip = [IO.Compression.ZipFile]::OpenRead($f.FullName)
                foreach ($e in $zip.Entries) {
                    if ($e.Length -eq 0 -or $e.Length -gt 64MB) { continue }
                    $ms = New-Object IO.MemoryStream; $st = $e.Open(); $st.CopyTo($ms); $st.Close()
                    $b = $ms.ToArray(); $a = [Text.Encoding]::ASCII.GetString($b); $u = [Text.Encoding]::Unicode.GetString($b)
                    foreach ($s in $ApiStrings) { if ($a.Contains($s) -or $u.Contains($s)) { $reasons.Add("API de streamproof '$s' dentro de $($e.FullName)"); $score += 60 } }
                }
                $zip.Dispose()
            } else {
                $hits = Get-FileStrings $f.FullName
                foreach ($h in $hits) {
                    if ($h -like 'API:*') { $reasons.Add("Usa la API de streamproof: $($h.Substring(4))"); $score += 60 }
                }
                $cs = @($hits | Where-Object { $_ -notlike 'API:*' -and $_ -ne 'ImGui' -and $_ -ne 'MEM' })
                if ($cs.Count) { $reasons.Add("Textos de menu de cheat: $($cs -join ', ')"); $score += [Math]::Min(45, 15 * $cs.Count) }
                if ($hits -contains 'MEM') { $reasons.Add('Escribe en la memoria de otros procesos y lee teclas / simula clics (clicker o inyector)'); $score += 25 }
                if ($hits -contains 'ImGui' -and $cs.Count) { $reasons.Add('Interfaz ImGui (tipica de cheats externos)'); $score += 10 }
                if ($f.Extension -eq '.exe' -or $f.Extension -eq '.dll' -or $f.Extension -eq '.sys') {
                    $pe = [SPD]::Pe($f.FullName)
                    if ($pe.Ok -and ($pe.HighEntropyBig -or ($pe.OddSections -and $pe.MaxEntropy -gt 7.0) -or ($pe.Imports -gt 0 -and $pe.Imports -lt 15 -and $f.Length -gt 1MB))) {
                        $reasons.Add("Empaquetado/protegido (oculta sus APIs): imports=$($pe.Imports), secciones: $($pe.Sections)"); $score += 25
                    }
                    if ($WinNames -contains (Get-NormName $f.Name) -and $f.FullName.ToLower() -notlike "$WinDir*") {
                        $reasons.Add("Nombre de proceso de Windows fuera de System32 ($($f.Name))"); $score += 40
                    }
                    $sig = Get-Sig $f.FullName
                    if (-not $sig.Valid -and $score -gt 0) { $reasons.Add('Sin firma digital valida') ; $score += 5 }
                }
            }
        } catch { Write-Host "[?] No se pudo leer $($f.FullName): $($_.Exception.Message)" -ForegroundColor DarkGray; continue }
        # Packed alone (many legit SS tools are packed or single-file .NET) stays below the bar unless -All.
        if ($score -ge 40 -or ($All -and $score -ge 25)) {
            $found++
            $lvl = if ($score -ge 60) { 'ALTO' } elseif ($score -ge 40) { 'MEDIO' } else { 'BAJO' }
            $col = if ($score -ge 60) { 'Red' } elseif ($score -ge 40) { 'Yellow' } else { 'DarkYellow' }
            Write-Host ("[{0} {1}] {2}" -f $lvl, $score, $f.FullName) -ForegroundColor $col
            $reasons | ForEach-Object { Write-Host "      - $_" }
        }
    }
    Write-Host ""
    Write-Host "Archivos revisados: $(@($files).Count)  |  Sospechosos: $found"
    Write-Host "Solo se muestran MEDIO y ALTO (-All para ver tambien BAJO). Ojo: las tools de SS que detectan cheats" -ForegroundColor DarkGray
    Write-Host "contienen nombres de cheats y pueden salir aqui. Un exe empaquetado esconde su API: si sale, usa el modo en vivo." -ForegroundColor DarkGray
    return
}

# ============================================================ live mode

$self = $PID
$parent = $null
try { $parent = (Get-CimInstance Win32_Process -Filter "ProcessId=$PID" -ErrorAction Stop).ParentProcessId } catch {}

Write-Host "StreamproofDetector v2  -  analizando ventanas y procesos..." -ForegroundColor Cyan
$desks = [SPD]::Desktops()
$wins = [SPD]::Scan()

# -Watch: poll affinity for N seconds and remember any window that turned it on at some point.
$seenAff = @{}
foreach ($w in $wins) { if ($w.Affinity -ne 0) { $seenAff[$w.Handle] = $w } }
if ($Watch -gt 0) {
    Write-Host "Vigilando $Watch s: pide que use el PC con normalidad (abrir menus, teclas...)." -ForegroundColor Cyan
    $end = (Get-Date).AddSeconds($Watch)
    while ((Get-Date) -lt $end) {
        foreach ($w in [SPD]::Scan()) { if ($w.Affinity -ne 0 -and -not $seenAff.ContainsKey($w.Handle)) { $seenAff[$w.Handle] = $w; Write-Host "  + streamproof activado ahora: PID $($w.Pid) '$($w.Title)'" -ForegroundColor Red } }
        Start-Sleep -Milliseconds 400
    }
    $wins = [SPD]::Scan()
}

# Per-process evidence.
$procs = @{}
function Add-Ev($procId, [int]$pts, [string]$why) {
    if (-not $procs.ContainsKey($procId)) { $procs[$procId] = [pscustomobject]@{ Pid = $procId; Score = 0; Why = (New-Object System.Collections.Generic.List[string]); Windows = (New-Object System.Collections.Generic.List[object]) } }
    $e = $procs[$procId]
    if (-not $e.Why.Contains($why)) { $e.Score += $pts; $e.Why.Add($why) }
}

$pinfo = @{}
function Get-PInfo([uint32]$procId) {
    if ($pinfo.ContainsKey($procId)) { return $pinfo[$procId] }
    $p = Get-Process -Id $procId -ErrorAction SilentlyContinue
    $exe = [SPD]::ProcPath($procId)
    if (-not $exe) { try { $exe = $p.Path } catch {} }
    $o = [pscustomobject]@{ Name = $(if ($p) { $p.ProcessName } else { '?' }); Path = $exe; Sig = (Get-Sig $exe); Proc = $p }
    $pinfo[$procId] = $o
    return $o
}

foreach ($w in $wins) {
    if ($w.Pid -eq $self -or $w.Pid -eq $parent -or $w.Pid -eq 0) { continue }
    $affNow = $w.Affinity -ne 0
    $affBefore = $seenAff.ContainsKey($w.Handle)
    $toolwin = ($w.ExStyle -band 0x80) -ne 0          # WS_EX_TOOLWINDOW: not in taskbar / Alt+Tab
    $appwin = ($w.ExStyle -band 0x40000) -ne 0        # WS_EX_APPWINDOW
    $overlay = ($w.ExStyle -band 0x80028) -eq 0x80028 # LAYERED | TRANSPARENT | TOPMOST
    $cloakApp = ($w.Cloaked -band 1) -ne 0            # cloaked by the app itself
    $bigEnough = $w.W -ge 120 -and $w.H -ge 80
    $otherDesk = $w.Desktop -and @('Default', 'Winlogon', 'Disconnect', 'Screen-saver') -notcontains $w.Desktop
    if (-not ($affNow -or $affBefore -or ($w.Visible -and $bigEnough -and ($toolwin -or $overlay -or $w.Alpha -lt 20)) -or ($cloakApp -and $bigEnough) -or ($otherDesk -and $w.Title))) { continue }

    $pi = Get-PInfo $w.Pid
    $nameN = Get-NormName $pi.Name
    $isHost = $HostNames -contains $pi.Name.ToLower() -or $HostNames -contains $nameN
    $interp = $Interpreters -contains $pi.Name.ToLower()
    $trusted = $pi.Sig.Valid -and -not (Test-UserPath $pi.Path) -and -not $interp

    if ($affNow -or $affBefore) {
        $a = if ($affNow) { $w.Affinity } else { $seenAff[$w.Handle].Affinity }
        $txt = "Ventana oculta a la captura: $(Format-Affinity $a)"
        if (-not $affNow) { $txt += ' (la activo durante la vigilancia y la quito)' }
        if ($w.Desktop -ne 'Default') { $txt += " en el escritorio oculto '$($w.Desktop)'" }
        if ($isHost) { Add-Ev $w.Pid 90 "$txt dentro de $($pi.Name): ese programa nunca lo usa, posible cheat inyectado dibujando en su ventana" }
        elseif ($trusted) { Add-Ev $w.Pid 20 "$txt (programa firmado por $($pi.Sig.Signer); revisa si es legitimo)" }
        else { Add-Ev $w.Pid 70 $txt }
    }
    if ($w.Visible -and $bigEnough -and $toolwin -and -not $appwin -and -not $trusted -and $w.Title) { Add-Ev $w.Pid 20 'Ventana visible escondida de la barra de tareas y de Alt+Tab (WS_EX_TOOLWINDOW)' }
    if ($w.Visible -and $bigEnough -and $overlay -and -not $trusted) { Add-Ev $w.Pid 25 'Overlay transparente siempre encima que deja pasar los clics (menu externo tipo ImGui)' }
    if ($w.Visible -and $bigEnough -and $w.Alpha -lt 20 -and -not $trusted) { Add-Ev $w.Pid 15 "Ventana con transparencia total (alpha $($w.Alpha))" }
    if ($otherDesk -and $w.Title -and -not $trusted) { Add-Ev $w.Pid 35 "Ventana en un escritorio oculto ('$($w.Desktop)'): no se ve en pantalla ni en la captura" }
    if ($cloakApp -and $bigEnough -and -not $trusted -and $w.Title) { Add-Ev $w.Pid 15 'Ventana "cloaked" por la propia app (existe pero DWM no la dibuja)' }
    if ($procs.ContainsKey($w.Pid)) { $procs[$w.Pid].Windows.Add($w) }
}

# Process-level checks: disguised names, packed exes, cheat strings (for every process with a window or in a user folder).
$candidates = @{}
foreach ($k in $procs.Keys) { $candidates[$k] = $true }
foreach ($w in $wins) { if ($w.Visible -and $w.Pid -ne $self -and $w.Pid -ne $parent) { $candidates[$w.Pid] = $true } }
foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
    $exe = $null; try { $exe = $p.Path } catch {}
    if ($exe -and (Test-UserPath $exe)) { $candidates[[uint32]$p.Id] = $true }
}
foreach ($procId in @($candidates.Keys)) {
    if ($procId -eq $self -or $procId -eq $parent) { continue }
    $pi = Get-PInfo $procId
    if (-not $pi.Path) { continue }
    $low = $pi.Path.ToLower()
    $nameN = Get-NormName ([IO.Path]::GetFileName($pi.Path))
    if ($WinNames -contains $nameN -and $low -notlike "$WinDir*") { Add-Ev $procId 50 "Se hace pasar por un proceso de Windows ($([IO.Path]::GetFileName($pi.Path))) pero se ejecuta desde $([IO.Path]::GetDirectoryName($pi.Path))" }
    # Signed programs installed in Program Files/Windows are not read; signed apps in user folders only if they already raised something.
    if ($pi.Sig.Valid -and (-not (Test-UserPath $pi.Path) -or -not $procs.ContainsKey($procId))) { continue }
    if ($Interpreters -contains $pi.Name.ToLower()) { continue }   # the interpreter exe itself says nothing about the script
    $pe = [SPD]::Pe($pi.Path)
    if ($pe.Ok -and ($pe.HighEntropyBig -or ($pe.OddSections -and $pe.MaxEntropy -gt 7.0))) { Add-Ev $procId 20 "Ejecutable empaquetado/protegido (esconde sus APIs al analisis): $($pe.Sections)" }
    $hits = Get-FileStrings $pi.Path
    $api = @($hits | Where-Object { $_ -like 'API:*' } | ForEach-Object { $_.Substring(4) })
    $cs = @($hits | Where-Object { $_ -notlike 'API:*' -and $_ -ne 'ImGui' -and $_ -ne 'MEM' })
    if ($api.Count) { Add-Ev $procId 30 "El ejecutable contiene la API de streamproof ($($api -join ', '))" }
    if ($hits -contains 'MEM') { Add-Ev $procId 25 'Escribe en la memoria de otros procesos y lee teclas / simula clics (tipico de clickers e inyectores)' }
    if ($cs.Count) { Add-Ev $procId ([Math]::Min(45, 15 * $cs.Count)) "Textos de menu de cheat en el ejecutable: $($cs -join ', ')" }
    if ($hits -contains 'ImGui' -and ($cs.Count -or $api.Count)) { Add-Ev $procId 5 'Interfaz ImGui (tipica de cheats externos)' }
    if (-not $pi.Sig.Valid -and $procs.ContainsKey($procId) -and $procs[$procId].Score -gt 0) { Add-Ev $procId 5 "Sin firma digital valida ($($pi.Sig.Status))" }
}

# Injected DLLs: unsigned modules from user folders inside Minecraft or the recorders.
$injected = New-Object System.Collections.Generic.List[object]
foreach ($p in Get-Process -ErrorAction SilentlyContinue) {
    $n = $p.ProcessName.ToLower()
    $isMc = $n -eq 'javaw' -or $n -eq 'java'
    if (-not ($isMc -or $RecorderNames -contains $n)) { continue }
    $mods = $null; try { $mods = $p.Modules } catch { continue }
    $exeDir = $null; try { $exeDir = [IO.Path]::GetDirectoryName($p.Path).ToLower() } catch {}
    foreach ($m in $mods) {
        $f = $m.FileName; if (-not $f) { continue }
        $l = $f.ToLower()
        if ($l -like "$WinDir*" -or ($exeDir -and $l.StartsWith($exeDir)) -or $l -match '\\(program files|program files \(x86\))\\') { continue }
        if ($isMc -and $l -match '\\(\.minecraft|natives|lwjgl|jna|java|jdk|jre|temurin|zulu|runtime)') {
            $sg = Get-Sig $f; if ($sg.Valid) { continue }
            if ($l -match 'lwjgl|jna|jemalloc|openal|glfw|natives') { continue }   # normal Minecraft natives
        }
        # Native libraries that launchers (Lunar, Feather, Badlion...) unpack to Temp: unsigned but normal.
        if ([IO.Path]::GetFileName($l) -match '^(mediainterface|lwjgl|jna|jemalloc|openal|glfw|discord[-_]?(game[-_]sdk|rpc)|sqlite|netty|zstd|lz4|brotli|conscrypt|jinput|libwinpty|webview|jcef|chrome_elf|libcef|nanovg|stb|freetype|tinyfd|rpmalloc|imgui-java)') { continue }
        $sg = Get-Sig $f
        if ($sg.Valid) { continue }
        $injected.Add([pscustomobject]@{ Proc = "$($p.ProcessName) (PID $($p.Id))"; Dll = $f })
        Add-Ev ([uint32]$p.Id) $(if ($isMc) { 45 } else { 60 }) $(if ($isMc) { "DLL sin firmar cargada en Minecraft: $f" } else { "DLL sin firmar inyectada en el grabador $($p.ProcessName): $f (puede tapar la captura desde dentro)" })
    }
}

# ============================================================ report

$list = @($procs.Values | Sort-Object Score -Descending)
$show = @($list | Where-Object { $_.Score -ge 30 -or $All })
Write-Host ""
Write-Host ("Ventanas revisadas: {0}  |  Escritorios: {1}  |  Procesos analizados: {2}" -f $wins.Count, ($desks -join ', '), $candidates.Count) -ForegroundColor Cyan
Write-Host ""
if (-not $show.Count) {
    Write-Host "Nada sospechoso de streamproof ahora mismo." -ForegroundColor Green
    Write-Host "Si el cheat puede encender el streamproof con una tecla, repite con -Watch 30 mientras usa el PC." -ForegroundColor DarkGray
}
foreach ($e in $show) {
    $pi = Get-PInfo $e.Pid
    $lvl = if ($e.Score -ge 70) { 'ALTO' } elseif ($e.Score -ge 40) { 'MEDIO' } else { 'BAJO' }
    $col = if ($e.Score -ge 70) { 'Red' } elseif ($e.Score -ge 40) { 'Yellow' } else { 'DarkYellow' }
    Write-Host ("[{0} - {1} pts] {2} (PID {3})" -f $lvl, $e.Score, $pi.Name, $e.Pid) -ForegroundColor $col
    Write-Host ("  Ruta  : {0}" -f $pi.Path)
    Write-Host ("  Firma : {0}" -f $(if ($pi.Sig.Valid) { "Firmado: $($pi.Sig.Signer)" } else { "SIN FIRMA VALIDA ($($pi.Sig.Status))" }))
    foreach ($w in ($e.Windows | Select-Object -First 4)) {
        Write-Host ("  Ventana: '{0}'  Clase: {1}  Visible: {2}  {3}x{4}  HWND 0x{5:X}" -f $w.Title, $w.Class, $w.Visible, $w.W, $w.H, $w.Handle) -ForegroundColor DarkGray
    }
    foreach ($r in $e.Why) { Write-Host "   - $r" }
    Write-Host ""
}
if ($injected.Count) {
    Write-Host "DLL sin firmar dentro de Minecraft / grabadores:" -ForegroundColor Yellow
    $injected | ForEach-Object { Write-Host "  $($_.Proc): $($_.Dll)" }
    Write-Host ""
}
Write-Host "Puntos: ALTO >= 70, MEDIO >= 40. Revisa siempre ruta y firma: gestores de contrasenas, apps de banco o Teams/Zoom" -ForegroundColor DarkGray
Write-Host "tambien ocultan ventanas, pero firmados y desde Program Files. Sin admin no se ven las DLL de procesos elevados." -ForegroundColor DarkGray
