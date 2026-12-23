<#
    IPShare first-time setup (Windows 10 / 11).

    Double-click "Start IPShare.bat" to run this script. It:
      1. Checks for Python 3 with Tkinter. If Python is missing, it downloads
         and installs Python from python.org (all users, quiet install).
      2. Checks for WireGuard for Windows. If WireGuard is missing, it
         downloads and installs the official WireGuard MSI from wireguard.com
         (quiet install). If that is not possible, it opens the official
         WireGuard installer window instead.
      3. Starts IPShare.

    The script needs administrator permission (it asks for it) and internet
    access. Downloads come from the official python.org and wireguard.com
    servers and are checked with their digital signatures before they run.
#>
param(
    [switch]$ElevatedChild
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch { }

$PythonVersion = '3.12.10'
$PythonBaseUrl = 'https://www.python.org/ftp/python/' + $PythonVersion + '/'
$WireGuardPage = 'https://download.wireguard.com/windows-client/'
$WireGuardBootstrap = 'https://download.wireguard.com/windows-client/wireguard-installer.exe'
$AppFile = 'IPShare.pyw'

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

function Write-Step([string]$Text) {
    Write-Host ('==> ' + $Text) -ForegroundColor Cyan
}

function Write-Info([string]$Text) {
    Write-Host ('    ' + $Text)
}

function Test-IsAdmin {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-CpuArchitecture {
    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    if (-not $arch) { $arch = 'AMD64' }
    switch ($arch.ToUpperInvariant()) {
        'ARM64' { return 'arm64' }
        'AMD64' { return 'amd64' }
        default { return 'x86' }
    }
}

function Get-TempPath([string]$FileName) {
    return (Join-Path $env:TEMP $FileName)
}

function Invoke-Download([string]$Url, [string]$Destination, [string]$What) {
    Write-Info ('Downloading ' + $What + ' ...')
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            Remove-Item -LiteralPath $Destination -Force -ErrorAction SilentlyContinue
            Invoke-WebRequest -Uri $Url -OutFile $Destination -UseBasicParsing -TimeoutSec 300
            if ((Test-Path -LiteralPath $Destination) -and ((Get-Item -LiteralPath $Destination).Length -gt 1000)) {
                return
            }
            throw 'The downloaded file is empty.'
        } catch {
            if ($attempt -eq 3) {
                throw ('Could not download ' + $What + '. Check the internet connection. (' + $_.Exception.Message + ')')
            }
            Start-Sleep -Seconds 2
        }
    }
}

function Test-SignedBy([string]$FilePath, [string]$Publisher) {
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
        if ($sig.Status -ne 'Valid') {
            Write-Info ('Signature check result: ' + $sig.Status)
            return $false
        }
        $subject = ''
        if ($sig.SignerCertificate) { $subject = $sig.SignerCertificate.Subject }
        if ($subject -like ('*' + $Publisher + '*')) { return $true }
        Write-Info ('The file is signed by a different publisher: ' + $subject)
        return $false
    } catch {
        Write-Info ('The signature check did not work: ' + $_.Exception.Message)
        return $false
    }
}

function Compare-VersionText([string]$A, [string]$B) {
    $pa = @($A.Split('.'))
    $pb = @($B.Split('.'))
    $count = [Math]::Max($pa.Count, $pb.Count)
    for ($i = 0; $i -lt $count; $i++) {
        $va = 0
        $vb = 0
        if ($i -lt $pa.Count) {
            $digits = ($pa[$i] -replace '[^0-9].*$', '')
            [void][int]::TryParse($digits, [ref]$va)
        }
        if ($i -lt $pb.Count) {
            $digits = ($pb[$i] -replace '[^0-9].*$', '')
            [void][int]::TryParse($digits, [ref]$vb)
        }
        if ($va -lt $vb) { return -1 }
        if ($va -gt $vb) { return 1 }
    }
    return 0
}

# ---------------------------------------------------------------------------
# WireGuard
# ---------------------------------------------------------------------------

function Test-WireGuardInstalled {
    $dir = Join-Path $env:ProgramFiles 'WireGuard'
    return ((Test-Path -LiteralPath (Join-Path $dir 'wireguard.exe')) -and (Test-Path -LiteralPath (Join-Path $dir 'wg.exe')))
}

function Get-WireGuardMsiUrl([string]$Arch) {
    try {
        $page = Invoke-WebRequest -Uri $WireGuardPage -UseBasicParsing -TimeoutSec 60
        $html = [string]$page.Content
        $pattern = 'href="(wireguard-' + [regex]::Escape($Arch) + '-([0-9][0-9A-Za-z.\-]*)\.msi)"'
        $best = $null
        $bestVersion = $null
        foreach ($match in [regex]::Matches($html, $pattern)) {
            $file = $match.Groups[1].Value
            $version = $match.Groups[2].Value
            if (($null -eq $bestVersion) -or ((Compare-VersionText $version $bestVersion) -gt 0)) {
                $best = $file
                $bestVersion = $version
            }
        }
        if ($best) { return ($WireGuardPage + $best) }
    } catch {
        Write-Info ('Could not read the WireGuard download list: ' + $_.Exception.Message)
    }
    return $null
}

function Install-WireGuard([string]$Arch) {
    if (Test-WireGuardInstalled) { return }
    $installed = $false

    # Preferred: download the official MSI for this PC and install it quietly.
    $msiUrl = Get-WireGuardMsiUrl $Arch
    if ($msiUrl) {
        $msiName = Split-Path -Leaf $msiUrl
        $msiPath = Get-TempPath $msiName
        try {
            Invoke-Download $msiUrl $msiPath ('WireGuard (' + $msiName + ')')
            if (Test-SignedBy $msiPath 'WireGuard LLC') {
                Write-Info 'Installing WireGuard (this can take a minute) ...'
                $arguments = '/i "' + $msiPath + '" /qn /norestart DO_NOT_LAUNCH=1'
                $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $arguments -Wait -PassThru
                Write-Info ('The WireGuard installer finished with code ' + $proc.ExitCode + '.')
                $installed = Test-WireGuardInstalled
            } else {
                Write-Info 'The WireGuard MSI did not pass the signature check. Trying the official WireGuard installer window instead.'
            }
            Remove-Item -LiteralPath $msiPath -Force -ErrorAction SilentlyContinue
        } catch {
            Write-Info ('The direct WireGuard install did not work: ' + $_.Exception.Message)
        }
    }

    # Fallback: the official WireGuard starter (downloads and installs the right MSI itself).
    if (-not $installed) {
        $exePath = Get-TempPath 'wireguard-installer.exe'
        Invoke-Download $WireGuardBootstrap $exePath 'the official WireGuard installer'
        Write-Info 'Starting the official WireGuard setup window. If a window opens, click Install.'
        $proc = Start-Process -FilePath $exePath -Wait -PassThru
        $installed = Test-WireGuardInstalled
        Remove-Item -LiteralPath $exePath -Force -ErrorAction SilentlyContinue
    }

    if (-not $installed) {
        throw 'WireGuard could not be installed. Install it yourself from https://www.wireguard.com/install/ and then run Start IPShare.bat again.'
    }
}

# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

function Get-PythonInstallerName([string]$Arch) {
    if ($Arch -eq 'arm64') { return ('python-' + $PythonVersion + '-arm64.exe') }
    if ($Arch -eq 'amd64') { return ('python-' + $PythonVersion + '-amd64.exe') }
    return ('python-' + $PythonVersion + '.exe')
}

function Find-Python {
    # Returns @{ Exe = ...; Pythonw = ...; Version = ... } for a working Python 3.8+
    # that has Tkinter, or $null when none is found.
    $candidates = New-Object 'System.Collections.Generic.List[string]'

    $py = Get-Command 'py.exe' -ErrorAction SilentlyContinue
    if ($py) {
        try {
            $out = & $py.Source -3 -c "import sys; print(sys.executable)" 2>$null
            if (($LASTEXITCODE -eq 0) -and $out) {
                $candidates.Add((@($out)[0]).ToString().Trim())
            }
        } catch { }
    }

    $cmd = Get-Command 'python.exe' -ErrorAction SilentlyContinue
    if ($cmd) { $candidates.Add($cmd.Source) }

    $patterns = @()
    if ($env:ProgramFiles) { $patterns += (Join-Path $env:ProgramFiles 'Python3*\python.exe') }
    if (${env:ProgramFiles(x86)}) { $patterns += (Join-Path ${env:ProgramFiles(x86)} 'Python3*\python.exe') }
    if ($env:LOCALAPPDATA) { $patterns += (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python3*\python.exe') }
    $patterns += 'C:\Python3*\python.exe'
    foreach ($pattern in $patterns) {
        try {
            Get-ChildItem -Path $pattern -ErrorAction SilentlyContinue | ForEach-Object { $candidates.Add($_.FullName) }
        } catch { }
    }

    foreach ($exe in $candidates) {
        if (-not $exe) { continue }
        if ($exe -like '*\Microsoft\WindowsApps\*') { continue }
        if (-not (Test-Path -LiteralPath $exe)) { continue }
        if ((Split-Path -Leaf $exe) -ieq 'pythonw.exe') { continue }
        $versionText = $null
        try {
            $out = & $exe -c "import sys, tkinter; print(str(sys.version_info[0]) + '.' + str(sys.version_info[1]))" 2>$null
            if (($LASTEXITCODE -ne 0) -or (-not $out)) { continue }
            $versionText = (@($out)[0]).ToString().Trim()
        } catch {
            continue
        }
        $parts = $versionText.Split('.')
        if ($parts.Count -lt 2) { continue }
        $major = 0
        $minor = 0
        [void][int]::TryParse($parts[0], [ref]$major)
        [void][int]::TryParse($parts[1], [ref]$minor)
        if (($major -lt 3) -or (($major -eq 3) -and ($minor -lt 8))) { continue }
        $pythonw = Join-Path (Split-Path -Parent $exe) 'pythonw.exe'
        if (-not (Test-Path -LiteralPath $pythonw)) { $pythonw = $exe }
        return @{ Exe = $exe; Pythonw = $pythonw; Version = $versionText }
    }
    return $null
}

function Install-Python([string]$Arch) {
    $fileName = Get-PythonInstallerName $Arch
    $url = $PythonBaseUrl + $fileName
    $dest = Get-TempPath $fileName
    Invoke-Download $url $dest ('Python ' + $PythonVersion)
    if (-not (Test-SignedBy $dest 'Python Software Foundation')) {
        Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
        throw 'The Python installer did not pass the digital signature check, so nothing was installed. Check the internet connection and run Start IPShare.bat again.'
    }
    Write-Info ('Installing Python ' + $PythonVersion + ' for all users (this can take a minute) ...')
    $arguments = '/quiet InstallAllUsers=1 PrependPath=1 Include_test=0 Include_launcher=1 Include_tcltk=1 Include_pip=1'
    $proc = Start-Process -FilePath $dest -ArgumentList $arguments -Wait -PassThru
    Write-Info ('The Python installer finished with code ' + $proc.ExitCode + '.')
    Remove-Item -LiteralPath $dest -Force -ErrorAction SilentlyContinue
    if (($proc.ExitCode -ne 0) -and ($proc.ExitCode -ne 3010)) {
        throw ('The Python installer stopped with code ' + $proc.ExitCode + '. Restart the PC and run Start IPShare.bat again.')
    }
}

# ---------------------------------------------------------------------------
# Start IPShare
# ---------------------------------------------------------------------------

function Start-IPShare($Python, [string]$Folder) {
    $scriptPath = Join-Path $Folder $AppFile
    Write-Info 'Starting IPShare ...'
    $arguments = '"' + $scriptPath + '"'
    Start-Process -FilePath $Python.Pythonw -ArgumentList $arguments -WorkingDirectory $Folder | Out-Null
}

function Invoke-Main {
    if (-not (Test-Path -LiteralPath (Join-Path $PSScriptRoot $AppFile))) {
        throw ('The file ' + $AppFile + ' is missing from ' + $PSScriptRoot + '. Keep all IPShare files in one folder.')
    }
    $arch = Get-CpuArchitecture

    Write-Host ''
    Write-Host 'IPShare setup'
    Write-Host '-------------'
    Write-Host ''

    Write-Step 'Checking for Python 3 (with Tkinter)'
    $python = Find-Python
    if ($python) {
        Write-Info ('Found Python ' + $python.Version + ' at ' + $python.Exe)
    } else {
        Write-Info 'Python 3 is not installed yet. The setup installs it from python.org now.'
        Install-Python $arch
        $python = Find-Python
        if (-not $python) {
            throw 'Python was installed, but IPShare could not find it. Restart the PC and run Start IPShare.bat again.'
        }
        Write-Info ('Python ' + $python.Version + ' is ready at ' + $python.Exe)
    }

    Write-Step 'Checking for WireGuard'
    if (Test-WireGuardInstalled) {
        Write-Info 'WireGuard is already installed.'
    } else {
        Write-Info 'WireGuard is not installed yet. The setup installs it from wireguard.com now.'
        Install-WireGuard $arch
        Write-Info 'WireGuard is ready.'
    }

    Write-Step 'Starting IPShare'
    Write-Host ''
    Start-IPShare $python $PSScriptRoot
    Write-Host 'All done. IPShare is starting. You can close this window.' -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if (-not (Test-IsAdmin)) {
    Write-Host 'IPShare setup needs administrator permission.'
    Write-Host 'It installs Python and WireGuard, and it needs permission to set up the tunnel.'
    Write-Host 'Please press Yes on the Windows prompt.'
    try {
        $script = '"' + $PSCommandPath + '"'
        $argumentLine = '-NoProfile -ExecutionPolicy Bypass -File ' + $script + ' -ElevatedChild'
        Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argumentLine | Out-Null
        exit 0
    } catch {
        Write-Host 'Setup was cancelled or administrator permission was refused.' -ForegroundColor Red
        Write-Host 'Run Start IPShare.bat again and press Yes on the Windows prompt.'
        exit 1
    }
}

try {
    Invoke-Main
    exit 0
} catch {
    Write-Host ''
    Write-Host ('Setup problem: ' + $_.Exception.Message) -ForegroundColor Red
    Write-Host ''
    try { Read-Host 'Press Enter to close this window' | Out-Null } catch { }
    exit 1
}
