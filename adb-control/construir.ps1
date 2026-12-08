# ADB Control - gera o "ADB Control.exe" (janela própria, sem navegador)
$ErrorActionPreference = "Continue"
$Sys  = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $Sys
$Log  = Join-Path $Sys "construir.log"
function Say($t, $c = "Green") { Write-Host "  $t" -ForegroundColor $c; Add-Content -Path $Log -Value $t -Encoding UTF8 }
Set-Content -Path $Log -Value ("Construindo em " + (Get-Date)) -Encoding UTF8

$py = $null
if (Get-Command py -ErrorAction SilentlyContinue) { $py = @("py", "-3") }
elseif (Get-Command python -ErrorAction SilentlyContinue) { $py = @("python") }
if (-not $py) { Say "Python não encontrado - instale o Python 3 (python.org) marcando 'Add to PATH'." "Red"; exit 1 }
$pyExe = $py[0]; $pyArgs = @($py | Select-Object -Skip 1)

Say "Instalando o necessário (PyInstaller + janela própria)..." "Cyan"
& $pyExe @pyArgs -m pip install --upgrade --quiet pyinstaller pywebview psutil 2>&1 | Out-File -Append -FilePath $Log -Encoding UTF8

$work = Join-Path $env:TEMP "adbcontrol_build"
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
$add = @()
foreach ($f in "ui.html", "scrcpy-server", "fwproxy.jar", "icon.ico") { $add += @("--add-data", ((Join-Path $Sys $f) + ";.")) }
$hid = @()
foreach ($m in "zipfile","runpy","shlex","select","selectors","socketserver","_socket","socket","urllib.request","urllib.parse","http.client","http.server","http.cookies","ssl","_ssl","email","email.utils","email.parser","ipaddress","hashlib","hmac","secrets","uuid","ctypes","ctypes.wintypes","tempfile","webbrowser","struct","math","clr","webview","webview.platforms.edgechromium","webview.platforms.winforms","psutil") { $hid += @("--hidden-import", $m) }
$hid += @("--collect-submodules", "http", "--collect-submodules", "email", "--collect-submodules", "urllib")

Say "Gerando o ADB Control.exe (cerca de 1 minuto)..." "Cyan"
& $pyExe @pyArgs -m PyInstaller --noconfirm --onefile --windowed --log-level WARN `
    --icon (Join-Path $Sys "icon.ico") --name "ADB Control" `
    --distpath $Root --workpath $work --specpath $work `
    --collect-all webview --collect-all clr_loader --collect-all pythonnet `
    @add @hid (Join-Path $Sys "fwramos_adb.py") 2>&1 | Out-File -Append -FilePath $Log -Encoding UTF8
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue

if (Test-Path (Join-Path $Root "ADB Control.exe")) { Say "ADB Control.exe pronto." ; exit 0 }
Say "Não consegui gerar o .exe (detalhes em sistema\construir.log)." "Yellow"
exit 2
