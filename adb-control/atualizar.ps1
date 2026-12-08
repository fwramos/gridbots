# ADB Control - atualizador (chamado pelo botão "Atualizar agora")
$ErrorActionPreference = "Continue"
$Sys  = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root = Split-Path -Parent $Sys
$Host.UI.RawUI.WindowTitle = "ADB Control - Atualizador"
function Say($t, $c = "Green") { Write-Host "  $t" -ForegroundColor $c }
Write-Host ""; Write-Host "  ===== ADB Control - Atualizador =====" -ForegroundColor Green; Write-Host ""

$DL = Join-Path $env:USERPROFILE "Downloads"
$z = Get-ChildItem -Path $DL -Filter "ADB_Control*.zip" -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
if (-not $z) { Say "Não achei o ADB_Control.zip em Downloads." "Red"; Start-Sleep 6; exit 1 }
Say ("Pacote: " + $z.Name + "  (" + $z.LastWriteTime + ")") "Cyan"

Say "Fechando o programa..."
Get-Process -Name "ADB Control", "FWRamos ADB Control" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like "*fwramos_adb.py*" } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
Start-Sleep -Seconds 2

$tmp = Join-Path $env:TEMP ("adbc_upd_" + [guid]::NewGuid().ToString("N").Substring(0, 8))
Expand-Archive -LiteralPath $z.FullName -DestinationPath $tmp -Force
$src = Join-Path $tmp "ADB Control"
if (-not (Test-Path (Join-Path $src "sistema\fwramos_adb.py"))) { Say "Esse zip não é do ADB Control." "Red"; Start-Sleep 6; exit 1 }
New-Item -ItemType Directory -Force -Path $Sys, (Join-Path $Root "apps_emulador") | Out-Null
Copy-Item -Path (Join-Path $src "sistema\*") -Destination $Sys -Recurse -Force
Copy-Item -Path (Join-Path $src "LEIA-ME.txt") -Destination $Root -Force -ErrorAction SilentlyContinue
Get-ChildItem (Join-Path $src "apps_emulador") -File -ErrorAction SilentlyContinue | ForEach-Object {
    $d = Join-Path (Join-Path $Root "apps_emulador") $_.Name; if (-not (Test-Path $d)) { Copy-Item $_.FullName $d } }
Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
Say "Arquivos atualizados."

$exe = Join-Path $Root "ADB Control.exe"
$mark = Join-Path $Sys "exe_casca.txt"
if ((Test-Path $exe) -and -not (Test-Path $mark)) {
    Say "Gerando o .exe novo uma única vez (cerca de 1 minuto, não feche esta janela)..." "Yellow"
    Remove-Item -Force $exe -ErrorAction SilentlyContinue
}
if (-not (Test-Path $exe)) { & (Join-Path $Sys "construir.ps1"); if (Test-Path $exe) { Set-Content -Path $mark -Value "ok" } }
Say "Abrindo o ADB Control..."
if (Test-Path $exe) { Start-Process -FilePath $exe -WorkingDirectory $Root }
elseif (Get-Command pyw -ErrorAction SilentlyContinue) { Start-Process pyw -ArgumentList "-3", ("`"" + (Join-Path $Sys "fwramos_adb.py") + "`"") -WorkingDirectory $Root }
else { Start-Process pythonw -ArgumentList ("`"" + (Join-Path $Sys "fwramos_adb.py") + "`"") -WorkingDirectory $Root }
Say "Pronto!" ; Start-Sleep -Seconds 2
