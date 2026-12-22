# INSIDE WINDOWS SANDBOX ONLY, our own benign programs only. Holds every packed sample open, then writes a full memory image for Volatility.
$ProgressPreference='SilentlyContinue'
if ($env:USERNAME -ne 'WDAGUtilityAccount') { throw 'not in Windows Sandbox, refusing to run' }
$out='C:\mal\out\mem'; $w='C:\run'; $env:PACKERLAB_HOLD='1'
New-Item -ItemType Directory -Force $w,$out | Out-Null
function L($m) { "$(Get-Date -f s) $m" | Add-Content "$out\run.log" }
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' VerifiedAndReputablePolicyState 0 -Type DWord; citool -r -json | Out-Null; Start-Sleep 3
Copy-Item 'C:\mal\in\*' $w -Force
# the exe itself is unsigned, only its driver is (Windows checks that on load), so pin the exe to the hash in tools/manifest.json
if ((Get-FileHash "$w\winpmem.exe").Hash -ne '86691bb4af2c17dd9ec4834c04a99ad51e04f780a07d1b05bc382a5d1892e0c4') { L 'winpmem hash mismatch, refusing'; L 'ALLDONE'; exit 1 }
foreach ($f in Get-ChildItem "$w\*_*.exe") { Start-Process $f.FullName -WorkingDirectory $w -WindowStyle Hidden }
Start-Sleep 5
@(Get-Process | ? { $_.Path -like "$w\*_*.exe" } | % { [ordered]@{ pid=$_.Id; name=[IO.Path]::GetFileName($_.Path) } }) | ConvertTo-Json | Set-Content "$out\running.json"
L "held open: $(@(Get-Process | ? { $_.Path -like "$w\*_*.exe" }).Count) of $(@(Get-ChildItem "$w\*_*.exe").Count)"
$p=Start-Process "$w\winpmem.exe" -ArgumentList "acquire --progress $out\mem.raw" -WorkingDirectory $w -PassThru -WindowStyle Hidden -RedirectStandardOutput "$out\pmem.txt" -RedirectStandardError "$out\pmem.err"; [void]$p.Handle
if ($p.WaitForExit(240000)) { L "winpmem rc=$($p.ExitCode)" } else { $p.Kill(); L 'winpmem timeout' }
L "image bytes $((Get-Item "$out\mem.raw" -ErrorAction SilentlyContinue).Length)"
L 'ALLDONE'
