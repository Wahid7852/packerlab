# INSIDE WINDOWS SANDBOX ONLY, our own benign programs only. Two jobs in one boot:
# 1. pack the corpus with Petite (a packer oepdump was not written against) and run oepdump, pe-sieve and mal_unpack on it
# 2. record Sysmon events while L1 to L5 run, so the Sigma rules can be tested on real logs
$ProgressPreference='SilentlyContinue'
if ($env:USERNAME -ne 'WDAGUtilityAccount') { throw 'not in Windows Sandbox, refusing to run' }
$in='C:\mal\in'; $out='C:\mal\out\lab'; $w='C:\run'; $env:PACKERLAB_HOLD='1'
New-Item -ItemType Directory -Force $w,$out,"$out\packed","$out\dump","$out\sieve","$out\mal" | Out-Null
function L($m) { "$(Get-Date -f s) $m" | Add-Content "$out\run.log" }
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' VerifiedAndReputablePolicyState 0 -Type DWord; citool -r -json | Out-Null; Start-Sleep 3
Copy-Item "$in\*" $w -Force
function Run($exe,$arg,$ms,$o) {
  $p=Start-Process $exe -ArgumentList $arg -WorkingDirectory $w -PassThru -WindowStyle Hidden -RedirectStandardOutput $o -RedirectStandardError "$o.err"; [void]$p.Handle
  if ($p.WaitForExit($ms)) { $p.ExitCode } else { try {$p.Kill()} catch {}; 'timeout' }
}
$sig=(Get-AuthenticodeSignature "$w\sysmon64.exe"); L "sysmon signature $($sig.Status) $($sig.SignerCertificate.Subject)"
$raw=@()
foreach ($f in Get-ChildItem "$w\orig_*.exe") {
  $n=$f.Name.Substring(5); $pk="PETITE_$n"
  $rc=Run "$w\petite.exe" "-p0 -y -b0 -9 -o$w\$pk $($f.FullName)" 20000 "$out\packed\$n.txt"
  if (-not (Test-Path "$w\$pk")) { L "petite refused $n rc=$rc"; continue }
  Copy-Item "$w\$pk" "$out\packed\$pk"
  $d=Run "$w\oepdump.exe" "$w\$pk $out\dump\$pk.dump.exe" 40000 "$out\dump\$n.json"
  $p=Start-Process "$w\$pk" -WorkingDirectory $w -PassThru -WindowStyle Hidden; [void]$p.Handle; Start-Sleep -Milliseconds 1500
  $gone=$p.HasExited; $ec= if ($gone) {$p.ExitCode} else {$null}; $s=$null
  if (-not $gone) { $s=Run "$w\pe-sieve32.exe" "/pid $($p.Id) /dir $out\sieve\$pk.dumps /imp 1 /quiet" 40000 "$out\sieve\$n.txt"; try {$p.Kill()} catch {} }
  $m=Run "$w\mal_unpack.exe" "/exe $w\$pk /dir $out\mal\$pk.dumps /timeout 5000 /imp 1" 40000 "$out\mal\$n.txt"
  Get-Process | ? { $_.Path -like "$w\PETITE_*" } | Stop-Process -Force -ErrorAction SilentlyContinue
  L "petite $n pack=$rc oepdump=$d exited=$gone exit=$ec sieve=$s mal=$m"
  $raw += @{ program=$n; oepdump=$d; exited=$gone; exit_code=$ec; sieve=$s; mal=$m }
}
$raw | ConvertTo-Json | Set-Content "$out\petite.json"
'<Sysmon schemaversion="4.50"><EventFiltering><RuleGroup groupRelation="or"><ProcessCreate onmatch="exclude"/></RuleGroup><RuleGroup groupRelation="or"><ProcessTampering onmatch="exclude"/></RuleGroup></EventFiltering></Sysmon>' | Set-Content "$w\sm.xml"
L "sysmon install rc=$(Run "$w\sysmon64.exe" "-accepteula -i $w\sm.xml" 40000 "$out\sysmon.txt")"
foreach ($f in Get-ChildItem "$w\L*_*.exe") {
  $p=Start-Process $f.FullName -WorkingDirectory $w -PassThru -WindowStyle Hidden; Start-Sleep -Milliseconds 700
  Get-Process | ? { $_.Path -eq $f.FullName } | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep 2
$ev=Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -ErrorAction SilentlyContinue | % { $x=[xml]$_.ToXml(); $h=[ordered]@{EventID=[int]$_.Id}; foreach ($q in $x.Event.EventData.Data) { $h[$q.Name]=$q.'#text' }; $h }
ConvertTo-Json @($ev) | Set-Content "$out\sysmon.json"; L "sysmon events $(@($ev).Count)"
L 'ALLDONE'
