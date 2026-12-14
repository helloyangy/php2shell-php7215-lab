# restart_apache2.ps1 -- CIM-free copy of restart_apache.ps1 for sandboxed
# shells where Get-CimInstance is unavailable.  Same behaviour: kill httpd,
# clear error.log, start parent, verify static GET, print PARENT=/CHILD=.
$ErrorActionPreference = 'SilentlyContinue'
$enc = [Text.Encoding]::ASCII
$Root = "C:\Users\eq59\Documents\deepseek-harness\default-workspace\t238\replica"
$Host_ = "127.0.0.1"; $Port = 8080

for ($try=0; $try -lt 5; $try++) {
  Get-Process httpd -ErrorAction SilentlyContinue | Stop-Process -Force
  Start-Sleep -Milliseconds 1200
  $lp = "$Root\Apache24\logs\error.log"
  if (Test-Path $lp) { try { Clear-Content $lp -ErrorAction SilentlyContinue } catch { } }
  $env:PATH = "$Root\php;$Root\Apache24\bin;$env:PATH"
  $proc = Start-Process -FilePath "$Root\Apache24\bin\httpd.exe" -ArgumentList '-f',"`"$Root\httpd.conf`"" -WorkingDirectory "$Root\Apache24" -WindowStyle Hidden -PassThru
  $parentId = $proc.Id
  $ok = $false
  for ($w=0; $w -lt 15; $w++) {
    Start-Sleep -Milliseconds 400
    try {
      $c = New-Object System.Net.Sockets.TcpClient
      $c.Connect($Host_,$Port); $st = $c.GetStream()
      $req = $enc.GetBytes("GET /index.html HTTP/1.1`r`nHost: $Host_`r`nConnection: close`r`n`r`n")
      $st.Write($req,0,$req.Length); $st.Flush()
      $ms2 = New-Object IO.MemoryStream; $null = $st.CopyTo($ms2)
      $t = [Text.Encoding]::ASCII.GetString($ms2.ToArray()); $c.Close()
      if ($t -match 'It works') { $ok = $true; break }
    } catch { }
  }
  if ($ok) {
    Start-Sleep -Milliseconds 300
    $all = @(Get-Process httpd -ErrorAction SilentlyContinue)
    $child = $all | Where-Object { $_.Id -ne $parentId } | Select-Object -First 1
    $childId = if($child){$child.Id}else{0}
    "PARENT=$parentId CHILD=$childId"
    exit 0
  }
}
"FAILED"
exit 1
