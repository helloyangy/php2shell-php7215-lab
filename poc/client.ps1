param(
  [string]$BodyPath = ".\a17.body.bin",
  [string]$Boundary = "b0",
  [string]$Out = ".\a17.resp.bin",
  [int]$TimeoutMs = 30000,
  [string]$Path = "/heapstate.php?diag=1"
)
$ErrorActionPreference='Stop'
$enc=[Text.Encoding]::ASCII
$body=[IO.File]::ReadAllBytes((Resolve-Path $BodyPath))
$c=New-Object System.Net.Sockets.TcpClient
$c.Connect("127.0.0.1",8080); $c.SendTimeout=$TimeoutMs; $c.ReceiveTimeout=$TimeoutMs
$st=$c.GetStream()
$hdr=$enc.GetBytes("POST $Path HTTP/1.1`r`nHost: 127.0.0.1`r`nContent-Type: multipart/form-data; boundary=$Boundary`r`nContent-Length: $($body.Length)`r`nConnection: close`r`n`r`n")
$st.Write($hdr,0,$hdr.Length); $st.Write($body,0,$body.Length); $st.Flush()
$rms=New-Object IO.MemoryStream
$fs=[IO.File]::Open($Out,[IO.FileMode]::Create,[IO.FileAccess]::Write,[IO.FileShare]::ReadWrite)
$buf=New-Object byte[] 65536
try {
  while (($n=$st.Read($buf,0,$buf.Length)) -gt 0) { $rms.Write($buf,0,$n); $fs.Write($buf,0,$n); $fs.Flush() }
  $stat="ok len=$($rms.Length)"
} catch { $stat="err len=$($rms.Length) $($_.Exception.Message)" }
$fs.Close()
$c.Close()
$txt=[Text.Encoding]::UTF8.GetString($rms.ToArray())
$m=[regex]::Match($txt,'^HTTP/1\.\d (\d+)')
$ck=[regex]::Match($txt,'Set-Cookie: ([^\r\n]+)')
Write-Output ("CLIENT $stat http=$($m.Groups[1].Value) cookieLen=$($ck.Groups[1].Value.Length) bodyLen=$($rms.Length)")
