$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
$src=Get-Content -Raw -Encoding UTF8 .\MenyooLink.cpp
$src=$src.Replace('v>>24==127||','').Replace('ep=discover(net,id,node);','int len=sizeof ep;getsockname(net.s,(sockaddr*)&ep,&len);ep.sin_addr.s_addr=htonl(INADDR_LOOPBACK);').Replace('Sock net(false,0)','Sock net(true,0)').Replace('host?0:27026','host?0:37026').Replace('LOOPBACK),27025','LOOPBACK),37025')
$src+=@'
#include <iostream>
int main(int argc,char**argv){
 WSADATA d;WSAStartup(MAKEWORD(2,2),&d);
 thread t(run,0,argc==2);
 for(int i=0;i<100&&phase!=2;i++)Sleep(20);
 if(phase!=2)ExitProcess(8);
 cout<<mine<<endl;
 string x;cin>>x;{lock_guard<mutex>g(guard);other=x;}
 Sleep(8000);epoch++;t.join();
}
'@
Set-Content -Encoding UTF8 .\loop.cpp $src
$build=(Get-Content .\build.cmd -Raw).Replace('MenyooLinkUI.exe MenyooLink.cpp','loop.exe loop.cpp').Replace('SUBSYSTEM:WINDOWS','SUBSYSTEM:CONSOLE')
Set-Content -Encoding ASCII .\loop.cmd $build
.\loop.cmd
if ($LASTEXITCODE -ne 0) {throw 'build'}
function Start-Endpoint([string]$arg){
 $si=[Diagnostics.ProcessStartInfo]::new("$PSScriptRoot\loop.exe",$arg)
 $si.UseShellExecute=$false
 $si.CreateNoWindow=$true
 $si.RedirectStandardInput=$true
 $si.RedirectStandardOutput=$true
 [Diagnostics.Process]::Start($si)
}
$ip=[Net.IPAddress]::Loopback
$server=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($ip,37025))
$game=[Net.Sockets.UdpClient]::new([Net.IPEndPoint]::new($ip,0))
try {
$server.Client.ReceiveTimeout=2000
$game.Client.ReceiveTimeout=2000
$a=Start-Endpoint 'host'
$b=Start-Endpoint ''
$ha=$a.StandardOutput.ReadLine()
$cb=$b.StandardOutput.ReadLine()
if (!$ha -or !$cb) {throw 'setup'}
$a.StandardInput.WriteLine($cb)
$b.StandardInput.WriteLine($ha)
Start-Sleep -Milliseconds 900
$remote=[Net.IPEndPoint]::new($ip,0)
foreach ($size in 16,256,1200,1400) {
 $packet=New-Object byte[] $size
 [Random]::new().NextBytes($packet)
 $null=$game.Send($packet,$size,[Net.IPEndPoint]::new($ip,37026))
 $data=$server.Receive([ref]$remote)
 $null=$server.Send($data,$data.Length,$remote)
 $result=$game.Receive([ref]$remote)
 if([Convert]::ToBase64String($result) -ne [Convert]::ToBase64String($packet)){throw 'content'}
 "PASS $size"
}
} finally {$server.Dispose();$game.Dispose()}
