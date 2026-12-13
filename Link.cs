using System;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Diagnostics;
class Link {
 static byte[] RandomBytes(int n){var b=new byte[n];using(var r=RandomNumberGenerator.Create())r.GetBytes(b);return b;}
 static int U(byte[] b,int i){return b[i]*256+b[i+1];}
 static UdpClient SocketAt(bool local,int port){
  var s=new UdpClient(AddressFamily.InterNetwork);s.ExclusiveAddressUse=true;
  s.Client.Bind(new IPEndPoint(local?IPAddress.Loopback:IPAddress.Any,port));
  try{s.Client.IOControl(unchecked((int)0x9800000C),new byte[4],null);}catch(SocketException){}
  return s;
 }
 static IPEndPoint Discover(UdpClient s){
  foreach(string server in new[]{"stun.l.google.com","stun1.l.google.com","stun2.l.google.com"}){
   try{
    var ip=Array.Find(Dns.GetHostAddresses(server),a=>a.AddressFamily==AddressFamily.InterNetwork);
    if(ip==null)continue;
    var dest=new IPEndPoint(ip,19302);
    byte[] q=RandomBytes(20);Array.Copy(new byte[]{0,1,0,0,33,18,164,66},q,8);
    for(int k=0;k<3;k++){
     s.Send(q,q.Length,dest);var t=Stopwatch.StartNew();
     while(t.ElapsedMilliseconds<1300){
      if(!s.Client.Poll(80000,SelectMode.SelectRead))continue;
      IPEndPoint from=null;byte[] b=s.Receive(ref from);
      if(!dest.Equals(from)||b.Length<20||U(b,0)!=257||U(b,2)+20!=b.Length)continue;
      bool match=true;for(int j=4;j<20;j++)if(b[j]!=q[j])match=false;
      if(!match)continue;
      for(int i=20;i+4<=b.Length;){
       int len=U(b,i+2);if(i+4+len>b.Length)break;
       if(U(b,i)==32&&len==8&&b[i+5]==1){
        byte[] addr=new byte[4];for(int j=0;j<4;j++)addr[j]=(byte)(b[i+8+j]^q[4+j]);
        return new IPEndPoint(new IPAddress(addr),U(b,i+6)^0x2112);
       }
       i+=4+((len+3)&~3);
      }
     }
    }
   }catch(SocketException){}
  }
  throw new Exception("STUN 无响应。检查网络或使用模组内置的房间中继。");
 }
 static string Code(IPEndPoint e,byte[] nonce,bool host){
  return (host?"H":"C")+"-"+e+"-"+BitConverter.ToString(nonce).Replace("-","");
 }
 static IPEndPoint Parse(string code,bool expectHost){
  var p=code.Split('-');if(p.Length!=3||p[0]!=(expectHost?"H":"C")||!System.Text.RegularExpressions.Regex.IsMatch(p[2],"^[0-9A-F]{32}$"))throw new Exception("请粘贴另一方的完整连接码。");
  var pair=p[1].Split(':');if(pair.Length!=2)throw new Exception("地址格式错误");
  var ip=IPAddress.Parse(pair[0]);var a=ip.GetAddressBytes();int port=int.Parse(pair[1]);
  if(a.Length!=4||a[0]==0||a[0]==127||a[0]>=224||a[0]==10||(a[0]==192&&a[1]==168)||(a[0]==172&&a[1]>=16&&a[1]<=31)||(a[0]==169&&a[1]==254)||port<1||port>65535)throw new Exception("需要公网 IPv4 地址和有效端口。");
  return new IPEndPoint(ip,port);
 }
 class Bridge{
  public UdpClient net,game; public IPEndPoint peer,local;
  public bool host; public volatile bool stop; public byte[] key;
  long seq,top; ulong seen; Stopwatch clock=Stopwatch.StartNew();long last=-100000,next;
  byte[] Mac(byte[] b,int n){using(var h=new HMACSHA256(key))return h.ComputeHash(b,0,n);}
  void Send(byte[] data){
   int n=9+data.Length;byte[] b=new byte[n+16];b[0]=(byte)(host?1:2);
   Array.Copy(BitConverter.GetBytes(++seq),0,b,1,8);Array.Copy(data,0,b,9,data.Length);
   Array.Copy(Mac(b,n),0,b,n,16);net.Send(b,b.Length,peer);
  }
  bool Valid(byte[] b){
   if(b.Length<25||b.Length>65507||b[0]!=(host?2:1))return false;
   int n=b.Length-16;byte[] tag=Mac(b,n);int diff=0;for(int i=0;i<16;i++)diff|=tag[i]^b[n+i];if(diff!=0)return false;
   long x=BitConverter.ToInt64(b,1);if(x<=0||x<=top-64)return false;
   if(x>top){seen=x-top>=64?0:seen<<(int)(x-top);top=x;}
   ulong mask=1UL<<(int)(top-x);if((seen&mask)!=0)return false;seen|=mask;return true;
  }
  public void Run(){
   bool connected=false;long warn=30000;
   while(!stop){
    long now=clock.ElapsedMilliseconds;
    if(now>=next){Send(new byte[0]);next=now+(connected?3000:now<30000?300:1500);}
    if(connected&&now-last>15000){connected=false;Console.WriteLine("直连中断，正在重试…");}
    if(!connected&&now>=warn){Console.WriteLine("尚未打通。双方确认已输入连接码。若一直失败，可能需改用中继。");warn=now+60000;}
    var list=new System.Collections.Generic.List<Socket>{net.Client,game.Client};
    Socket.Select(list,null,null,50000);
    foreach(var socket in list){
     IPEndPoint from=null;
     if(socket==net.Client){
      byte[] b=net.Receive(ref from);if(!peer.Equals(from)||!Valid(b))continue;
      last=clock.ElapsedMilliseconds;
      if(!connected){connected=true;Console.WriteLine(host?"已收到朋友的认证包。请保持服务器和本窗口运行。":"已收到房主的认证包。游戏中 Join by Code 输入 127.0.0.1:27026");Send(new byte[0]);}
      if(b.Length>25&&local!=null){byte[] d=new byte[b.Length-25];Array.Copy(b,9,d,0,d.Length);game.Send(d,d.Length,local);}
     }else{
      var d=game.Receive(ref from);
      if(host&&!from.Equals(local))continue;
      if(!host)local=from;
      if(connected&&d.Length>0&&d.Length<=65482)Send(d);
     }
    }
   }
  }
 }
 static IPEndPoint Ep(UdpClient s){return (IPEndPoint)s.Client.LocalEndPoint;}
 static void Test(){
  using(var server=SocketAt(true,0))using(var player=SocketAt(true,0))using(var hn=SocketAt(true,0))using(var cn=SocketAt(true,0))using(var hg=SocketAt(true,0))using(var cg=SocketAt(true,0)){
   var key=RandomBytes(32);var h=new Bridge{host=true,net=hn,game=hg,local=Ep(server),peer=Ep(cn),key=key};
   var c=new Bridge{net=cn,game=cg,peer=Ep(hn),key=key};
   var th=new Thread(h.Run){IsBackground=true};var tc=new Thread(c.Run){IsBackground=true};th.Start();tc.Start();
   try{
    IPEndPoint src=null;var b=RandomBytes(1100);
    for(int i=0;i<20;i++){player.Send(b,b.Length,Ep(cg));if(server.Client.Poll(100000,SelectMode.SelectRead))break;}
    server.Client.ReceiveTimeout=1500;player.Client.ReceiveTimeout=1500;
    var received=server.Receive(ref src);server.Send(received,received.Length,src);
    if(Convert.ToBase64String(player.Receive(ref src))!=Convert.ToBase64String(b))throw new Exception("round trip");
    Console.WriteLine("PASS UDP loopback round trip 1100 bytes");
   }finally{h.stop=c.stop=true;th.Join();tc.Join();}
  }
 }
 static int Main(string[] args){
  try{
   if(args.Length>0&&args[0]=="test"){Test();return 0;}
   bool host=args.Length>0&&args[0]=="host";
   if(args.Length==0){Console.Write("1 房主 / 2 朋友，输入数字后回车 ");string choice=Console.ReadLine();if(choice!="1"&&choice!="2")return 1;host=choice=="1";}
   Console.WriteLine(host?"房主模式，请先开启本机 Menyoo 服务器 UDP 27025。":"朋友模式，本地游戏入口 127.0.0.1:27026。");
   Console.WriteLine("正在通过 Google STUN 查询公网映射…");
   using(var net=SocketAt(false,0))using(var game=SocketAt(true,host?0:27026)){
    var ep=Discover(net);if(args.Length>0&&args[0]=="probe"){Console.WriteLine("STUN OK");return 0;}var mine=Code(ep,RandomBytes(16),host);
    Console.WriteLine("把本次连接码私发给对方，保持窗口开启：\n"+mine);
    Console.Write("粘贴对方的连接码后回车：");
    string other=null;var input=new Thread(()=>{other=Console.ReadLine();}){IsBackground=true};input.Start();while(!input.Join(12000)){if(!Discover(net).Equals(ep))throw new Exception("公网映射已变化，请重开并交换新码。");}if(other==null)return 1;other=other.Trim().ToUpperInvariant();var peer=Parse(other,!host);
    byte[] key;using(var sha=SHA256.Create())key=sha.ComputeHash(Encoding.ASCII.GetBytes(host?mine+other:other+mine));
    Console.WriteLine("正在双向打洞，关闭窗口即可停止。");
    new Bridge{host=host,net=net,game=game,peer=peer,key=key,local=host?new IPEndPoint(IPAddress.Loopback,27025):null}.Run();
   }
   return 0;
  }catch(Exception e){Console.WriteLine(e.Message);if(args.Length==0)Console.ReadLine();return 1;}
 }
}
