#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <bcrypt.h>
#include <mstcpip.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR,12)
#endif
#include <string>
#include <vector>
#include <thread>
#include <mutex>
#include <atomic>
#include <algorithm>
#include <memory>
#include <stdexcept>
#pragma comment(lib,"ws2_32.lib")
#pragma comment(lib,"bcrypt.lib")
#pragma comment(lib,"user32.lib")
#pragma comment(lib,"gdi32.lib")
using namespace std;
using B=unsigned char;
using Addr=sockaddr_in;
using Bytes=vector<B>;
HWND win,role,code,input,action,statusLine,stats,copyBtn;
mutex guard;
string mine,other;
wstring state=L"选择角色，生成本次联机码。",detail;
atomic<int> epoch{0},phase{0};
void report(int id,wstring s,wstring d=L""){lock_guard<mutex> g(guard);if(id==epoch){state=s;detail=d;}}
Addr addr(unsigned long ip,int port){Addr a{};a.sin_family=AF_INET;a.sin_addr.s_addr=ip;a.sin_port=htons((u_short)port);return a;}
bool same(Addr a,Addr b){return a.sin_addr.s_addr==b.sin_addr.s_addr&&a.sin_port==b.sin_port;}
string label(Addr a){char buf[32];inet_ntop(AF_INET,&a.sin_addr,buf,sizeof buf);return string(buf)+":"+to_string(ntohs(a.sin_port));}
struct Sock{
 SOCKET s=INVALID_SOCKET;
 Sock(bool local,int port){
 s=socket(AF_INET,SOCK_DGRAM,0);BOOL on=TRUE,off=FALSE;DWORD ret;
 setsockopt(s,SOL_SOCKET,SO_EXCLUSIVEADDRUSE,(char*)&on,sizeof on);
 WSAIoctl(s,SIO_UDP_CONNRESET,&off,sizeof off,nullptr,0,&ret,nullptr,nullptr);
 auto a=addr(local?htonl(INADDR_LOOPBACK):0,port);
 if(bind(s,(sockaddr*)&a,sizeof a)){closesocket(s);throw runtime_error("bind");}
 }
 ~Sock(){closesocket(s);}
 void send(const B* b,int n,Addr a){if(sendto(s,(const char*)b,n,0,(sockaddr*)&a,sizeof a)<0)throw runtime_error("send");}
 int recv(B*b,int n,Addr &a){int l=sizeof a;return recvfrom(s,(char*)b,n,0,(sockaddr*)&a,&l);}
};
void rnd(B*b,int n){if(BCryptGenRandom(nullptr,b,n,BCRYPT_USE_SYSTEM_PREFERRED_RNG))throw runtime_error("random");}
int u16(B*b){return 256*b[0]+b[1];}
Addr discover(Sock& s,int id,int which){
 const char* names[]={"stun.cloudflare.com","stun.l.google.com","stun1.l.google.com"};
 addrinfo hints{},*res=nullptr;hints.ai_family=AF_INET;hints.ai_socktype=SOCK_DGRAM;
 if(getaddrinfo(names[which],which?"19302":"3478",&hints,&res))return {};
 Addr dest=*(Addr*)res->ai_addr;freeaddrinfo(res);
 B q[20]={0,1,0,0,33,18,164,66};rnd(q+8,12);
 for(int k=0;k<2&&id==epoch;k++){
  s.send(q,20,dest);auto end=GetTickCount64()+1000;
  while(id==epoch&&GetTickCount64()<end){
   WSAPOLLFD p{s.s,POLLRDNORM,0};if(WSAPoll(&p,1,100)<=0)continue;
   B b[2048];Addr from{};int n=s.recv(b,sizeof b,from);
   if(n<20||!same(from,dest)||u16(b)!=257||u16(b+2)+20!=n||memcmp(b+4,q+4,16))continue;
   for(int i=20;i+4<=n;){int l=u16(b+i+2);if(i+4+l>n)break;
    if(u16(b+i)==32&&l==8&&b[i+5]==1){unsigned long ip;memcpy(&ip,b+i+8,4);return addr(ip^htonl(0x2112a442),u16(b+i+6)^0x2112);}
    i+=4+((l+3)&~3);
   }
  }
 }
 return {};
}
Addr parse(string c,bool host){
 if(c.size()<40||c.substr(0,2)!=(host?"C-":"H-"))throw runtime_error("code");
 auto end=c.size()-33,pos=c.find(':');
 if(c[end]!='-'||pos==string::npos||pos>=end||c.find_first_not_of("0123456789ABCDEF",end+1)!=string::npos)throw runtime_error("code");
 unsigned long ip;int port=0;
 if(inet_pton(AF_INET,c.substr(2,pos-2).c_str(),&ip)!=1)throw runtime_error("code");
 for(size_t i=pos+1;i<end;i++){if(!isdigit((B)c[i])||port>6553)throw runtime_error("code");port=port*10+c[i]-48;}
 unsigned long v=ntohl(ip);
 if(port<1||port>65535||v>>24==0||v>>24==127||v>>24==10||v>>28>=14||v>>16==0xa9fe||v>>16==0xc0a8||v>>20==0xac1)throw runtime_error("code");
 return addr(ip,port);
}
struct Auth{
 B key[32];unsigned long long top=0,mask=0,seq=0;
 Auth(string pair){if(BCryptHash(BCRYPT_SHA256_ALG_HANDLE,nullptr,0,(B*)pair.data(),(ULONG)pair.size(),key,32))throw runtime_error("hash");}
 void mac(B*b,int n,B*out){if(BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE,key,32,b,n,out,32))throw runtime_error("hash");}
 Bytes pack(bool host,B* data,int n){Bytes b(n+25);b[0]=host?1:2;++seq;memcpy(b.data()+1,&seq,8);if(n)memcpy(b.data()+9,data,n);B tag[32];mac(b.data(),n+9,tag);memcpy(b.data()+n+9,tag,16);return b;}
 bool valid(bool host,B*b,int n){
 if(n<25||b[0]!=(host?2:1))return false;
 B tag[32];mac(b,n-16,tag);int d=0;for(int i=0;i<16;i++)d|=tag[i]^b[n-16+i];if(d)return false;
 unsigned long long x;memcpy(&x,b+1,8);if(!x||(x<=top&&top-x>=64))return false;
 if(x>top){mask=x-top>=64?0:mask<<(x-top);top=x;}
 auto bit=1ULL<<(top-x);if(mask&bit)return false;mask|=bit;return true;
 }
};

void run(int id,bool host){
 try{
 Sock net(false,0),game(true,host?0:27026);
 Addr ep{};int node=0;
 for(;node<3&&id==epoch;node++){ep=discover(net,id,node);if(ep.sin_port)break;}
 if(id!=epoch)return;
 if(!ep.sin_port){report(id,L"公网映射查询失败",L"三个 STUN 节点均无响应，请检查 UDP 网络。");return;}
 B salt[16];rnd(salt,16);string own=(host?"H-":"C-")+label(ep)+"-",target;
 for(B v:salt){const char* hex="0123456789ABCDEF";own+=hex[v>>4];own+=hex[v&15];}
 {lock_guard<mutex> g(guard);if(id!=epoch)return;mine=own;phase=2;}
 report(id,L"已生成连接码",L"私聊互换连接码。不要公开发布。");
 auto refresh=GetTickCount64()+12000;
 while(id==epoch){
  {lock_guard<mutex> g(guard);target=other;}
  if(!target.empty())break;
  if(GetTickCount64()>refresh){auto now=discover(net,id,node);if(now.sin_port&&!same(now,ep)){report(id,L"公网映射变化，请停止后重试");return;}refresh=GetTickCount64()+12000;}
  Sleep(60);
 }
 if(id!=epoch)return;
 Addr peer=parse(target,host),local=host?addr(htonl(INADDR_LOOPBACK),27025):Addr{};
 Auth auth(host?own+target:target+own);Bytes b(65536);auto start=GetTickCount64(),next=start,show=start,last=0ULL;
 unsigned long long up=0,down=0,invalid=0;bool online=false,changed=false;
 auto send=[&](B*data,int n){auto packet=auth.pack(host,data,n);net.send(packet.data(),(int)packet.size(),peer);};
 while(id==epoch){
  auto now=GetTickCount64();if(online&&now-last>15000)online=false;
  if(now>=next){send(nullptr,0);next=now+(online?2500:now-start<30000?350:1500);}
  if(now>=show){
   wstring title=online?L"已收到认证包":L"正在尝试直连";
   wstring hint;
   if(!online)hint=now-start>30000?L"未收到认证包。请核对双方连接码，受限网络可能需要中继。":L"请确认另一方也已点击连接。";
   else if(host)hint=!down?L"等待朋友从游戏加入":!up?L"请求已发给服务器，未收到回包。检查 UDP 27025。":L"服务器已回包";
   else hint=!up?L"游戏中输入 127.0.0.1:27026，需使用 Online 客户端":!down?L"游戏已发包，等待房主服务器回包":L"双向数据传输中";
   if(changed)title+=L" · 已适配端口变化";
   report(id,title,hint+L"\n本地发出 "+to_wstring(up)+L"     对端发来 "+to_wstring(down)+L"     验证失败 "+to_wstring(invalid));show=now+400;
  }
  WSAPOLLFD p[2]={{net.s,POLLRDNORM,0},{game.s,POLLRDNORM,0}};if(WSAPoll(p,2,50)<0)throw runtime_error("poll");
  Addr from{};
  if(p[0].revents&POLLRDNORM){
   int n=net.recv(b.data(),65536,from);
   if(n<25||from.sin_addr.s_addr!=peer.sin_addr.s_addr)continue;
   auto previous=auth.top;
   if(!auth.valid(host,b.data(),n)){invalid++;continue;}
   if(peer.sin_port!=from.sin_port&&auth.top>previous){peer.sin_port=from.sin_port;changed=true;next=0;}
   last=GetTickCount64();if(!online){online=true;send(nullptr,0);}
   if(n>25&&local.sin_port){game.send(b.data()+9,n-25,local);down++;}
  }
  if(p[1].revents&POLLRDNORM){
   int n=game.recv(b.data(),65536,from);if(n<=0||n>65482||(host&&!same(local,from)))continue;
   if(!host)local=from;
   if(online){send(b.data(),n);up++;}
  }
 }
 }catch(exception&e){report(id,string(e.what())=="bind"?L"端口被占用，请关闭旧版工具后重试":L"连接出错，请停止后重试",L"朋友模式需要独占本机 UDP 27026。");}
}
HFONT font,large;
HWND ctrl(const wchar_t*cls,const wchar_t*text,DWORD style,int x,int y,int w,int h,int id=0){
 auto c=CreateWindowW(cls,text,WS_CHILD|WS_VISIBLE|style,x,y,w,h,win,(HMENU)(INT_PTR)id,nullptr,nullptr);
 SendMessage(c,WM_SETFONT,(WPARAM)font,TRUE);return c;
}
void reset(){
 {lock_guard<mutex>g(guard);epoch++;phase=0;mine.clear();other.clear();state=L"准备就绪";detail=L"房主需启动独立服务器，朋友需退出旧版工具。";}
 SetWindowText(code,L"");SetWindowText(input,L"");SetWindowText(action,L"生成连接码");EnableWindow(role,TRUE);EnableWindow(input,TRUE);EnableWindow(action,TRUE);EnableWindow(copyBtn,FALSE);
}
LRESULT CALLBACK proc(HWND h,UINT msg,WPARAM w,LPARAM l){
 switch(msg){
 case WM_CREATE:{
 win=h;font=CreateFontW(-17,0,0,0,400,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Microsoft YaHei UI");
 large=CreateFontW(-28,0,0,0,600,0,0,0,DEFAULT_CHARSET,0,0,CLEARTYPE_QUALITY,0,L"Segoe UI");
 SendMessage(ctrl(L"STATIC",L"MenyooLink",0,26,18,320,42),WM_SETFONT,(WPARAM)large,TRUE);
 role=ctrl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP,406,24,200,140);
 for(auto s:{L"朋友   ·   加入",L"房主   ·   已开服"})SendMessage(role,CB_ADDSTRING,0,(LPARAM)s);
 SendMessage(role,CB_SETCURSEL,0,0);
 ctrl(L"STATIC",L"我的连接码",0,26,80,300,26);
 code=ctrl(L"EDIT",L"",ES_READONLY|ES_AUTOHSCROLL|WS_BORDER,26,110,490,31);
 copyBtn=ctrl(L"BUTTON",L"复制",0,526,108,80,35,1);
 ctrl(L"STATIC",L"对方的连接码",0,26,163,300,26);
 input=ctrl(L"EDIT",L"",WS_TABSTOP|ES_AUTOHSCROLL|WS_BORDER,26,193,580,32);
 SendMessage(input,EM_SETLIMITTEXT,100,0);
 action=ctrl(L"BUTTON",L"生成连接码",BS_DEFPUSHBUTTON|WS_TABSTOP,26,246,380,45,2);
 ctrl(L"BUTTON",L"停止 / 重置",WS_TABSTOP,418,246,188,45,3);
 statusLine=ctrl(L"STATIC",L"",0,26,316,580,29);
 stats=ctrl(L"STATIC",L"",0,26,349,580,65);
 reset();SetTimer(h,1,160,nullptr);return 0;}
 case WM_CTLCOLORSTATIC:{auto dc=(HDC)w;SetTextColor(dc,(HWND)l==statusLine?RGB(0,100,180):RGB(32,42,56));SetBkColor(dc,RGB(246,248,252));return (LRESULT)GetClassLongPtr(h,GCLP_HBRBACKGROUND);}
 case WM_TIMER:{lock_guard<mutex>g(guard);
 if(phase==2&&!GetWindowTextLength(code)){SetWindowTextA(code,mine.c_str());EnableWindow(copyBtn,TRUE);EnableWindow(action,TRUE);SetWindowText(action,L"连接");}
 SetWindowText(statusLine,state.c_str());SetWindowText(stats,detail.c_str());return 0;}
 case WM_COMMAND:{
 if(LOWORD(w)==1){SendMessage(code,EM_SETSEL,0,-1);SendMessage(code,WM_COPY,0,0);}
 if(LOWORD(w)==3)reset();
 if(LOWORD(w)==2){
 bool host=SendMessage(role,CB_GETCURSEL,0,0)==1;
 if(phase==0){phase=1;EnableWindow(role,FALSE);EnableWindow(action,FALSE);report(epoch,L"正在查询公网映射…");thread(run,epoch.load(),host).detach();}
 else if(phase==2){char buf[128]={};GetWindowTextA(input,buf,sizeof buf);string s(buf);s.erase(remove_if(s.begin(),s.end(),[](unsigned char c){return isspace(c);}),s.end());for(char& c:s)c=(char)toupper((B)c);
 try{parse(s,host);}catch(...){report(epoch,L"连接码格式或角色不对，请检查后重试");return 0;}
 lock_guard<mutex> g(guard);other=s;phase=3;EnableWindow(action,FALSE);EnableWindow(input,FALSE);}
 }
 return 0;}
 case WM_DESTROY:epoch++;PostQuitMessage(0);return 0;
 }
 return DefWindowProc(h,msg,w,l);
}
int WINAPI wWinMain(HINSTANCE instance,HINSTANCE,PWSTR args,int){
 WSADATA d;if(WSAStartup(MAKEWORD(2,2),&d))return 1;
 if(wstring(args)==L"--test"){
 Auth a("test"),b("test");B bytes[]={4,5,6};auto msg=a.pack(true,bytes,3);msg[9]^=1;if(b.valid(false,msg.data(),28))return 2;msg[9]^=1;
 B tag[]={0x6e,0xcb,0xa2,0xd8,0x1d,0x69,0x21,0x6d,0x7f,0xc0,0x03,0xee,0xb2,0xa1,0x51,0x94};
 if(memcmp(msg.data()+12,tag,16))return 4;
 Sock x(true,0),y(true,0);
 auto transfer=[&](Sock& tx,Sock& rx,Auth& auth,bool receiver,Bytes packet){
 Addr dst{},from{};int len=sizeof dst;
 if(getsockname(rx.s,(sockaddr*)&dst,&len))return false;
 tx.send(packet.data(),(int)packet.size(),dst);
 WSAPOLLFD p{rx.s,POLLRDNORM,0};if(WSAPoll(&p,1,1000)<=0)return false;
 B buf[128];int n=rx.recv(buf,sizeof buf,from);
 return n==28&&auth.valid(receiver,buf,n)&&!memcmp(buf+9,bytes,3)&&!auth.valid(receiver,buf,n);
 };
 return transfer(x,y,b,false,msg)&&transfer(y,x,a,true,b.pack(false,bytes,3))?0:3;}
 WNDCLASSW wc{};wc.hInstance=instance;wc.lpfnWndProc=proc;wc.lpszClassName=L"MenyooLinkUI";wc.hbrBackground=CreateSolidBrush(RGB(246,248,252));wc.hCursor=LoadCursor(nullptr,IDC_ARROW);RegisterClass(&wc);
 HWND h=CreateWindow(wc.lpszClassName,L"MenyooLink  ·  UDP 直连",WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,CW_USEDEFAULT,CW_USEDEFAULT,650,464,nullptr,nullptr,instance,nullptr);
 ShowWindow(h,SW_SHOW);MSG m;while(GetMessage(&m,nullptr,0,0)>0){TranslateMessage(&m);DispatchMessage(&m);}ExitProcess(0);
}
