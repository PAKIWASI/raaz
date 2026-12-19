#include <chrono>
#include <cstdio>
#include <thread>
#include <poll.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include "../src/sync.hpp"
using namespace raaz; using clk = std::chrono::steady_clock;
static double ms(clk::time_point a){ return std::chrono::duration<double,std::milli>(clk::now()-a).count(); }
static double cpu_ms(){ rusage u; getrusage(RUSAGE_SELF,&u); return u.ru_utime.tv_sec*1e3+u.ru_utime.tv_usec/1e3+u.ru_stime.tv_sec*1e3+u.ru_stime.tv_usec/1e3; }
// session through a counting proxy; returns {wall ms, bytes total}
static std::pair<double,size_t> session(Vault& a, Vault& b){
  int p1[2],p2[2]; socketpair(AF_UNIX,SOCK_STREAM,0,p1); socketpair(AF_UNIX,SOCK_STREAM,0,p2);
  size_t bytes=0; std::atomic<bool> done{false};
  std::jthread proxy([&]{ pollfd f[2]={{p1[1],POLLIN,0},{p2[1],POLLIN,0}}; char buf[65536];
    while(!done){ if(poll(f,2,50)<=0) continue; for(int i=0;i<2;i++) if(f[i].revents&POLLIN){ ssize_t n=read(f[i].fd,buf,sizeof buf); if(n<=0){done=true;break;} bytes+=n; write_full(f[1-i].fd,buf,n);} } });
  std::mutex ma,mb; auto t=clk::now();
  std::jthread th([&]{ run_session(p1[0],a,true,ma); });
  run_session(p2[0],b,false,mb); th.join(); double w=ms(t);
  done=true; proxy.join(); for(int f:{p1[0],p1[1],p2[0],p2[1]}) close(f);
  return {w,bytes};
}
int main(){
  if (sodium_init() < 0) return 1;
  // Argon2id MODERATE (production) cost
  Arr<16> salt{}; auto t=clk::now(); derive_account("correct horse battery", salt, false); printf("argon2id_moderate_ms %.0f (memlimit %zu MiB)\n", ms(t), (size_t)crypto_pwhash_MEMLIMIT_MODERATE>>20);
  std::remove("/tmp/bA.db"); std::remove("/tmp/bB.db");
  auto a=create_vault("/tmp/bA.db","pw",nullptr,true).value(); auto iv=member_invite(a); auto b=create_vault("/tmp/bB.db","pw",&iv,true).value();
  // seal/open cost and record size
  Entry e{"github-ci-token","ci-bot","ghp_0123456789abcdefghijklmnopqrstuvwxyz","https://github.com",""};
  t=clk::now(); Record r; for(int i=0;i<1000;i++) r=seal(new_id(),1,false,e,a.keys,a.dev); printf("seal_us %.1f\n", ms(t));
  t=clk::now(); for(int i=0;i<1000;i++) open(r,a.keys); printf("open_us %.1f\n", ms(t));
  printf("record_wire_bytes %zu ct %zu\n", encode(r).size(), r.ct.size());
  // 1000 secrets on A
  t=clk::now(); for(int i=0;i<1000;i++){ e.title="secret-"+std::to_string(i); put_entry(a,new_id(),e);} printf("insert_1000_ms %.0f\n", ms(t));
  struct stat s; stat("/tmp/bA.db",&s); printf("db_bytes_1000 %ld (+wal)\n",(long)s.st_size);
  double c0=cpu_ms(); auto [w1,b1]=session(a,b); printf("full_sync_1000: wall %.1f ms, bytes %zu, cpu(both ends) %.1f ms\n",w1,b1,cpu_ms()-c0);
  c0=cpu_ms(); auto [w2,b2]=session(a,b); printf("idle_sync_1000: wall %.1f ms, bytes %zu, cpu %.1f ms\n",w2,b2,cpu_ms()-c0);
  // average idle over 50 sessions
  c0=cpu_ms(); size_t tb=0; t=clk::now(); for(int i=0;i<50;i++){ tb+=session(a,b).second; } printf("idle_avg: wall %.2f ms, cpu %.2f ms, bytes %zu\n", ms(t)/50, (cpu_ms()-c0)/50, tb/50);
  // one change
  put_entry(a,new_id(),e); c0=cpu_ms(); auto [w3,b3]=session(a,b); printf("one_change_sync: wall %.1f ms, bytes %zu, cpu %.1f\n",w3,b3,cpu_ms()-c0);
  // 100 secrets idle
  std::remove("/tmp/bC.db"); std::remove("/tmp/bD.db");
  auto c=create_vault("/tmp/bC.db","pw",nullptr,true).value(); auto ic=member_invite(c); auto d=create_vault("/tmp/bD.db","pw",&ic,true).value();
  for(int i=0;i<100;i++) put_entry(c,new_id(),e);
  session(c,d);
  c0=cpu_ms(); tb=0; t=clk::now(); for(int i=0;i<50;i++) tb+=session(c,d).second; printf("idle_avg_100: wall %.2f ms, cpu %.2f ms, bytes %zu\n", ms(t)/50,(cpu_ms()-c0)/50,tb/50);
}
