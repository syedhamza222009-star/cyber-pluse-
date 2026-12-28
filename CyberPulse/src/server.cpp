#include "server.hpp"
#include "dsa.hpp"
#include "security.hpp"
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <mutex>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <iostream>
using json=nlohmann::json;
static std::mutex dataMutex;
static std::vector<json> threats={
 {{"id",1},{"name","Suspicious Login Burst"},{"category","Authentication"},{"severity","Critical"},{"risk",96},{"status","Investigating"},{"timestamp","2026-12-28 09:42"},{"simulated",true}},
 {{"id",2},{"name","Unusual DNS Query"},{"category","Network"},{"severity","High"},{"risk",78},{"status","Open"},{"timestamp","2026-12-28 09:18"},{"simulated",true}},
 {{"id",3},{"name","Policy Violation"},{"category","Endpoint"},{"severity","Medium"},{"risk",52},{"status","Monitoring"},{"timestamp","2026-12-28 08:55"},{"simulated",true}},
 {{"id",4},{"name","Outdated TLS Profile"},{"category","Configuration"},{"severity","Low"},{"risk",21},{"status","Resolved"},{"timestamp","2026-12-28 08:10"},{"simulated",true}}
};
static std::vector<json> events;
static json body(const httplib::Request& r){try{return json::parse(r.body);}catch(...){return json::object();}}
static void reply(httplib::Response& res,const json& j,int code=200){res.status=code;res.set_content(j.dump(2),"application/json");}
void startServer(int port) {
 httplib::Server svr;
 svr.set_payload_max_length(2*1024*1024);
 svr.set_mount_point("/", "./public");
 svr.Get("/api/dashboard",[](const auto&,auto&res){
  std::lock_guard<std::mutex> l(dataMutex); int c=0,h=0,m=0,lo=0; for(auto&t:threats){auto s=t.value("severity","");if(s=="Critical")c++;else if(s=="High")h++;else if(s=="Medium")m++;else lo++;}
  reply(res,{{"total",threats.size()},{"critical",c},{"high",h},{"medium",m},{"low",lo},{"risk_score",threats.empty()?0:std::min(100,(c*25+h*15+m*8+lo*3))},{"system_status","OPERATIONAL"},{"data_mode","SIMULATED"}});
 });
 svr.Get("/api/threats",[](const auto&,auto&res){std::lock_guard<std::mutex>l(dataMutex);reply(res,{{"items",threats},{"simulated",true}});});
 svr.Post("/api/threats",[](const auto&r,auto&res){auto j=body(r);if(!j.contains("name")||!j["name"].is_string()||j["name"]==""){reply(res,{{"error","name is required"}},400);return;}std::lock_guard<std::mutex>l(dataMutex);int id=1;for(auto&t:threats)id=std::max(id,t.value("id",0)+1);j["id"]=id;j["severity"]=j.value("severity","Medium");j["risk"]=j.value("risk",50);j["status"]=j.value("status","Open");j["timestamp"]="Just now";j["simulated"]=true;threats.push_back(j);reply(res,j,201);});
 svr.Put("/api/threats",[](const auto&r,auto&res){auto j=body(r);int id=j.value("id",0);std::lock_guard<std::mutex>l(dataMutex);for(auto&t:threats)if(t.value("id",0)==id){for(auto it=j.begin();it!=j.end();++it)if(it.key()!="id")t[it.key()]=it.value();reply(res,t);return;}reply(res,{{"error","Threat not found"}},404);});
 svr.Delete("/api/threats",[](const auto&r,auto&res){auto j=body(r);int id=j.value("id",0);std::lock_guard<std::mutex>l(dataMutex);auto n=threats.size();threats.erase(std::remove_if(threats.begin(),threats.end(),[&](auto&t){return t.value("id",0)==id;}),threats.end());if(n==threats.size()){reply(res,{{"error","Threat not found"}},404);return;}reply(res,{{"deleted",id}});});
 svr.Post("/api/password-audit",[](const auto&r,auto&res){auto j=body(r);auto p=j.value("password","");if(p.size()>256){reply(res,{{"error","Password input too long"}},413);return;}reply(res,security::auditPassword(p));});
 svr.Post("/api/log-analysis",[](const auto&r,auto&res){auto j=body(r);auto s=j.value("logs","");if(s.size()>1024*1024){reply(res,{{"error","Log input exceeds 1 MB"}},413);return;}reply(res,security::analyzeLogs(s,j.value("keyword","")));});
 svr.Post("/api/ip-analysis",[](const auto&r,auto&res){auto j=body(r);reply(res,security::analyzeIp(j.value("ip","")));});
 svr.Post("/api/file-integrity",[](const auto&r,auto&res){auto j=body(r);auto s=j.value("content","");if(s.size()>1024*1024){reply(res,{{"error","File content exceeds 1 MB"}},413);return;}reply(res,security::hashFileContent(s,j.value("expected","")));});
 svr.Get("/api/events",[](const auto&,auto&res){std::lock_guard<std::mutex>l(dataMutex);reply(res,{{"items",events},{"note","Events generated during this server session."}});});
 svr.Post("/api/dsa",[](const auto&r,auto&res){auto j=body(r);try{std::vector<int>v=j.value("values",std::vector<int>{5,2,8,1,4});auto alg=j.value("algorithm","bubble");int target=j.value("target",4);auto out=dsa::run(alg,v,target);reply(res,{{"algorithm",alg},{"input",v},{"result",out},{"complexity",alg=="bubble"||alg=="selection"||alg=="insertion"?"Time O(n^2), Space O(n)":"Time O(n) or O(log n), Space O(n) for returned copy"}});}catch(const std::exception&e){reply(res,{{"error",e.what()}},400);}});
 svr.Post("/api/terminal",[](const auto&r,auto&res){auto j=body(r);std::string cmd=j.value("command","");json out={{"command",cmd}};if(cmd=="help")out["output"]="help | status | threats | analyze | history | clear";else if(cmd=="status")out["output"]="CYBERPULSE ONLINE — simulated data mode";else if(cmd=="threats"){std::lock_guard<std::mutex>l(dataMutex);out["output"]="Threat records: "+std::to_string(threats.size());}else if(cmd=="analyze")out["output"]="Use Log Analyzer module to submit sample logs.";else if(cmd=="history"){std::lock_guard<std::mutex>l(dataMutex);out["output"]="Session events: "+std::to_string(events.size());}else if(cmd=="clear")out["output"]="CLEAR";else out["output"]="Unknown command. Type help.";{std::lock_guard<std::mutex>l(dataMutex);events.push_back({{"event","Terminal command: "+cmd},{"timestamp","Just now"},{"simulated",true}});}reply(res,out);});
 svr.set_error_handler([](const auto&,auto&res){reply(res,{{"error","Route not found"}},404);});
 svr.listen("0.0.0.0",port);
}
