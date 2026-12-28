#include "security.hpp"
#include <algorithm>
#include <cctype>
#include <sstream>
#include <regex>
#include <openssl/sha.h>
#include <iomanip>
#include <arpa/inet.h>
namespace security {
using nlohmann::json;
json auditPassword(const std::string& p) {
    int score=0; json tips=json::array();
    bool upper=false, lower=false, digit=false, special=false;
    for(unsigned char c:p){ upper|=std::isupper(c); lower|=std::islower(c); digit|=std::isdigit(c); special|=!std::isalnum(c); }
    if(p.size()>=8) score+=20; else tips.push_back("Use at least 8 characters.");
    if(p.size()>=12) score+=20; else tips.push_back("Aim for 12 or more characters.");
    if(upper) score+=15; else tips.push_back("Add an uppercase letter.");
    if(lower) score+=15; else tips.push_back("Add a lowercase letter.");
    if(digit) score+=15; else tips.push_back("Add a number.");
    if(special) score+=15; else tips.push_back("Add a special character.");
    std::string level=score>=85?"Very strong":score>=65?"Strong":score>=40?"Medium":"Weak";
    return {{"score",score},{"level",level},{"recommendations",tips},{"stored",false}};
}
json analyzeLogs(const std::string& logs,const std::string& keyword) {
    std::istringstream in(logs); std::string line; json rows=json::array(); int failed=0,errors=0,warnings=0,matched=0;
    while(std::getline(in,line)) {
        std::string low=line; std::transform(low.begin(),low.end(),low.begin(),[](unsigned char c){return std::tolower(c);});
        bool f=low.find("failed")!=std::string::npos || low.find("login failure")!=std::string::npos;
        bool e=low.find("error")!=std::string::npos; bool w=low.find("warning")!=std::string::npos;
        bool k=keyword.empty() || low.find(keyword)!=std::string::npos;
        if(f)++failed;if(e)++errors;if(w)++warnings;if(k)++matched;
        if(k && (f||e||w)) rows.push_back({{"message",line},{"type",f?"FAILED_LOGIN":e?"ERROR":"WARNING"},{"suspicious",f}});
    }
    return {{"failed_logins",failed},{"errors",errors},{"warnings",warnings},{"keyword_matches",matched},{"events",rows}};
}
json analyzeIp(const std::string& ip) {
    // Strict IPv4 validation and classification; IPv6 syntax checked with inet_pton.
    unsigned char buf[16];
    if(inet_pton(AF_INET,ip.c_str(),buf)==1) {
        int a=buf[0],b=buf[1]; bool priv=(a==10)||(a==172&&b>=16&&b<=31)||(a==192&&b==168)||(a==127);
        return {{"valid",true},{"version",4},{"scope",priv?"Private / loopback":"Public"},{"note","Classification only; no network scan performed."}};
    }
    if(inet_pton(AF_INET6,ip.c_str(),buf)==1) {
        bool loop=true; for(int i=0;i<15;i++) loop &= buf[i]==0; loop &= buf[15]==1;
        bool priv=(buf[0]&0xfe)==0xfc || loop || (buf[0]==0xfe && (buf[1]&0xc0)==0x80);
        return {{"valid",true},{"version",6},{"scope",priv?"Private / local":"Global or other"},{"note","Classification only; no network scan performed."}};
    }
    return {{"valid",false},{"error","Invalid IPv4 or IPv6 address."}};
}
json hashFileContent(const std::string& content,const std::string& expected) {
    unsigned char hash[SHA256_DIGEST_LENGTH]; SHA256(reinterpret_cast<const unsigned char*>(content.data()),content.size(),hash);
    std::ostringstream out; for(unsigned char c:hash) out<<std::hex<<std::setw(2)<<std::setfill('0')<<(int)c;
    std::string actual=out.str(), exp=expected; std::transform(exp.begin(),exp.end(),exp.begin(),::tolower);
    return {{"sha256",actual},{"compared",!expected.empty()},{"status",expected.empty()?"HASH_GENERATED":(actual==exp?"MATCH":"MODIFIED")},{"stored",false}};
}
}
