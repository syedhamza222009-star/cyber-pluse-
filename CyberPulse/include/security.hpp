#pragma once
#include <string>
#include <nlohmann/json.hpp>
namespace security {
nlohmann::json auditPassword(const std::string& password);
nlohmann::json analyzeLogs(const std::string& logs, const std::string& keyword);
nlohmann::json analyzeIp(const std::string& ip);
nlohmann::json hashFileContent(const std::string& content, const std::string& expected);
}
