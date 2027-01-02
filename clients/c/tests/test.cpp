// The C++ wrapper.
#include <curl/curl.h>

#include <thread>

#include "marshal.hpp"
#include "support.h"

namespace {

struct Own : std::runtime_error {
    Own() : std::runtime_error("own") {}
};

template <class E, class F>
E thrown(F &&f) {
    try {
        f();
    } catch (const E &e) {
        return e;
    }
    CHECK(!"nothing was thrown");
    std::abort();
}

std::string field(const std::string &line, const std::string &name) {
    auto at = line.find("\"" + name + "\": \"");
    CHECK(at != std::string::npos);
    at += name.size() + 5;
    return line.substr(at, line.find('"', at) - at);
}

marshal_ai::Client client_for(const std::string &url, const std::string &token) {
    marshal_options options{};
    options.base_url = url.c_str();
    options.token = token.c_str();
    return marshal_ai::Client(options);
}

stub_step result_denied(stub *, const char *path, int, const char **body) {
    *body = std::string(path) == "/v1/tools/result" ? "{\"decision\":\"deny\"}" : "{\"decision\":\"allow\"}";
    return STUB_CLOSE;
}

}  // namespace

int main() {
    CHECK(curl_global_init(CURL_GLOBAL_DEFAULT) == CURLE_OK);
    servers s = servers_start();
    const std::string url = field(s.line, "url"), token = field(s.line, "token");
    {
        auto client = client_for(url, token);
        int runs = 0;
        auto echo = [&runs](const std::string &arguments) {
            runs++;
            return arguments;
        };
        const marshal_ai::Call search{"test/cpp", "search", R"({"q": "x"})"};
        CHECK(client.guard(search, echo).find("\"q\"") != std::string::npos && runs == 1);
        client.authorize(search);
        CHECK(client.check_result(search, "[1, 2]") == "[1, 2]");

        thrown<marshal_ai::Refused>([&] { client.guard({"test/cpp", "wipe_disk", "{}"}, echo); });
        const auto pending =
            thrown<marshal_ai::Pending>([&] { client.guard({"test/cpp", "refund", R"({"order": 1})"}, echo); });
        CHECK(!pending.approval_id.empty() && runs == 1);

        // The function's own exception reaches the caller, after one run.
        thrown<Own>([&] {
            client.guard(search, [&](const std::string &) -> std::string {
                runs++;
                throw Own();
            });
        });
        thrown<int>([&] { client.guard(search, [](const std::string &) -> std::string { throw 7; }); });
        CHECK(runs == 2);
        thrown<marshal_ai::Withheld>(
            [&] { client.guard(search, [](const std::string &) { return std::string("1\0", 2); }); });
        thrown<marshal_ai::Error>([&] { client.authorize({"test/cpp", "search", "not JSON"}); });

        const auto model = client.resolve_model({"test/cpp", "chat", {"ann"}, R"({"jurisdiction": "EU"})", "run-1"});
        CHECK(model.model == "small" && model.fallbacks == std::vector<std::string>{"tiny"});
        client.report_usage({"test/cpp", "small", {"ann"}, "run-1"}, 1, 2);
        client.report_model({"test/cpp", "small"}, false, 1.5, "Timeout");
        thrown<marshal_ai::Refused>([&] { client.resolve_model({"test/cpp", "other"}); });

        marshal_ai::Call abandoned = search;
        abandoned.cancelled = [] { return true; };
        thrown<marshal_ai::Unavailable>([&] { client.guard(abandoned, echo); });

        std::vector<std::thread> threads;
        for (int i = 0; i < 8; i++)
            threads.emplace_back([&client, i] {
                const marshal_ai::Call call{"test/t" + std::to_string(i), "search", "{}"};
                for (int j = 0; j < 5; j++) CHECK(client.guard(call, [](const std::string &a) { return a; }) == "{}");
            });
        for (auto &t : threads) t.join();

        auto down = client_for("http://127.0.0.1:1", token);
        thrown<marshal_ai::Unavailable>([&] { down.guard(search, echo); });
        CHECK(runs == 2);
        thrown<marshal_ai::Error>([&] { client_for("http://marshal.example", token); });

        auto withheld = client_for(stub_start(result_denied, nullptr)->url, "t");
        const auto w = thrown<marshal_ai::Withheld>([&] { withheld.guard(search, echo); });
        CHECK(runs == 3 && std::string(w.what()).find("already ran") != std::string::npos);
    }
    servers_stop(&s);
    curl_global_cleanup();
    std::puts("C++ wrapper: all tests passed");
}
