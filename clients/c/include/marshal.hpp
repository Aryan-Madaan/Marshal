// C++17 wrapper for marshal.h, header only. Apache 2.0, see LICENSE.
//
// Every failure is an exception derived from marshal_ai::Error, so nothing can
// be mistaken for "allow". A Client may be shared between threads; call
// curl_global_init() first, as for the C library.
#ifndef MARSHAL_HPP
#define MARSHAL_HPP

#include <cstdlib>
#include <exception>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <typeinfo>
#include <utility>
#include <vector>

#if __has_include(<cxxabi.h>)
#include <cxxabi.h>
#define MARSHAL_HAS_CXXABI 1
#endif

#include "marshal.h"

namespace marshal_ai {

struct Error : std::runtime_error {
    Error(marshal_status s, const std::string &what) : std::runtime_error(what), status(s) {}
    marshal_status status;
};
/// A policy said no. The tool did not run.
struct Refused : Error {
    using Error::Error;
};
/// A person has to approve the call. The tool did not run.
struct Pending : Error {
    Pending(const std::string &what, std::string id) : Error(MARSHAL_PENDING, what), approval_id(std::move(id)) {}
    std::string approval_id;
};
/// No usable answer from Marshal. The tool did not run.
struct Unavailable : Error {
    using Error::Error;
};
/// The tool RAN, but its result may not be used. Don't run it again.
struct Withheld : Error {
    using Error::Error;
};

/// A tool call. `arguments` is a JSON object as text; empty strings are unset.
struct Call {
    std::string principal, tool, arguments;
    std::vector<std::string> on_behalf_of{};
    std::string context{}, run_id{};
    /// Return true to abandon a request; checked about once a second. Must not throw.
    std::function<bool()> cancelled{};
};

/// Which model to use for `logical_name`. Empty strings are unset.
struct ModelRequest {
    std::string principal, logical_name;
    std::vector<std::string> on_behalf_of{};
    std::string context{}, run_id{};
};

/// The agent and model a report is about.
struct ModelCall {
    std::string principal, model;
    std::vector<std::string> on_behalf_of{};
    std::string run_id{};
};

struct Model {
    std::string model;
    std::vector<std::string> fallbacks;
};

class Client {
public:
    /// `options` is the C struct; value-initialise it: `marshal_options o{};`
    explicit Client(const marshal_options &options) {
        marshal_client *raw = nullptr;
        check_setup(marshal_client_new(&options, &raw));
        client_.reset(raw);
    }
    /// Over your own transport, mainly for tests.
    explicit Client(const marshal_transport &transport) {
        marshal_client *raw = nullptr;
        check_setup(marshal_client_new_with_transport(&transport, &raw));
        client_.reset(raw);
    }

    /// Returns only if the tool call may run.
    void authorize(const Call &call) {
        View view(call);
        Reply reply;
        check(marshal_authorize(get(), &view.call, &reply.value), reply);
    }

    /// The result as Marshal lets the agent see it, as JSON.
    std::string check_result(const Call &call, const std::string &result_json) {
        View view(call);
        Reply reply;
        check(marshal_check_result(get(), &view.call, result_json.c_str(), &reply.value), reply);
        return reply.value.result_json;
    }

    Model resolve_model(const ModelRequest &from) {
        const auto subjects = pointers(from.on_behalf_of);
        marshal_model_request request{};
        request.principal = from.principal.c_str();
        request.logical_name = from.logical_name.c_str();
        request.on_behalf_of = subjects.data();
        request.on_behalf_of_len = subjects.size();
        request.context_json = optional(from.context);
        request.run_id = optional(from.run_id);
        Reply reply;
        check(marshal_resolve_model(get(), &request, &reply.value), reply);
        Model model{reply.value.model, {}};
        for (size_t i = 0; i < reply.value.fallbacks_len; i++) model.fallbacks.emplace_back(reply.value.fallbacks[i]);
        return model;
    }

    void report_usage(const ModelCall &from, unsigned long prompt_tokens, unsigned long completion_tokens) {
        const auto subjects = pointers(from.on_behalf_of);
        const marshal_model_call call = model_call(from, subjects);
        Reply reply;
        check(marshal_report_usage(get(), &call, prompt_tokens, completion_tokens, &reply.value), reply);
    }

    /// `error_type` is a type name such as "Timeout", never a message.
    void report_model(const ModelCall &from, bool success, double latency_ms, const char *error_type = nullptr) {
        const auto subjects = pointers(from.on_behalf_of);
        const marshal_model_call call = model_call(from, subjects);
        Reply reply;
        check(marshal_report_model(get(), &call, success, latency_ms, error_type, &reply.value), reply);
    }

    /// Asks, runs `tool` only on "allow", reports the outcome and returns the
    /// checked result. `tool` takes the authorized arguments (const
    /// std::string &) and returns its result as JSON text. Whatever it throws
    /// is rethrown after the failure is reported.
    template <class Tool>
    std::string guard(const Call &call, Tool &&tool) {
        struct State {
            Tool &tool;
            std::exception_ptr thrown;
            std::string type;
        } state{tool, nullptr, {}};
        // No exception may cross the C frames, so it is carried around them.
        auto run = [](void *ctx, const char *arguments, char **result, const char **error_type) -> int {
            State &s = *static_cast<State *>(ctx);
            try {
                const std::string out = s.tool(std::string(arguments));
                // An embedded NUL would cut the result short: send what can't pass.
                const bool whole = out.find('\0') == std::string::npos;
                *result = copy(whole ? out.c_str() : "not JSON");
                return 0;
            } catch (const std::exception &e) {
                s.thrown = std::current_exception();
                try {
                    s.type = type_name(e);
                } catch (...) {
                }
            } catch (...) {
                s.thrown = std::current_exception();
            }
            *error_type = s.type.empty() ? "Error" : s.type.c_str();
            return 1;
        };
        View view(call);
        Reply reply;
        char *result = nullptr;
        const marshal_status status = marshal_guard(get(), &view.call, run, &state, &result, &reply.value);
        std::unique_ptr<char, void (*)(void *)> owned(result, std::free);
        if (state.thrown) std::rethrow_exception(state.thrown);
        check(status, reply);
        return owned.get();
    }

private:
    struct Free {
        void operator()(marshal_client *c) const { marshal_client_free(c); }
    };
    struct Reply {
        marshal_reply value{};
        Reply() = default;
        Reply(const Reply &) = delete;
        Reply &operator=(const Reply &) = delete;
        ~Reply() { marshal_reply_clear(&value); }
    };
    static std::vector<const char *> pointers(const std::vector<std::string> &strings) {
        std::vector<const char *> out;
        for (const auto &s : strings) out.push_back(s.c_str());
        return out;
    }

    static const char *optional(const std::string &s) { return s.empty() ? nullptr : s.c_str(); }

    static marshal_model_call model_call(const ModelCall &from, const std::vector<const char *> &subjects) {
        return {from.principal.c_str(), from.model.c_str(), subjects.data(), subjects.size(), optional(from.run_id)};
    }

    // The C view of a Call; it borrows the Call's strings.
    struct View {
        std::vector<const char *> subjects;
        marshal_call call{};
        explicit View(const Call &c) : subjects(pointers(c.on_behalf_of)) {
            call.principal = c.principal.c_str();
            call.tool = c.tool.c_str();
            call.arguments_json = c.arguments.c_str();
            call.on_behalf_of = subjects.data();
            call.on_behalf_of_len = subjects.size();
            call.context_json = optional(c.context);
            call.run_id = optional(c.run_id);
            if (c.cancelled) {
                call.cancelled = [](void *f) -> int { return (*static_cast<const std::function<bool()> *>(f))(); };
                call.cancel_ctx = const_cast<std::function<bool()> *>(&c.cancelled);
            }
        }
    };

    static char *copy(const char *text) {
        const size_t n = std::char_traits<char>::length(text) + 1;
        char *out = static_cast<char *>(std::malloc(n));
        if (out) std::char_traits<char>::copy(out, text, n);
        return out;
    }

    static std::string type_name(const std::exception &e) {
        std::string name = typeid(e).name();
#ifdef MARSHAL_HAS_CXXABI
        int failed = 0;
        std::unique_ptr<char, void (*)(void *)> plain(abi::__cxa_demangle(name.c_str(), nullptr, nullptr, &failed),
                                                      std::free);
        if (!failed && plain) name = plain.get();
#endif
        name = name.substr(0, name.find('<'));
        const auto colon = name.rfind(':');
        return colon == std::string::npos ? name : name.substr(colon + 1);
    }

    static void check_setup(marshal_status status) {
        if (status != MARSHAL_OK) throw Error(status, "invalid Marshal client setup");
    }

    static void check(marshal_status status, const Reply &reply) {
        if (status == MARSHAL_OK) return;
        std::string what = marshal_status_name(status);
        if (reply.value.reason) what += std::string(": ") + reply.value.reason;
        switch (status) {
        case MARSHAL_REFUSED: throw Refused(status, what);
        case MARSHAL_PENDING: throw Pending(what, reply.value.approval_id ? reply.value.approval_id : "");
        case MARSHAL_UNAVAILABLE: throw Unavailable(status, what);
        case MARSHAL_WITHHELD: throw Withheld(status, what);
        default: throw Error(status, what);
        }
    }

    marshal_client *get() const { return client_.get(); }

    std::unique_ptr<marshal_client, Free> client_;
};

}  // namespace marshal_ai

#endif
