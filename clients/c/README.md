# Marshal client for C and C++

Asks [Marshal](../../README.md) before your agent's tools run. It holds no rules: `marshal-ai serve` decides
([contract](../CONTRACT.md)), and anything but an explicit "allow" stops the call. A C11 library on libcurl
(7.62+), and a header-only C++17 wrapper, [`marshal.hpp`](include/marshal.hpp). Linux and macOS.

Not packaged yet. Build from a checkout and link it from your CMake project:

```cmake
add_subdirectory(Marshal/clients/c marshal)
target_link_libraries(my_agent PRIVATE Marshal::client)
```

```c
/* curl_global_init(CURL_GLOBAL_DEFAULT) once, before any thread starts */
marshal_options options = {.base_url = "http://127.0.0.1:8787", .token = getenv("MARSHAL_TOKEN")};
marshal_client *client;
if (marshal_client_new(&options, &client) != MARSHAL_OK) return 1;

marshal_call call = {.principal = "support/session-1", .tool = "issue_refund",
                     .arguments_json = "{\"order\":\"42\",\"amount\":30}"};
char *result = NULL;
marshal_reply reply = {0};
if (marshal_guard(client, &call, issue_refund, NULL, &result, &reply) == MARSHAL_OK) use(result);
else fprintf(stderr, "%s: %s\n", marshal_status_name(reply.status), reply.reason ? reply.reason : "");
free(result);
marshal_reply_clear(&reply);
marshal_client_free(client);
```

`issue_refund` is `int issue_refund(void *ctx, const char *arguments_json, char **result_json, const char **error_type)`.
In C++:

```cpp
marshal_options options{};
options.base_url = "http://127.0.0.1:8787";
options.token = std::getenv("MARSHAL_TOKEN");
marshal_ai::Client client(options);
std::string receipt = client.guard({"support/session-1", "issue_refund", R"({"order":"42"})"},
                                   [](const std::string &arguments) { return issue_refund(arguments); });
```

## When Marshal says no, or is down

| C status | C++ exception | did the tool run? |
|---|---|---|
| `MARSHAL_REFUSED` | `Refused` | no |
| `MARSHAL_PENDING` | `Pending` (`approval_id`) | no: approve it, then make the same call again |
| `MARSHAL_UNAVAILABLE` | `Unavailable` | no |
| `MARSHAL_INVALID`, `MARSHAL_NO_MEMORY` | `Error` | no |
| `MARSHAL_TOOL_FAILED` | whatever it threw | yes, and it failed |
| `MARSHAL_WITHHELD` | `Withheld` | **yes**: don't run it again |

If Marshal is down, slow (over 5 seconds), or answers anything unexpected, tools don't run. There is no switch to
carry on without it. If only the report of a finished call fails, you still get the result; set
`on_report_error` to hear about it (it must not throw).

## Threads and memory

Call `curl_global_init` once before starting threads. One client may then be shared by any number of threads;
free it when none is using it. The library only reads the strings you pass. What it hands back is yours: release
a reply with `marshal_reply_clear` before reusing or dropping it, and other strings with `free`. A tool returns a
`malloc`'d string, which the library frees.

## Limits

- Arguments, context and results are JSON text, checked (UTF-8, at most 64 levels deep, 1 MiB) and sent as written.
  The service itself refuses a request over 256 KiB, and this client a reply over 1 MiB.
- No proxy unless you set `proxy`; the environment is ignored. For a private CA, set `ca_file`.
- The token is wiped when the client is freed. libcurl and the system keep their own send buffers, which this
  library can't wipe.
- `cancelled` is checked about once a second while a request waits.
- A DNS lookup can outlast the timeout if your libcurl was built without an asynchronous resolver.

## Test

```bash
cmake -S . -B out -DMARSHAL_SANITIZE=ON && cmake --build out -j3
MARSHAL_PYTHON=/path/to/python-with-marshal ctest --test-dir out --output-on-failure
out/fuzz_json 60           # longer fuzzing of the reply parser
out/overhead               # build with -DCMAKE_BUILD_TYPE=Release and no sanitizers first
```

With a clang that ships libFuzzer, add `-DMARSHAL_LIBFUZZER=ON` and run `out/fuzz_json -max_total_time=60`.

Apache 2.0 licensed, see [LICENSE](../../LICENSE).
