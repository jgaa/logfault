# Structured object context

In C++20 or later, pass objects as arguments to `LOGFAULT_LOG_EX__` through a project macro. Logfault calls `toLog(object, want_json)` to extract context when a handler formats an accepted record. Declare overloads in namespace `logfault` before including the logfault header so they are visible to the logging template. Define them where the object types are complete.

The overload returns `std::pair<bool, std::string>`. Return `{true, members}` for JSON, where `members` contains comma-separated JSON object members without surrounding braces. `JsonHandler` inserts them into the log record at the top level. Return `{false, text}` for human-readable context, which text handlers render with the message. Use a JSON encoder for arbitrary strings, and choose keys that avoid collisions with the handler's fields and other context objects on the same record.

```cpp
// project/logging.h
#pragma once
#include <string>
#include <utility>

namespace app {
struct RequestContext {
    unsigned request_id;
};
}

namespace logfault {
inline std::pair<bool, std::string>
toLog(const app::RequestContext& ctx, bool want_json) {
    const auto id = std::to_string(ctx.request_id);
    if (want_json) {
        return {true, "\"request_id\":" + id};
    }
    return {false, "request_id=" + id};
}
}

#include <logfault/logfault.h>

#define LOG_INFO_EX(...) \
    LOGFAULT_LOG_EX__(::logfault::LogLevel::INFO __VA_OPT__(, __VA_ARGS__))
```

```cpp
const app::RequestContext ctx{42};
LOG_INFO_EX(ctx) << "Request accepted";
```

A `StreamHandler` record includes `request_id=42` before the message. A JSON record includes a numeric `"request_id":42` alongside the message and other enabled fields. Use a standalone logging statement so the context remains alive through formatting. Keep converters free of side effects since text and JSON handlers can request different representations of the same event. Stream ordinary values after `<<` when they belong in the message itself.

The variadic wrapper supports multiple context objects, for example `LOG_INFO_EX(request, connection) << "Request accepted";`. If one object already supplies the fields you need, passing it alone avoids duplicate JSON keys.
