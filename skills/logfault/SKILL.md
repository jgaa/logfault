---
name: logfault
description: Add or maintain logfault logging in C++ projects, including handler setup, severity filtering, source locations, structured object context, and forwarding Qt diagnostics through logfault.
---

# Use logfault in C++

Use the project's logging wrapper if it has one. Otherwise include `<logfault/logfault.h>`. Logfault is header-only. For a CMake package installation use `find_package(logfault CONFIG REQUIRED)` and link `logfault::logfault`. To fetch the source, use `git clone https://github.com/jgaa/logfault.git`. For a vendored checkout use its CMake target or expose its `include` directory. Keep header configuration macros consistent across translation units and define them before the first inclusion.

## Fetch logfault with CMake

In a project using CMake 3.14 or later, add this alongside your application target. This example pins a specific upstream commit so builds use the same version.

```cmake
include(FetchContent)
FetchContent_Declare(logfault
    GIT_REPOSITORY https://github.com/jgaa/logfault.git
    GIT_TAG 8d22e72a02c865037dcb5f2a529ec4826fc36aeb
)
FetchContent_MakeAvailable(logfault)
target_link_libraries(my_app PRIVATE logfault::logfault)
```

Replace `my_app` with your existing target. If your project already pins logfault, keep its selected revision unless you intend to upgrade it.

## Set up logging at startup

Register handlers once, before the events you need to capture. Each handler has its own threshold. With an `INFO` threshold, a handler accepts `ERROR`, `WARN`, `NOTICE`, and `INFO`. `DEBUGGING` adds debug records and `TRACE` adds trace records. Register both a console and a file handler if you need both destinations. Log macros skip their streamed expressions when no handler accepts the severity, so keep required side effects out of those expressions.

```cpp
#include <logfault/logfault.h>
#include <iostream>
#include <memory>

int main() {
    using namespace logfault;
    LogManager::Instance().AddHandler(
        std::make_unique<StreamHandler>(std::clog, LogLevel::INFO));
    LFLOG_INFO << "Service started";
}
```

The example uses C++14. The manager owns the handler. A stream supplied by reference must outlive its handler.

## Choose a log macro

- Use `LFLOG_ERROR`, `LFLOG_WARN`, `LFLOG_NOTICE`, `LFLOG_INFO`, `LFLOG_DEBUG`, or `LFLOG_TRACE` with `<<`. The enum spelling for debug is `LogLevel::DEBUGGING`.
- Append `_EX` to a built-in macro to attach the file, line, and function. A handler's formatting controls which attached fields appear.
- For shorter names such as `LOG_INFO` and `LOG_INFO_N`, read [Application-local logging header](references/app_logging_header.md). For C++20 context calls such as `LOG_INFO_EX(ctx)`, read [Structured object context](references/log_context.md).

For independent console and file options, JSON output, and startup errors, read [CLI options and initialization](references/cli_options_and_init.md). To send Qt diagnostics through the same handlers as application logs, read [Qt logging](references/qt_logging.md).
