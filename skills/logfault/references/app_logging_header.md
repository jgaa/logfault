# Create an application-local logging header

Logfault prefixes its macros with `LFLOG_` to avoid collisions with common names such as `LOG_INFO`. Define short names in an application-owned header such as `app/logging.h`. Include it from application code and keep these aliases out of public library headers. Check which names the application and its dependencies already define. For example, POSIX `<syslog.h>` defines `LOG_INFO`, so choose an application prefix if both headers need to coexist.

```cpp
#pragma once

// Declare any logfault::toLog overloads for application types here,
// before the first inclusion of the logfault header.
#include <logfault/logfault.h>

#define LOG_INFO   LFLOG_INFO
#define LOG_WARN   LFLOG_WARN
#define LOG_ERROR  LFLOG_ERROR

#define LOG_INFO_N   LFLOG_INFO_EX
#define LOG_WARN_N   LFLOG_WARN_EX
#define LOG_ERROR_N  LFLOG_ERROR_EX

#if __cplusplus >= 202002L
#define LOG_INFO_EX(...) \
    LOGFAULT_LOG_EX__(::logfault::LogLevel::INFO __VA_OPT__(, __VA_ARGS__))
#endif
```

- `LOG_INFO << "Service started";` writes a normal message.
- `LOG_INFO_N << "Configuration loaded";` attaches the file, line, and function at the call site. The handler decides which fields to show.
- `LOG_INFO_EX(ctx) << "Request accepted";` attaches the same source location and extracts structured fields from `ctx`. Declare the matching converter as shown in [Structured object context](log_context.md).

Use the same pattern for the severities the application needs. The plain and source-location aliases work before C++20. The variadic context wrapper requires C++20 and also accepts an empty argument list. Register handlers during application startup so all source files share the application's configured destinations and thresholds.
