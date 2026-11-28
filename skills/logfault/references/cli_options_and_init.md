# CLI options and initialization

Parse logging options before registering handlers. For example, use `--log-to-console` for the console threshold, `--log-level` for the file threshold, and `--log-file` for the file path. Add the file handler only when a path is supplied and the destination is enabled. Each destination can select JSON independently with `--log-as-json-to-console` or `--log-as-json-to-file`. An explicit `--truncate-log-file` option can request replacing the file contents at startup.

Map CLI values such as `info`, `debug`, and `trace` to `LogLevel::INFO`, `LogLevel::DEBUGGING`, and `LogLevel::TRACE`. An `off` value can disable a destination.

example:
```C++
logfault::LogLevel parseLogLevel(const std::string_view name, const logfault::LogLevel fallback) noexcept {
    if (name == "trace") {
        return logfault::LogLevel::TRACE;
    }
    if (name == "debug") {
        return logfault::LogLevel::DEBUGGING;
    }
    if (name == "info") {
        return logfault::LogLevel::INFO;
    }
    if (name == "notice") {
        return logfault::LogLevel::NOTICE;
    }
    if (name == "warn" || name == "warning") {
        return logfault::LogLevel::WARN;
    }
    if (name == "error") {
        return logfault::LogLevel::ERROR;
    }
    if (name == "off" || name == "false" || name == "disabled" || name.empty()) {
        return logfault::LogLevel::DISABLED;
    }

    return fallback;
}
```

With logfault from this checkout, construct the selected handler as follows. The console constructors borrow the stream. The file constructors own the stream, append by default, and throw `std::runtime_error` if opening the path fails. Report file-open failures through an available destination such as `std::cerr`.

```cpp
using namespace logfault;
auto& logs = LogManager::Instance();

// Choose one console format.
logs.AddHandler(std::make_unique<StreamHandler>(std::clog, console_level));
// logs.AddHandler(std::make_unique<JsonHandler>(
//     std::clog, console_level, JsonHandler::all_fields));

// Choose one file format when file logging is enabled.
// logs.AddHandler(std::make_unique<StreamHandler>(path, file_level, truncate));
logs.AddHandler(std::make_unique<JsonHandler>(
    path, file_level, JsonHandler::all_fields, truncate));
```

The JSON file constructor takes the field mask third and the truncate flag fourth. Passing these arguments in reverse order can compile through implicit conversions and cause unintended truncation. Use `JsonHandler::all_fields` for all built-in fields. Its default field mask omits file and line.
