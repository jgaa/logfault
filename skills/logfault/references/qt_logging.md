# Forward Qt messages through logfault

Install a Qt message handler after configuring an accepting logfault handler and before the Qt events you need to capture. The callback sends diagnostics through logfault's usual thresholds and destinations.

This example routes Qt debug messages to trace, informational messages to debug, warnings to warn, and critical or fatal messages to error. It replaces newlines with spaces to keep text records on one line.

```cpp
#include <QtLogging>
#include <QString>
#include <logfault/logfault.h>

void logQtMessages(QtMsgType type, const QMessageLogContext&, const QString& raw) {
    auto message = raw;
    message.replace('\n', ' ');

    switch (type) {
    case QtDebugMsg:
        LFLOG_TRACE << "[Qt] " << message.toStdString();
        break;
    case QtInfoMsg:
        LFLOG_DEBUG << "[Qt] " << message.toStdString();
        break;
    case QtWarningMsg:
        LFLOG_WARN << "[Qt] " << message.toStdString();
        break;
    case QtCriticalMsg:
        LFLOG_ERROR << "[Qt] " << message.toStdString();
        break;
    case QtFatalMsg:
        LFLOG_ERROR << "[Qt **FATAL**] " << message.toStdString();
        break;
    }
}
```

Register the callback once using `qInstallMessageHandler(logQtMessages)`. The hook is process-wide and may be called from multiple threads. Keep it reentrant and use a destination outside Qt's logging system to avoid routing messages back into the hook. Qt category filtering happens before delivery to the callback. During verification, enable the relevant Qt category and set the logfault handler threshold to `TRACE` to see forwarded Qt debug messages.

The sample leaves fatal termination to Qt after the callback returns. The example ignores `QMessageLogContext`. If you need the original Qt category, file, or line, copy those fields from the context when available. Using a source-location macro inside the callback records the callback's location.
