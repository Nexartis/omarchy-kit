// SPDX-License-Identifier: MIT
#pragma once

#include <QFileSystemWatcher>
#include <QHash>
#include <QJsonValue>
#include <QLocale>
#include <QReadWriteLock>
#include <QTimer>
#include <QTranslator>

namespace OmarchyKit::PlatformGui {

// Follows Omarchy language configuration (~/.config/omarchy/language) with
// JSON catalogs, CLDR cardinal plural rules, and live filesystem watching.
class Translator : public QTranslator {
    Q_OBJECT
    Q_PROPERTY(QString language READ language NOTIFY changed)

public:
    explicit Translator(
        const QString &languageFile = {},
        const QString &catalogDirectory = QStringLiteral(":/i18n"),
        QObject *parent = nullptr
    );
    ~Translator() override;

    QString language() const;
    bool isEmpty() const override;
    QString translate(
        const char *context,
        const char *sourceText,
        const char *disambiguation = nullptr,
        int n = -1
    ) const override;

    static QString readLanguage(const QString &path);
    static QString pluralCategory(const QString &language, long long count);
    static QLocale formatLocale(const QString &language);

signals:
    void changed();

private:
    void reload();

    QString languageFile_;
    QString catalogDirectory_;
    struct Entry {
        QJsonValue value;
        QString language;
    };

    mutable QReadWriteLock lock_;
    QString language_;
    QHash<QString, Entry> strings_;
    QFileSystemWatcher watcher_;
    QTimer debounce_;
};

} // namespace OmarchyKit::PlatformGui
