// SPDX-License-Identifier: MIT
#include "omarchy_kit/platform_gui/translator.hpp"

#include <QCoreApplication>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QRegularExpression>

namespace OmarchyKit::PlatformGui {

Translator::Translator(const QString &languageFile, const QString &catalogDirectory, QObject *parent)
    : QTranslator(parent),
      languageFile_(languageFile.isEmpty() ? QDir::homePath() + QStringLiteral("/.config/omarchy/language") : languageFile),
      catalogDirectory_(catalogDirectory) {
    debounce_.setSingleShot(true);
    debounce_.setInterval(80);
    connect(&watcher_, &QFileSystemWatcher::directoryChanged, this, [this] { debounce_.start(); });
    connect(&watcher_, &QFileSystemWatcher::fileChanged, this, [this] { debounce_.start(); });
    connect(&debounce_, &QTimer::timeout, this, &Translator::reload);
    reload();
}

QString Translator::language() const {
    QReadLocker locker(&lock_);
    return language_;
}

bool Translator::isEmpty() const {
    QReadLocker locker(&lock_);
    return strings_.isEmpty();
}

Translator::~Translator() {
    if (QCoreApplication::instance()) {
        QCoreApplication::removeTranslator(this);
    }
}

QString Translator::readLanguage(const QString &path) {
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return QStringLiteral("en");
    }
    const QString code = QString::fromUtf8(file.readLine()).trimmed();
    static const QRegularExpression valid(QStringLiteral("\\A[a-z]{2,3}(-[A-Za-z]{2})?\\z"));
    return valid.match(code).hasMatch() ? code : QStringLiteral("en");
}

QString Translator::pluralCategory(const QString &language, long long count) {
    const long long n = count < 0 ? -count : count;
    const long long n10 = n % 10;
    const long long n100 = n % 100;
    const bool millions = n != 0 && n % 1000000 == 0;
    const bool teens = n100 >= 12 && n100 <= 14;
    auto in = [&](std::initializer_list<const char *> codes) {
        for (const char *c : codes) {
            if (language == QLatin1String(c)) {
                return true;
            }
        }
        return false;
    };
    if (in({"ja", "ko", "zh-CN", "zh-TW", "th", "vi", "id", "ms"})) return QStringLiteral("other");
    if (in({"hi", "bn", "fa", "si"})) return n <= 1 ? QStringLiteral("one") : QStringLiteral("other");
    if (in({"fr", "pt-BR"})) return n <= 1 ? QStringLiteral("one") : millions ? QStringLiteral("many") : QStringLiteral("other");
    if (in({"ca", "es-MX", "it", "pt"})) return n == 1 ? QStringLiteral("one") : millions ? QStringLiteral("many") : QStringLiteral("other");
    if (language == QLatin1String("fil")) return (n10 == 4 || n10 == 6 || n10 == 9) ? QStringLiteral("other") : QStringLiteral("one");
    if (language == QLatin1String("is")) return n10 == 1 && n100 != 11 ? QStringLiteral("one") : QStringLiteral("other");
    if (in({"cs", "sk"})) return n == 1 ? QStringLiteral("one") : (n >= 2 && n <= 4) ? QStringLiteral("few") : QStringLiteral("other");
    if (language == QLatin1String("pl")) return n == 1 ? QStringLiteral("one") : (n10 >= 2 && n10 <= 4 && !teens) ? QStringLiteral("few") : QStringLiteral("many");
    if (in({"ru", "uk"})) return (n10 == 1 && n100 != 11) ? QStringLiteral("one") : (n10 >= 2 && n10 <= 4 && !teens) ? QStringLiteral("few") : QStringLiteral("many");
    if (in({"hr", "sr"})) return (n10 == 1 && n100 != 11) ? QStringLiteral("one") : (n10 >= 2 && n10 <= 4 && !teens) ? QStringLiteral("few") : QStringLiteral("other");
    if (language == QLatin1String("sl")) return n100 == 1 ? QStringLiteral("one") : n100 == 2 ? QStringLiteral("two") : (n100 >= 3 && n100 <= 4) ? QStringLiteral("few") : QStringLiteral("other");
    if (language == QLatin1String("lt")) return (n100 >= 11 && n100 <= 19) ? QStringLiteral("other") : n10 == 1 ? QStringLiteral("one") : n10 >= 2 ? QStringLiteral("few") : QStringLiteral("other");
    if (language == QLatin1String("lv")) return (n10 == 0 || (n100 >= 11 && n100 <= 19)) ? QStringLiteral("zero") : n10 == 1 ? QStringLiteral("one") : QStringLiteral("other");
    if (language == QLatin1String("ro")) return n == 1 ? QStringLiteral("one") : (n == 0 || (n100 >= 1 && n100 <= 19)) ? QStringLiteral("few") : QStringLiteral("other");
    if (language == QLatin1String("ar")) {
        if (n <= 2) return n == 0 ? QStringLiteral("zero") : n == 1 ? QStringLiteral("one") : QStringLiteral("two");
        return (n100 >= 3 && n100 <= 10) ? QStringLiteral("few") : n100 >= 11 ? QStringLiteral("many") : QStringLiteral("other");
    }
    if (language == QLatin1String("he")) return n == 1 ? QStringLiteral("one") : n == 2 ? QStringLiteral("two") : QStringLiteral("other");
    if (language == QLatin1String("ga")) return n == 1 ? QStringLiteral("one") : n == 2 ? QStringLiteral("two") : (n >= 3 && n <= 6) ? QStringLiteral("few") : (n >= 7 && n <= 10) ? QStringLiteral("many") : QStringLiteral("other");
    return n == 1 ? QStringLiteral("one") : QStringLiteral("other");
}

QLocale Translator::formatLocale(const QString &language) {
    QFile registry(qEnvironmentVariable("OMARCHY_PATH") + QStringLiteral("/default/i18n/locales.json"));
    if (registry.open(QIODevice::ReadOnly)) {
        const QString name = QJsonDocument::fromJson(registry.readAll())
                                 .object()
                                 .value(language)
                                 .toObject()
                                 .value(QStringLiteral("formatLocale"))
                                 .toString();
        if (!name.isEmpty()) {
            return QLocale(name);
        }
    }
    return QLocale(language);
}

QString Translator::translate(const char *, const char *sourceText, const char *, int n) const {
    QReadLocker locker(&lock_);
    const Entry entry = strings_.value(QString::fromUtf8(sourceText));
    const QJsonValue &value = entry.value;
    if (value.isString()) {
        return value.toString();
    }
    if (value.isObject()) {
        const QJsonObject forms = value.toObject();
        const QString form = forms.value(n < 0 ? QStringLiteral("other") : pluralCategory(entry.language, n)).toString();
        return form.isEmpty() ? forms.value(QStringLiteral("other")).toString() : form;
    }
    return {};
}

void Translator::reload() {
    const auto paths = watcher_.files() + watcher_.directories();
    if (!paths.isEmpty()) {
        watcher_.removePaths(paths);
    }

    QString directory = QFileInfo(languageFile_).absolutePath();
    while (!QFileInfo::exists(directory) && directory != QLatin1String("/")) {
        directory = QFileInfo(directory).absolutePath();
    }
    if (QFileInfo::exists(directory)) {
        watcher_.addPath(directory);
    }
    if (QFileInfo::exists(languageFile_)) {
        watcher_.addPath(languageFile_);
    }

    const QString lang = readLanguage(languageFile_);
    if (lang == this->language()) {
        return;
    }

    QHash<QString, Entry> strings;
    QStringList codes{QStringLiteral("en"), lang.section(QLatin1Char('-'), 0, 0), lang};
    codes.removeDuplicates();
    for (const auto &code : codes) {
        QFile catalog(catalogDirectory_ + QLatin1Char('/') + code + QStringLiteral(".json"));
        if (!catalog.open(QIODevice::ReadOnly)) {
            continue;
        }
        const QJsonObject object = QJsonDocument::fromJson(catalog.readAll()).object();
        for (auto it = object.begin(); it != object.end(); ++it) {
            if ((it.value().isString() && !it.value().toString().isEmpty()) || it.value().isObject()) {
                strings.insert(it.key(), {it.value(), code});
            }
        }
    }

    {
        QWriteLocker locker(&lock_);
        language_ = lang;
        strings_ = strings;
    }

    const QLocale locale = formatLocale(lang);
    QLocale::setDefault(locale);
    if (qobject_cast<QGuiApplication *>(QCoreApplication::instance()) != nullptr) {
        QGuiApplication::setLayoutDirection(locale.textDirection());
    }
    emit changed();
}

} // namespace OmarchyKit::PlatformGui
