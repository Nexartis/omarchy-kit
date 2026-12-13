// SPDX-License-Identifier: MIT
#include "omarchy_kit/ui/waving_flag.hpp"

#include <QFileInfo>
#include <QImageReader>
#include <QQuickWindow>
#include <QSGSimpleTextureNode>
#include <QSGTexture>
#include <QtMath>

#include <algorithm>
#include <cmath>

namespace OmarchyKit::UI {

namespace {

inline float clampf(float v, float lo, float hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

QImage loadFlagRaster(const QUrl &url) {
    if (!url.isValid() || url.isEmpty()) {
        return {};
    }

    QString path;
    if (url.isLocalFile()) {
        path = url.toLocalFile();
    } else if (url.scheme() == QLatin1String("qrc")) {
        path = QLatin1Char(':') + url.path();
    } else {
        path = url.toString();
    }

    if (path.isEmpty() || !QFileInfo::exists(path)) {
        return {};
    }

    QImageReader reader(path);
    reader.setScaledSize(QSize(560, 340));
    QImage img = reader.read();
    if (img.isNull()) {
        return {};
    }
    if (img.format() != QImage::Format_ARGB32_Premultiplied) {
        img = img.convertToFormat(QImage::Format_ARGB32_Premultiplied);
    }
    return img;
}

inline void sampleBilinear(
    const QImage &src,
    float sx,
    float sy,
    float &outR,
    float &outG,
    float &outB,
    float &outA
) {
    const int sw = src.width();
    const int sh = src.height();
    const float cx = clampf(sx, 0.0f, static_cast<float>(sw - 1));
    const float cy = clampf(sy, 0.0f, static_cast<float>(sh - 1));
    const int x0 = static_cast<int>(cx);
    const int y0 = static_cast<int>(cy);
    const int x1 = std::min(sw - 1, x0 + 1);
    const int y1 = std::min(sh - 1, y0 + 1);
    const float fx = cx - static_cast<float>(x0);
    const float fy = cy - static_cast<float>(y0);

    const auto *row0 = reinterpret_cast<const QRgb *>(src.constScanLine(y0));
    const auto *row1 = reinterpret_cast<const QRgb *>(src.constScanLine(y1));

    const QRgb c00 = row0[x0];
    const QRgb c10 = row0[x1];
    const QRgb c01 = row1[x0];
    const QRgb c11 = row1[x1];

    const float w00 = (1.0f - fx) * (1.0f - fy);
    const float w10 = fx * (1.0f - fy);
    const float w01 = (1.0f - fx) * fy;
    const float w11 = fx * fy;

    outR = (qRed(c00) * w00 + qRed(c10) * w10 + qRed(c01) * w01 + qRed(c11) * w11) * (1.0f / 255.0f);
    outG = (qGreen(c00) * w00 + qGreen(c10) * w10 + qGreen(c01) * w01 + qGreen(c11) * w11) * (1.0f / 255.0f);
    outB = (qBlue(c00) * w00 + qBlue(c10) * w10 + qBlue(c01) * w01 + qBlue(c11) * w11) * (1.0f / 255.0f);
    outA = (qAlpha(c00) * w00 + qAlpha(c10) * w10 + qAlpha(c01) * w01 + qAlpha(c11) * w11) * (1.0f / 255.0f);
}

void renderWavingFrame(QImage &out, int w, int h, const QImage &src, double phase, double amplitude) {
    if (out.width() != w || out.height() != h || out.format() != QImage::Format_ARGB32_Premultiplied) {
        out = QImage(w, h, QImage::Format_ARGB32_Premultiplied);
    }
    out.fill(Qt::transparent);

    if (src.isNull() || w < 8 || h < 8) {
        return;
    }

    const int sw = src.width();
    const int sh = src.height();
    const float ph = static_cast<float>(phase);
    const float amp = clampf(static_cast<float>(amplitude), 0.0f, 0.14f);

    const float padTop = 0.10f;
    const float padBot = 0.10f;
    const float padRight = 0.045f;
    const float activeW = 1.0f - padRight;
    const float activeH = 1.0f - padTop - padBot;
    const float invW = 1.0f / static_cast<float>(w - 1);
    const float invH = 1.0f / static_cast<float>(h - 1);

    for (int y = 0; y < h; ++y) {
        auto *scan = reinterpret_cast<QRgb *>(out.scanLine(y));
        const float yn = static_cast<float>(y) * invH;

        for (int x = 0; x < w; ++x) {
            const float xn = static_cast<float>(x) * invW;
            const float uBase = xn / activeW;
            if (uBase > 1.04f) {
                continue;
            }

            const float uClamped = clampf(uBase, 0.0f, 1.0f);
            const float env = std::pow(uClamped, 1.32f);

            const float arg1 = uClamped * 6.4f - ph * 1.45f + yn * 1.05f;
            const float arg2 = uClamped * 12.2f - ph * 2.35f - yn * 0.75f;
            const float w1 = std::sin(arg1);
            const float w2 = std::sin(arg2);

            const float dy = env * amp * (0.72f * w1 + 0.28f * w2) + env * 0.022f;
            const float dx = env * amp * 0.24f * (0.65f * std::cos(arg1) + 0.35f * std::cos(arg2));

            const float u = uBase + dx;
            const float v = (yn - padTop - dy) / activeH;

            const float edgeU = std::min(
                u * static_cast<float>(w) * 0.85f,
                (1.0f - u) * static_cast<float>(w) * 0.85f
            );
            const float edgeV = std::min(
                v * static_cast<float>(h) * 0.85f,
                (1.0f - v) * static_cast<float>(h) * 0.85f
            );
            const float edgeMask = clampf(std::min(edgeU, edgeV), 0.0f, 1.0f);
            if (edgeMask <= 0.002f) {
                continue;
            }

            float r = 0.0f;
            float g = 0.0f;
            float b = 0.0f;
            float a = 0.0f;
            sampleBilinear(src, u * static_cast<float>(sw - 1), v * static_cast<float>(sh - 1), r, g, b, a);
            a *= edgeMask;
            if (a <= 0.002f) {
                continue;
            }

            const float slope = env * (0.72f * std::cos(arg1) + 0.42f * std::cos(arg2));
            const float shade = clampf(1.0f + slope * 0.30f, 0.68f, 1.38f);
            const float spec = std::max(0.0f, slope) * std::max(0.0f, slope) * 0.085f;
            const float hoistShade = 0.78f + 0.22f * clampf(u / 0.06f, 0.0f, 1.0f);

            const float finalR = clampf((r * shade * hoistShade + spec * 0.82f * a) * edgeMask, 0.0f, 1.0f);
            const float finalG = clampf((g * shade * hoistShade + spec * 0.90f * a) * edgeMask, 0.0f, 1.0f);
            const float finalB = clampf((b * shade * hoistShade + spec * 1.05f * a) * edgeMask, 0.0f, 1.0f);

            scan[x] = qRgba(
                static_cast<int>(finalR * 255.0f + 0.5f),
                static_cast<int>(finalG * 255.0f + 0.5f),
                static_cast<int>(finalB * 255.0f + 0.5f),
                static_cast<int>(clampf(a, 0.0f, 1.0f) * 255.0f + 0.5f)
            );
        }
    }
}

} // namespace

WavingFlag::WavingFlag(QQuickItem *parent)
    : QQuickItem(parent) {
    setFlag(ItemHasContents, true);

    tickTimer_.setInterval(33);
    connect(&tickTimer_, &QTimer::timeout, this, [this] {
        if (!isVisible() || !running_ || sourceImg_.isNull() || width() < 8.0 || height() < 8.0) {
            return;
        }
        phase_ += 0.036 * speed_;
        if (phase_ > 628.31853) {
            phase_ -= 628.31853;
        }
        dirtyFrame_ = true;
        update();
    });
    connect(this, &QQuickItem::visibleChanged, this, &WavingFlag::updateTimerState);
    updateTimerState();
}

void WavingFlag::setSource(const QUrl &url) {
    if (source_ == url) return;
    source_ = url;
    loadSourceImage();
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void WavingFlag::setRunning(bool on) {
    if (running_ == on) return;
    running_ = on;
    updateTimerState();
    emit runningChanged();
}

void WavingFlag::setAmplitude(double val) {
    const double clamped = qBound(0.0, val, 0.14);
    if (qFuzzyCompare(amplitude_ + 1.0, clamped + 1.0)) return;
    amplitude_ = clamped;
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void WavingFlag::setSpeed(double val) {
    const double clamped = qBound(0.05, val, 3.0);
    if (qFuzzyCompare(speed_ + 1.0, clamped + 1.0)) return;
    speed_ = clamped;
    emit appearanceChanged();
}

void WavingFlag::loadSourceImage() {
    sourceImg_ = loadFlagRaster(source_);
}

void WavingFlag::updateTimerState() {
    if (running_ && isVisible()) {
        if (!tickTimer_.isActive()) {
            tickTimer_.start();
        }
    } else {
        tickTimer_.stop();
    }
}

void WavingFlag::geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) {
    QQuickItem::geometryChange(newGeometry, oldGeometry);
    if (newGeometry.size() != oldGeometry.size()) {
        dirtyFrame_ = true;
        update();
    }
}

void WavingFlag::rebuildFrame() {
    const int targetW = qBound(160, static_cast<int>(std::round(width() * 1.25)), 480);
    const int targetH = qBound(96, static_cast<int>(std::round(height() * 1.25)), 320);
    renderWavingFrame(frame_, targetW, targetH, sourceImg_, phase_, amplitude_);
    dirtyFrame_ = false;
}

QImage WavingFlag::renderPreviewImage(int width, int height, double phase) const {
    const int w = std::max(16, width);
    const int h = std::max(16, height);
    QImage out;
    renderWavingFrame(out, w, h, sourceImg_, phase, amplitude_);
    return out;
}

QSGNode *WavingFlag::updatePaintNode(QSGNode *oldNode, UpdatePaintNodeData *) {
    if (width() < 4.0 || height() < 4.0 || sourceImg_.isNull() || !window()) {
        delete oldNode;
        return nullptr;
    }

    auto *node = static_cast<QSGSimpleTextureNode *>(oldNode);
    if (!node) {
        node = new QSGSimpleTextureNode();
        node->setFiltering(QSGTexture::Linear);
        node->setOwnsTexture(true);
        dirtyFrame_ = true;
    }

    if (dirtyFrame_ || frame_.isNull() || !node->texture()) {
        rebuildFrame();
        if (!frame_.isNull()) {
            if (QSGTexture *tex = window()->createTextureFromImage(frame_)) {
                node->setTexture(tex);
            }
        }
    }

    if (!node->texture()) {
        delete node;
        return nullptr;
    }

    node->setRect(boundingRect());
    return node;
}

} // namespace OmarchyKit::UI
