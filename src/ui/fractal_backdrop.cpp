// SPDX-License-Identifier: MIT
#include "omarchy_kit/ui/fractal_backdrop.hpp"

#include <QQuickWindow>
#include <QSGSimpleTextureNode>
#include <QSGTexture>
#include <QtMath>

#include <algorithm>
#include <cmath>

namespace OmarchyKit::UI {

namespace {

inline float clamp01(float v) {
    return v < 0.0f ? 0.0f : (v > 1.0f ? 1.0f : v);
}

inline float lerp(float a, float b, float t) {
    return a + (b - a) * t;
}

void computeFields(
    int w,
    int h,
    double centerX,
    double centerY,
    double zoomFactor,
    std::vector<float> &nuField,
    std::vector<float> &swirlField,
    std::vector<float> &angleField,
    std::vector<float> &vignette
) {
    if (w <= 0 || h <= 0) {
        nuField.clear();
        swirlField.clear();
        angleField.clear();
        vignette.clear();
        return;
    }

    const int n = w * h;
    nuField.assign(static_cast<size_t>(n), -1.0f);
    swirlField.assign(static_cast<size_t>(n), 0.0f);
    angleField.assign(static_cast<size_t>(n), 0.0f);
    vignette.assign(static_cast<size_t>(n), 1.0f);

    const double invMinDim = 1.0 / static_cast<double>(std::min(w, h));
    const double halfW = 0.5 * static_cast<double>(w);
    const double halfH = 0.5 * static_cast<double>(h);
    const double scale = 0.022 / std::max(0.2, zoomFactor);
    constexpr double kRot = -0.38;
    const double cosR = std::cos(kRot);
    const double sinR = std::sin(kRot);
    constexpr int kMaxIter = 88;
    constexpr double kBailoutSq = 256.0;
    constexpr double kInvLog2 = 1.4426950408889634;

    for (int y = 0; y < h; ++y) {
        const double ny = (static_cast<double>(y) - halfH) * invMinDim;
        const double vy = (static_cast<double>(y) / static_cast<double>(h)) - 0.5;
        for (int x = 0; x < w; ++x) {
            const size_t idx = static_cast<size_t>(y * w + x);
            const double nx = (static_cast<double>(x) - halfW) * invMinDim;
            const double vx = (static_cast<double>(x) / static_cast<double>(w)) - 0.5;

            const double r = std::sqrt(nx * nx + ny * ny);
            const double a = std::atan2(ny, nx);
            const double wx = nx + 0.16 * std::sin(ny * 3.4 + r * 2.6);
            const double wy = ny + 0.16 * std::cos(nx * 3.1 - r * 2.3);
            const double swirl1 = 0.5 + 0.5 * std::sin(wx * 4.2 + wy * 2.8 + std::sin(r * 5.2 - a * 1.0));
            const double swirl2 = 0.5 + 0.5 * std::cos(wx * 2.6 - wy * 4.6 + a * 2.0);
            swirlField[idx] = static_cast<float>(0.62 * swirl1 + 0.38 * swirl2);
            angleField[idx] = static_cast<float>(a * 0.65 + r * 3.2 + swirl1 * 1.8);

            const double edgeDist = std::sqrt(vx * vx * 2.1 + vy * vy * 2.1);
            vignette[idx] = clamp01(static_cast<float>(1.08 - edgeDist * 0.62));

            const double rx = nx * cosR - ny * sinR;
            const double ry = nx * sinR + ny * cosR;
            const double warpX = rx + 0.025 * std::sin(ry * 4.5 + r * 2.0);
            const double warpY = ry + 0.025 * std::cos(rx * 4.5 - r * 2.0);

            const double cx = centerX + warpX * scale;
            const double cy = centerY + warpY * scale;

            double zx = 0.0;
            double zy = 0.0;
            double zx2 = 0.0;
            double zy2 = 0.0;
            int iter = 0;
            while (iter < kMaxIter && (zx2 + zy2) <= kBailoutSq) {
                zy = 2.0 * zx * zy + cy;
                zx = zx2 - zy2 + cx;
                zx2 = zx * zx;
                zy2 = zy * zy;
                ++iter;
            }

            if (iter < kMaxIter) {
                const double mag2 = std::max(1.0001, zx2 + zy2);
                const double logZn = 0.5 * std::log(mag2);
                const double nu = static_cast<double>(iter) + 1.0
                    - std::log(std::max(1e-6, logZn * kInvLog2)) * kInvLog2;
                nuField[idx] = static_cast<float>(std::max(0.0, nu));
            } else {
                nuField[idx] = -1.0f;
            }
        }
    }
}

void shadeFrame(
    QImage &img,
    int w,
    int h,
    const std::vector<float> &nuField,
    const std::vector<float> &swirlField,
    const std::vector<float> &angleField,
    const std::vector<float> &vignette,
    const QColor &baseColor,
    const QColor &accentColor,
    const QColor &secondaryColor,
    bool lightMode,
    bool skyOverlayMode,
    double phase,
    double intensity
) {
    if (img.width() != w || img.height() != h || img.format() != QImage::Format_ARGB32_Premultiplied) {
        img = QImage(w, h, QImage::Format_ARGB32_Premultiplied);
    }

    const float baseR = static_cast<float>(baseColor.redF());
    const float baseG = static_cast<float>(baseColor.greenF());
    const float baseB = static_cast<float>(baseColor.blueF());

    const float accR = static_cast<float>(accentColor.redF());
    const float accG = static_cast<float>(accentColor.greenF());
    const float accB = static_cast<float>(accentColor.blueF());

    const float secR = static_cast<float>(secondaryColor.redF());
    const float secG = static_cast<float>(secondaryColor.greenF());
    const float secB = static_cast<float>(secondaryColor.blueF());

    const float midR = lightMode ? lerp(baseR, accR, 0.14f) : lerp(baseR, accR * 0.42f + 0.04f, 0.72f);
    const float midG = lightMode ? lerp(baseG, accG, 0.12f) : lerp(baseG, accG * 0.34f + 0.02f, 0.72f);
    const float midB = lightMode ? lerp(baseB, accB, 0.18f) : lerp(baseB, accB * 0.56f + 0.08f, 0.78f);

    const float ph = static_cast<float>(phase);
    const float inten = clamp01(static_cast<float>(intensity));

    for (int y = 0; y < h; ++y) {
        auto *scan = reinterpret_cast<QRgb *>(img.scanLine(y));
        const int rowOffset = y * w;
        const float yn = static_cast<float>(y) / static_cast<float>(std::max(1, h - 1));
        const float skyFadeY = clamp01((0.76f - yn) / 0.42f);
        for (int x = 0; x < w; ++x) {
            const size_t idx = static_cast<size_t>(rowOffset + x);
            const float vig = vignette[idx];
            const float sw = swirlField[idx];
            const float ang = angleField[idx];
            const float nu = nuField[idx];

            const float waveA = 0.5f + 0.5f * std::sin(ang + ph * 0.85f);
            const float waveB = 0.5f + 0.5f * std::cos(sw * 4.8f - ph * 0.55f);
            const float ribbon = clamp01((0.55f * sw + 0.45f * waveA) * vig);
            const float cyanHint = clamp01(waveB * waveA * vig) * (lightMode ? 0.12f : 0.22f);

            if (skyOverlayMode) {
                const float xn = static_cast<float>(x) / static_cast<float>(std::max(1, w - 1));
                const float watcherKeepout = 1.0f - 0.62f * clamp01((xn - 0.66f) / 0.18f);
                const float skyMask = skyFadeY * skyFadeY * watcherKeepout * inten;

                float aura = ribbon * waveB * 0.26f;
                float laceGlow = 0.0f;
                float colorMix = clamp01(0.35f + 0.65f * waveB);
                if (nu >= 0.0f) {
                    const float norm = clamp01(nu / 72.0f);
                    const float filamentWave = 0.5f + 0.5f * std::sin(nu * 0.24f - ph * 0.85f + sw * 1.8f);
                    const float lace = filamentWave * filamentWave;
                    const float boundaryBoost = std::pow(norm, 0.85f) * (1.0f - 0.35f * norm);
                    laceGlow = clamp01(lace * (0.20f + 0.80f * boundaryBoost) * vig) * 0.34f;
                    colorMix = clamp01(boundaryBoost * 0.58f + 0.32f * waveA);
                }

                const float alpha = clamp01((aura + laceGlow) * skyMask * (lightMode ? 0.24f : 0.44f));
                const float cR = lerp(accR, secR * 0.88f + 0.12f, colorMix);
                const float cG = lerp(accG, secG * 0.88f + 0.12f, colorMix);
                const float cB = lerp(accB, secB * 0.94f + 0.06f, colorMix);

                scan[x] = qRgba(
                    static_cast<int>(clamp01(cR * alpha) * 255.0f + 0.5f),
                    static_cast<int>(clamp01(cG * alpha) * 255.0f + 0.5f),
                    static_cast<int>(clamp01(cB * alpha) * 255.0f + 0.5f),
                    static_cast<int>(alpha * 255.0f + 0.5f)
                );
                continue;
            }

            float r = lerp(baseR, midR, ribbon * 0.85f * inten);
            float g = lerp(baseG, midG, ribbon * 0.85f * inten);
            float b = lerp(baseB, midB, ribbon * 0.90f * inten);

            r = lerp(r, accR, clamp01(ribbon * waveB * (lightMode ? 0.16f : 0.34f) * inten));
            g = lerp(g, accG, clamp01(ribbon * waveB * (lightMode ? 0.14f : 0.28f) * inten));
            b = lerp(b, accB, clamp01(ribbon * waveB * (lightMode ? 0.18f : 0.38f) * inten));

            r = lerp(r, secR, cyanHint * inten);
            g = lerp(g, secG, cyanHint * inten);
            b = lerp(b, secB, cyanHint * inten);

            if (nu >= 0.0f) {
                const float norm = clamp01(nu / 68.0f);
                const float filamentWave = 0.5f + 0.5f * std::sin(nu * 0.58f - ph * 1.15f + sw * 2.2f);
                const float lace = filamentWave * filamentWave * filamentWave;
                const float boundaryBoost = std::pow(norm, 0.72f);
                const float microGlow = clamp01(lace * (0.28f + 0.72f * boundaryBoost) * vig)
                    * (lightMode ? 0.20f : 0.46f) * inten;
                const float highlightMix = clamp01(boundaryBoost * 0.55f + 0.25f * waveA);

                const float hiR = lerp(accR, secR * 0.85f + 0.15f, highlightMix);
                const float hiG = lerp(accG, secG * 0.85f + 0.15f, highlightMix);
                const float hiB = lerp(accB, secB * 0.92f + 0.08f, highlightMix);

                r = clamp01(r + hiR * microGlow * (lightMode ? -0.35f : 0.85f));
                g = clamp01(g + hiG * microGlow * (lightMode ? -0.30f : 0.78f));
                b = clamp01(b + hiB * microGlow * (lightMode ? -0.20f : 0.96f));
            } else {
                const float sink = lightMode ? 0.96f : 0.78f;
                r *= sink;
                g *= sink;
                b *= sink;
            }

            scan[x] = qRgba(
                static_cast<int>(clamp01(r) * 255.0f + 0.5f),
                static_cast<int>(clamp01(g) * 255.0f + 0.5f),
                static_cast<int>(clamp01(b) * 255.0f + 0.5f),
                255
            );
        }
    }
}

} // namespace

FractalBackdrop::FractalBackdrop(QQuickItem *parent)
    : QQuickItem(parent) {
    setFlag(ItemHasContents, true);

    tickTimer_.setInterval(33);
    connect(&tickTimer_, &QTimer::timeout, this, [this] {
        if (!isVisible() || !running_ || width() < 2.0 || height() < 2.0) {
            return;
        }
        phase_ += 0.022;
        if (phase_ > 628.31853) {
            phase_ -= 628.31853;
        }
        dirtyFrame_ = true;
        update();
    });
    connect(this, &QQuickItem::visibleChanged, this, &FractalBackdrop::updateTimerState);
    updateTimerState();
}

void FractalBackdrop::setBaseColor(const QColor &color) {
    if (baseColor_ == color) return;
    baseColor_ = color;
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setAccentColor(const QColor &color) {
    if (accentColor_ == color) return;
    accentColor_ = color;
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setSecondaryColor(const QColor &color) {
    if (secondaryColor_ == color) return;
    secondaryColor_ = color;
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setLightMode(bool light) {
    if (lightMode_ == light) return;
    lightMode_ = light;
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setRunning(bool on) {
    if (running_ == on) return;
    running_ = on;
    updateTimerState();
    emit runningChanged();
}

void FractalBackdrop::setIntensity(double val) {
    const double clamped = qBound(0.0, val, 1.5);
    if (qFuzzyCompare(intensity_ + 1.0, clamped + 1.0)) return;
    intensity_ = clamped;
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setCenterX(double val) {
    if (!std::isfinite(val)) return;
    if (qFuzzyCompare(centerX_ + 10.0, val + 10.0)) return;
    centerX_ = val;
    nuField_.clear();
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setCenterY(double val) {
    if (!std::isfinite(val)) return;
    if (qFuzzyCompare(centerY_ + 10.0, val + 10.0)) return;
    centerY_ = val;
    nuField_.clear();
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setZoomFactor(double val) {
    if (!std::isfinite(val)) return;
    const double clamped = qBound(0.2, val, 20.0);
    if (qFuzzyCompare(zoomFactor_ + 1.0, clamped + 1.0)) return;
    zoomFactor_ = clamped;
    nuField_.clear();
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::setSkyOverlayMode(bool on) {
    if (skyOverlayMode_ == on) return;
    skyOverlayMode_ = on;
    dirtyFrame_ = true;
    emit appearanceChanged();
    update();
}

void FractalBackdrop::updateTimerState() {
    if (running_ && isVisible()) {
        if (!tickTimer_.isActive()) {
            tickTimer_.start();
        }
    } else {
        tickTimer_.stop();
    }
}

void FractalBackdrop::geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) {
    QQuickItem::geometryChange(newGeometry, oldGeometry);
    if (newGeometry.size() != oldGeometry.size()) {
        dirtyFrame_ = true;
        update();
    }
}

void FractalBackdrop::ensureFieldUpToDate(int targetW, int targetH) {
    if (targetW == fieldW_ && targetH == fieldH_ && !nuField_.empty()) {
        return;
    }
    fieldW_ = targetW;
    fieldH_ = targetH;
    computeFields(fieldW_, fieldH_, centerX_, centerY_, zoomFactor_, nuField_, swirlField_, angleField_, vignette_);
}

void FractalBackdrop::rebuildFrameImage() {
    const double w = std::max(1.0, width());
    const double h = std::max(1.0, height());
    const double maxAxis = skyOverlayMode_ ? 640.0 : 420.0;
    const double scale = maxAxis / std::max(w, h);
    const int targetW = std::max(96, static_cast<int>(std::round(w * scale)));
    const int targetH = std::max(96, static_cast<int>(std::round(h * scale)));

    ensureFieldUpToDate(targetW, targetH);
    shadeFrame(
        frame_,
        fieldW_,
        fieldH_,
        nuField_,
        swirlField_,
        angleField_,
        vignette_,
        baseColor_,
        accentColor_,
        secondaryColor_,
        lightMode_,
        skyOverlayMode_,
        phase_,
        intensity_
    );
    dirtyFrame_ = false;
}

QImage FractalBackdrop::renderPreviewImage(int w, int h, double phase) const {
    const int cw = qBound(32, w, 1024);
    const int ch = qBound(32, h, 1024);
    std::vector<float> nu;
    std::vector<float> sw;
    std::vector<float> ang;
    std::vector<float> vig;
    computeFields(cw, ch, centerX_, centerY_, zoomFactor_, nu, sw, ang, vig);
    QImage out;
    shadeFrame(
        out,
        cw,
        ch,
        nu,
        sw,
        ang,
        vig,
        baseColor_,
        accentColor_,
        secondaryColor_,
        lightMode_,
        skyOverlayMode_,
        phase,
        intensity_
    );
    return out;
}

QSGNode *FractalBackdrop::updatePaintNode(QSGNode *oldNode, UpdatePaintNodeData *) {
    if (width() < 2.0 || height() < 2.0 || !window()) {
        return oldNode;
    }

    auto *node = static_cast<QSGSimpleTextureNode *>(oldNode);
    if (!node) {
        node = new QSGSimpleTextureNode();
        node->setFiltering(QSGTexture::Linear);
        node->setOwnsTexture(true);
    }

    if (dirtyFrame_ || frame_.isNull() || !node->texture()) {
        if (dirtyFrame_ || frame_.isNull()) {
            rebuildFrameImage();
        }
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
