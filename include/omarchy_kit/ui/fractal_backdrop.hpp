// SPDX-License-Identifier: MIT
#pragma once

#include <QColor>
#include <QImage>
#include <QQuickItem>
#include <QTimer>
#include <QtQml/qqmlregistration.h>

#include <vector>

namespace OmarchyKit::UI {

class FractalBackdrop : public QQuickItem {
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(QColor baseColor READ baseColor WRITE setBaseColor NOTIFY appearanceChanged)
    Q_PROPERTY(QColor accentColor READ accentColor WRITE setAccentColor NOTIFY appearanceChanged)
    Q_PROPERTY(QColor secondaryColor READ secondaryColor WRITE setSecondaryColor NOTIFY appearanceChanged)
    Q_PROPERTY(bool lightMode READ lightMode WRITE setLightMode NOTIFY appearanceChanged)
    Q_PROPERTY(bool running READ running WRITE setRunning NOTIFY runningChanged)
    Q_PROPERTY(double intensity READ intensity WRITE setIntensity NOTIFY appearanceChanged)
    Q_PROPERTY(double centerX READ centerX WRITE setCenterX NOTIFY appearanceChanged)
    Q_PROPERTY(double centerY READ centerY WRITE setCenterY NOTIFY appearanceChanged)
    Q_PROPERTY(double zoomFactor READ zoomFactor WRITE setZoomFactor NOTIFY appearanceChanged)
    Q_PROPERTY(bool skyOverlayMode READ skyOverlayMode WRITE setSkyOverlayMode NOTIFY appearanceChanged)

public:
    explicit FractalBackdrop(QQuickItem *parent = nullptr);

    QColor baseColor() const { return baseColor_; }
    QColor accentColor() const { return accentColor_; }
    QColor secondaryColor() const { return secondaryColor_; }
    bool lightMode() const { return lightMode_; }
    bool running() const { return running_; }
    double intensity() const { return intensity_; }
    double centerX() const { return centerX_; }
    double centerY() const { return centerY_; }
    double zoomFactor() const { return zoomFactor_; }
    bool skyOverlayMode() const { return skyOverlayMode_; }

    void setBaseColor(const QColor &color);
    void setAccentColor(const QColor &color);
    void setSecondaryColor(const QColor &color);
    void setLightMode(bool light);
    void setRunning(bool on);
    void setIntensity(double val);
    void setCenterX(double val);
    void setCenterY(double val);
    void setZoomFactor(double val);
    void setSkyOverlayMode(bool on);

    QImage renderPreviewImage(int width, int height, double phase = 0.0) const;

signals:
    void appearanceChanged();
    void runningChanged();

protected:
    void geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) override;
    QSGNode *updatePaintNode(QSGNode *oldNode, UpdatePaintNodeData *data) override;

private:
    void ensureFieldUpToDate(int targetW, int targetH);
    void rebuildFrameImage();
    void updateTimerState();

    QColor baseColor_{QStringLiteral("#09090B")};
    QColor accentColor_{QStringLiteral("#7C5FB8")};
    QColor secondaryColor_{QStringLiteral("#06B6D4")};
    bool lightMode_ = false;
    bool running_ = true;
    double intensity_ = 1.0;
    double centerX_ = -0.743643887037151;
    double centerY_ = 0.131825904205330;
    double zoomFactor_ = 1.0;
    bool skyOverlayMode_ = false;
    double phase_ = 0.0;

    int fieldW_ = 0;
    int fieldH_ = 0;
    std::vector<float> nuField_;
    std::vector<float> swirlField_;
    std::vector<float> angleField_;
    std::vector<float> vignette_;

    QImage frame_;
    bool dirtyFrame_ = true;
    QTimer tickTimer_;
};

} // namespace OmarchyKit::UI
