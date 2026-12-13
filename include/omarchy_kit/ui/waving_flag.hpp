// SPDX-License-Identifier: MIT
#pragma once

#include <QImage>
#include <QQuickItem>
#include <QTimer>
#include <QUrl>
#include <QtQml/qqmlregistration.h>

namespace OmarchyKit::UI {

class WavingFlag : public QQuickItem {
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(QUrl source READ source WRITE setSource NOTIFY appearanceChanged)
    Q_PROPERTY(bool running READ running WRITE setRunning NOTIFY runningChanged)
    Q_PROPERTY(double amplitude READ amplitude WRITE setAmplitude NOTIFY appearanceChanged)
    Q_PROPERTY(double speed READ speed WRITE setSpeed NOTIFY appearanceChanged)

public:
    explicit WavingFlag(QQuickItem *parent = nullptr);

    QUrl source() const { return source_; }
    bool running() const { return running_; }
    double amplitude() const { return amplitude_; }
    double speed() const { return speed_; }

    void setSource(const QUrl &url);
    void setRunning(bool on);
    void setAmplitude(double val);
    void setSpeed(double val);

    QImage renderPreviewImage(int width, int height, double phase = 0.0) const;

signals:
    void appearanceChanged();
    void runningChanged();

protected:
    void geometryChange(const QRectF &newGeometry, const QRectF &oldGeometry) override;
    QSGNode *updatePaintNode(QSGNode *oldNode, UpdatePaintNodeData *data) override;

private:
    void loadSourceImage();
    void rebuildFrame();
    void updateTimerState();

    QUrl source_;
    bool running_ = true;
    double amplitude_ = 0.044;
    double speed_ = 0.90;
    double phase_ = 0.35;

    QImage sourceImg_;
    QImage frame_;
    bool dirtyFrame_ = true;
    QTimer tickTimer_;
};

} // namespace OmarchyKit::UI
