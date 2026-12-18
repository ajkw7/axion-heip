#pragma once

#include <QMainWindow>
#include <functional>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

#include "HeSession.h"

QT_BEGIN_NAMESPACE
class QComboBox;
class QLineEdit;
class QLabel;
class QPushButton;
class QPlainTextEdit;
QT_END_NAMESPACE

namespace heipqt {

// Companion native inspector to the primary Slint dashboard
// (crates/heip-gui). Demonstrates that the C++ core (OpenFHE +
// HeSession) is directly usable from a native Qt front-end too, without
// going through Rust at all. Deliberately narrower in scope than the
// Slint app — CKKS only, no serialization/cloud-sim/PPML — since its
// purpose is proving the native path works, not duplicating the full
// dashboard.
class MainWindow : public QMainWindow {
    Q_OBJECT

public:
    explicit MainWindow(QWidget* parent = nullptr);
    ~MainWindow() override;

private:
    void buildUi();
    void appendLog(const QString& line);
    void setBusy(bool busy);

    // Runs `work` on a background thread and marshals its log lines +
    // any follow-up UI update back onto the Qt UI thread via a queued
    // connection, the same pattern heip-gui uses on the Slint/Rust side
    // and for the same reason: CKKS ops take tens to hundreds of ms and
    // must not block the event loop.
    void runAsync(std::function<QStringList()> work, std::function<void()> onDone = {});

    void onCreateContext();
    void onEncrypt(bool isA);
    void onAdd();
    void onMul();
    void onDot();

    QComboBox* presetCombo_ = nullptr;
    QPushButton* createContextButton_ = nullptr;
    QLabel* contextInfoLabel_ = nullptr;

    QLineEdit* vectorAEdit_ = nullptr;
    QLineEdit* vectorBEdit_ = nullptr;
    QLabel* ctAInfoLabel_ = nullptr;
    QLabel* ctBInfoLabel_ = nullptr;
    QPushButton* encryptAButton_ = nullptr;
    QPushButton* encryptBButton_ = nullptr;
    QPushButton* addButton_ = nullptr;
    QPushButton* mulButton_ = nullptr;
    QPushButton* dotButton_ = nullptr;

    QPlainTextEdit* logView_ = nullptr;

    std::unique_ptr<HeSession> session_;
    std::optional<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> ctA_;
    std::optional<lbcrypto::Ciphertext<lbcrypto::DCRTPoly>> ctB_;
    std::optional<std::vector<double>> ctAVec_;
    std::optional<std::vector<double>> ctBVec_;
    std::thread workerThread_;
};

}  // namespace heipqt
