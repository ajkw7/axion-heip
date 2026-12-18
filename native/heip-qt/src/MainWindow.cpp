#include "MainWindow.h"

#include <QComboBox>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTabWidget>
#include <QThread>
#include <QVBoxLayout>
#include <QWidget>

#include <cmath>
#include <sstream>
#include <thread>
#include <vector>

namespace heipqt {

namespace {

// Returns std::nullopt (rather than throwing) on a bad entry, since this
// is user input from a line edit, not a programming error.
std::optional<std::vector<double>> parseVector(const QString& text, QString* error) {
    std::vector<double> values;
    const QStringList parts = text.split(',', Qt::SkipEmptyParts);
    if (parts.isEmpty()) {
        *error = "vector must have at least one value";
        return std::nullopt;
    }
    for (const QString& part : parts) {
        bool ok = false;
        const double v = part.trimmed().toDouble(&ok);
        if (!ok) {
            *error = QString("invalid number '%1'").arg(part.trimmed());
            return std::nullopt;
        }
        values.push_back(v);
    }
    return values;
}

QString formatVector(const std::vector<double>& v) {
    QStringList parts;
    parts.reserve(static_cast<int>(v.size()));
    for (double d : v) {
        parts << QString::number(d, 'g', 6);
    }
    return "[" + parts.join(", ") + "]";
}

double maxAbsError(const std::vector<double>& expected, const std::vector<double>& actual) {
    double err = 0.0;
    for (size_t i = 0; i < expected.size() && i < actual.size(); ++i) {
        err = std::max(err, std::abs(expected[i] - actual[i]));
    }
    return err;
}

}  // namespace

MainWindow::MainWindow(QWidget* parent) : QMainWindow(parent) {
    buildUi();
}

MainWindow::~MainWindow() {
    if (workerThread_.joinable()) {
        workerThread_.join();
    }
}

void MainWindow::buildUi() {
    setWindowTitle("HEIP Native Inspector (Qt6/C++)");
    resize(820, 620);

    auto* central = new QWidget(this);
    auto* rootLayout = new QVBoxLayout(central);

    auto* title = new QLabel("HEIP Native Inspector", central);
    QFont titleFont = title->font();
    titleFont.setPointSize(16);
    titleFont.setBold(true);
    title->setFont(titleFont);
    rootLayout->addWidget(title);

    auto* subtitle = new QLabel(
        "Native C++/Qt6 companion to the Slint dashboard — CKKS only, proves the core is usable "
        "directly from C++ without the Rust layer.",
        central);
    subtitle->setWordWrap(true);
    subtitle->setStyleSheet("color: gray;");
    rootLayout->addWidget(subtitle);

    auto* tabs = new QTabWidget(central);
    rootLayout->addWidget(tabs, 1);

    // --- Context tab -----------------------------------------------------
    auto* contextTab = new QWidget(tabs);
    auto* contextLayout = new QVBoxLayout(contextTab);

    auto* presetGroup = new QGroupBox("Parameters", contextTab);
    auto* presetLayout = new QHBoxLayout(presetGroup);
    presetLayout->addWidget(new QLabel("Preset:", presetGroup));
    presetCombo_ = new QComboBox(presetGroup);
    presetCombo_->addItem("FastDemo");
    presetCombo_->addItem("Balanced");
    presetCombo_->addItem("DeepCircuit");
    presetCombo_->addItem("HighSecurity");
    presetCombo_->setCurrentText("Balanced");
    presetLayout->addWidget(presetCombo_);
    createContextButton_ = new QPushButton("Create Context", presetGroup);
    presetLayout->addWidget(createContextButton_);
    presetLayout->addStretch(1);
    contextLayout->addWidget(presetGroup);

    auto* summaryGroup = new QGroupBox("Context / security summary", contextTab);
    auto* summaryLayout = new QVBoxLayout(summaryGroup);
    contextInfoLabel_ = new QLabel("No context yet. Pick a preset and click \"Create Context\".", summaryGroup);
    contextInfoLabel_->setWordWrap(true);
    summaryLayout->addWidget(contextInfoLabel_);
    contextLayout->addWidget(summaryGroup);
    contextLayout->addStretch(1);

    tabs->addTab(contextTab, "Context");

    // --- Arithmetic tab ----------------------------------------------------
    auto* arithTab = new QWidget(tabs);
    auto* arithLayout = new QVBoxLayout(arithTab);

    auto* aGroup = new QGroupBox("Vector A", arithTab);
    auto* aLayout = new QHBoxLayout(aGroup);
    vectorAEdit_ = new QLineEdit("1.0, 2.0, 3.0, 4.0", aGroup);
    aLayout->addWidget(vectorAEdit_);
    encryptAButton_ = new QPushButton("Encrypt A", aGroup);
    encryptAButton_->setEnabled(false);
    aLayout->addWidget(encryptAButton_);
    arithLayout->addWidget(aGroup);
    ctAInfoLabel_ = new QLabel("(not encrypted)", arithTab);
    ctAInfoLabel_->setStyleSheet("color: gray; font-size: 11px;");
    arithLayout->addWidget(ctAInfoLabel_);

    auto* bGroup = new QGroupBox("Vector B", arithTab);
    auto* bLayout = new QHBoxLayout(bGroup);
    vectorBEdit_ = new QLineEdit("5.0, 6.0, 7.0, 8.0", bGroup);
    bLayout->addWidget(vectorBEdit_);
    encryptBButton_ = new QPushButton("Encrypt B", bGroup);
    encryptBButton_->setEnabled(false);
    bLayout->addWidget(encryptBButton_);
    arithLayout->addWidget(bGroup);
    ctBInfoLabel_ = new QLabel("(not encrypted)", arithTab);
    ctBInfoLabel_->setStyleSheet("color: gray; font-size: 11px;");
    arithLayout->addWidget(ctBInfoLabel_);

    auto* opsLayout = new QHBoxLayout();
    addButton_ = new QPushButton("Add", arithTab);
    mulButton_ = new QPushButton("Multiply", arithTab);
    dotButton_ = new QPushButton("Dot Product", arithTab);
    addButton_->setEnabled(false);
    mulButton_->setEnabled(false);
    dotButton_->setEnabled(false);
    opsLayout->addWidget(addButton_);
    opsLayout->addWidget(mulButton_);
    opsLayout->addWidget(dotButton_);
    opsLayout->addStretch(1);
    arithLayout->addLayout(opsLayout);
    arithLayout->addStretch(1);

    tabs->addTab(arithTab, "Encrypted Arithmetic");

    // --- Log ---------------------------------------------------------------
    rootLayout->addWidget(new QLabel("Execution Log", central));
    logView_ = new QPlainTextEdit(central);
    logView_->setReadOnly(true);
    logView_->setMaximumBlockCount(2000);
    logView_->setFixedHeight(200);
    rootLayout->addWidget(logView_);

    setCentralWidget(central);

    connect(createContextButton_, &QPushButton::clicked, this, &MainWindow::onCreateContext);
    connect(encryptAButton_, &QPushButton::clicked, this, [this] { onEncrypt(true); });
    connect(encryptBButton_, &QPushButton::clicked, this, [this] { onEncrypt(false); });
    connect(addButton_, &QPushButton::clicked, this, &MainWindow::onAdd);
    connect(mulButton_, &QPushButton::clicked, this, &MainWindow::onMul);
    connect(dotButton_, &QPushButton::clicked, this, &MainWindow::onDot);
}

void MainWindow::appendLog(const QString& line) {
    logView_->appendPlainText(line);
}

void MainWindow::setBusy(bool busy) {
    createContextButton_->setEnabled(!busy);
    encryptAButton_->setEnabled(!busy && session_ != nullptr);
    encryptBButton_->setEnabled(!busy && session_ != nullptr);
    const bool canCompute = !busy && ctA_.has_value() && ctB_.has_value();
    addButton_->setEnabled(canCompute);
    mulButton_->setEnabled(canCompute);
    dotButton_->setEnabled(canCompute);
}

void MainWindow::runAsync(std::function<QStringList()> work, std::function<void()> onDone) {
    if (workerThread_.joinable()) {
        workerThread_.join();
    }
    setBusy(true);
    // Background worker thread; result delivery back to the UI thread
    // goes through QMetaObject::invokeMethod with a queued connection,
    // which is safe to call from any thread and is Qt's supported way to
    // marshal work back onto the UI thread's event loop. Joined in
    // ~MainWindow() so `this` can never dangle.
    workerThread_ = std::thread([this, work = std::move(work), onDone = std::move(onDone)]() mutable {
        QStringList lines = work();
        QMetaObject::invokeMethod(
            this,
            [this, lines, onDone = std::move(onDone)]() mutable {
                for (const QString& line : lines) {
                    appendLog(line);
                }
                if (onDone) {
                    onDone();
                }
                setBusy(false);
            },
            Qt::QueuedConnection);
    });
}

void MainWindow::onCreateContext() {
    const QString presetText = presetCombo_->currentText();
    Preset preset = Preset::Balanced;
    if (presetText == "FastDemo") preset = Preset::FastDemo;
    else if (presetText == "DeepCircuit") preset = Preset::DeepCircuit;
    else if (presetText == "HighSecurity") preset = Preset::HighSecurity;

    auto infoOut = std::make_shared<QString>();
    runAsync(
        [this, preset, presetText, infoOut]() -> QStringList {
            try {
                auto session = std::make_unique<HeSession>(preset);
                session->keyGen();
                const ContextEstimate est = session->estimate();
                QString info = QString("scheme=CKKS  preset=%1  ring_dim=%2  mult_depth=%3  security=%4-bit  "
                                       "est. fresh ciphertext ≈ %5 KB")
                                   .arg(presetText)
                                   .arg(est.ringDimension)
                                   .arg(est.multDepth)
                                   .arg(est.securityBits)
                                   .arg(est.estimatedCiphertextBytes / 1024);
                session_ = std::move(session);
                ctA_.reset();
                ctB_.reset();
                ctAVec_.reset();
                ctBVec_.reset();
                *infoOut = info;
                return {QString("[ok] context created — %1").arg(info)};
            } catch (const std::exception& e) {
                return {QString("[error] failed to create context: %1").arg(e.what())};
            }
        },
        [this, infoOut] {
            if (!infoOut->isEmpty()) {
                contextInfoLabel_->setText(*infoOut);
                ctAInfoLabel_->setText("(not encrypted)");
                ctBInfoLabel_->setText("(not encrypted)");
            }
        });
}

void MainWindow::onEncrypt(bool isA) {
    QLineEdit* edit = isA ? vectorAEdit_ : vectorBEdit_;
    const QString text = edit->text();

    auto infoOut = std::make_shared<QString>();
    runAsync(
        [this, isA, text, infoOut]() -> QStringList {
            if (!session_) {
                return {"[error] create a context first"};
            }
            QString err;
            auto values = parseVector(text, &err);
            if (!values) {
                return {QString("[error] vector %1: %2").arg(isA ? "A" : "B", err)};
            }
            try {
                auto ct = session_->encrypt(*values);
                const QString info = QString("%1 slots, level=%2, size≈%3 B")
                                         .arg(values->size())
                                         .arg(session_->level(ct))
                                         .arg(session_->serializedSize(ct));
                if (isA) {
                    ctA_ = ct;
                    ctAVec_ = *values;
                } else {
                    ctB_ = ct;
                    ctBVec_ = *values;
                }
                *infoOut = info;
                return {QString("[ok] encrypted %1: %2").arg(isA ? "A" : "B", info)};
            } catch (const std::exception& e) {
                return {QString("[error] encrypt %1 failed: %2").arg(isA ? "A" : "B", e.what())};
            }
        },
        [this, isA, infoOut] {
            if (!infoOut->isEmpty()) {
                if (isA) {
                    ctAInfoLabel_->setText(*infoOut);
                } else {
                    ctBInfoLabel_->setText(*infoOut);
                }
            }
        });
}

void MainWindow::onAdd() {
    runAsync([this]() -> QStringList {
        if (!session_ || !ctA_ || !ctB_ || !ctAVec_ || !ctBVec_) {
            return {"[error] encrypt both A and B first"};
        }
        try {
            const size_t outLen = std::max(ctAVec_->size(), ctBVec_->size());
            auto result = session_->add(*ctA_, *ctB_);
            auto decoded = session_->decrypt(result, outLen);
            std::vector<double> expected(outLen, 0.0);
            for (size_t i = 0; i < outLen; ++i) {
                const double av = i < ctAVec_->size() ? (*ctAVec_)[i] : 0.0;
                const double bv = i < ctBVec_->size() ? (*ctBVec_)[i] : 0.0;
                expected[i] = av + bv;
            }
            return {QString("[ok] add: %1  (plaintext: %2, max_abs_error=%3)  level=%4 size≈%5 B")
                        .arg(formatVector(decoded), formatVector(expected))
                        .arg(maxAbsError(expected, decoded), 0, 'e', 3)
                        .arg(session_->level(result))
                        .arg(session_->serializedSize(result))};
        } catch (const std::exception& e) {
            return {QString("[error] add failed: %1").arg(e.what())};
        }
    });
}

void MainWindow::onMul() {
    runAsync([this]() -> QStringList {
        if (!session_ || !ctA_ || !ctB_ || !ctAVec_ || !ctBVec_) {
            return {"[error] encrypt both A and B first"};
        }
        try {
            const size_t outLen = std::max(ctAVec_->size(), ctBVec_->size());
            auto result = session_->mul(*ctA_, *ctB_);
            auto decoded = session_->decrypt(result, outLen);
            std::vector<double> expected(outLen, 0.0);
            for (size_t i = 0; i < outLen; ++i) {
                const double av = i < ctAVec_->size() ? (*ctAVec_)[i] : 0.0;
                const double bv = i < ctBVec_->size() ? (*ctBVec_)[i] : 0.0;
                expected[i] = av * bv;
            }
            return {QString("[ok] mul: %1  (plaintext: %2, max_abs_error=%3)  level=%4 size≈%5 B")
                        .arg(formatVector(decoded), formatVector(expected))
                        .arg(maxAbsError(expected, decoded), 0, 'e', 3)
                        .arg(session_->level(result))
                        .arg(session_->serializedSize(result))};
        } catch (const std::exception& e) {
            return {QString("[error] mul failed: %1").arg(e.what())};
        }
    });
}

void MainWindow::onDot() {
    runAsync([this]() -> QStringList {
        if (!session_ || !ctA_ || !ctB_ || !ctAVec_ || !ctBVec_) {
            return {"[error] encrypt both A and B first"};
        }
        try {
            auto result = session_->dotProduct(*ctA_, *ctB_);
            auto decoded = session_->decrypt(result, 1);
            double expected = 0.0;
            for (size_t i = 0; i < ctAVec_->size() && i < ctBVec_->size(); ++i) {
                expected += (*ctAVec_)[i] * (*ctBVec_)[i];
            }
            const double actual = decoded.empty() ? std::nan("") : decoded[0];
            return {QString("[ok] dot_product: %1  (plaintext: %2, abs_error=%3)  level=%4 size≈%5 B")
                        .arg(actual, 0, 'f', 6)
                        .arg(expected, 0, 'f', 6)
                        .arg(std::abs(actual - expected), 0, 'e', 3)
                        .arg(session_->level(result))
                        .arg(session_->serializedSize(result))};
        } catch (const std::exception& e) {
            return {QString("[error] dot_product failed: %1").arg(e.what())};
        }
    });
}

}  // namespace heipqt
