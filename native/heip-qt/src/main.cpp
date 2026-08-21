#include <QApplication>

#include "MainWindow.h"

int main(int argc, char** argv) {
    QApplication app(argc, argv);
    QApplication::setApplicationName("HEIP Native Inspector");
    QApplication::setOrganizationName("HEIP");

    heipqt::MainWindow window;
    window.show();

    return QApplication::exec();
}
