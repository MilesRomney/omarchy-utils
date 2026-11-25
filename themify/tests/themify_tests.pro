QT += core gui qml quick quickcontrols2 svg network concurrent testlib
CONFIG += c++17 testcase
TARGET = themify_tests
TEMPLATE = app

INCLUDEPATH += ../src

HEADERS += ../src/library.h ../src/backend.h ../src/core.h ../src/generator.h ../src/theme.h ../src/translator.h
SOURCES += ../src/library.cpp themify_tests.cpp ../src/backend.cpp ../src/core.cpp ../src/generator.cpp \
    ../src/theme.cpp ../src/translator.cpp

# The real window is loaded offscreen by one test, so a QML error fails bin/test.
RESOURCES += ../src/library.cpp ../src/resources.qrc

DEFINES += FAKE_CLAUDE=\\\"$$PWD/fake-claude\\\"
