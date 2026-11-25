QT += core gui qml quick quickcontrols2 svg network concurrent

CONFIG += c++17 release
TARGET = themify
TEMPLATE = app

HEADERS += \
    src/backend.h \
    src/cli.h \
    src/core.h \
    src/library.h \
    src/generator.h \
    src/theme.h \
    src/translator.h

SOURCES += \
    src/main.cpp \
    src/backend.cpp \
    src/cli.cpp \
    src/core.cpp \
    src/library.cpp \
    src/generator.cpp \
    src/theme.cpp \
    src/translator.cpp

RESOURCES += src/resources.qrc
