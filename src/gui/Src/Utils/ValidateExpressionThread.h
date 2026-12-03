#pragma once

#include <QThread>
#include <QMutex>
#include <QStringList>
#include <functional>
#include "Imports.h"

typedef std::function<void(QString expression)> EXPRESSIONCHANGEDCB;

class ValidateExpressionThread : public QThread
{
    Q_OBJECT
public:
    ValidateExpressionThread(QObject* parent = nullptr);
    void start();
    void stop();
    void emitExpressionChanged(bool validExpression, bool validPointer, dsint value);
    void emitInstructionChanged(dsint sizeDifference, QString error);
    void emitLinesChanged(QStringList errors, QStringList suggestions);

signals:
    void expressionChanged(bool validExpression, bool validPointer, dsint value);
    void instructionChanged(dsint sizeDifference, QString error);
    // Per-line validation result for the multi-line assembler. Entries are
    // aligned with the lines of the edited text; an empty entry means the line
    // is valid (or empty). The second list contains a proposed correction.
    void linesChanged(QStringList errors, QStringList suggestions);

public slots:
    void textChanged(QString text);
    void additionalStateChanged();
    void setOnExpressionChangedCallback(EXPRESSIONCHANGEDCB callback);

private:
    QMutex mExpressionMutex;
    QString mExpressionText;
    bool mExpressionChanged;
    volatile bool mStopThread;
    EXPRESSIONCHANGEDCB mOnExpressionChangedCallback;

    void run();
};
