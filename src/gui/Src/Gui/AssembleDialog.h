#pragma once

#include <QDialog>
#include <QPlainTextEdit>
#include <QStringList>
#include <QVector>
#include <QByteArray>
#include <functional>
#include "Bridge.h"

class QCompleter;
class QStringListModel;
class QKeyEvent;
class QEvent;
class ValidateExpressionThread;

namespace Ui
{
    class AssembleDialog;
}

// One line of an assembled block (a single instruction or data directive).
struct AssembleLineResult
{
    duint address = 0;          // address the instruction is assembled at
    QString text;               // source text of this line
    QByteArray bytes;           // encoded bytes (empty when skipped or failed)
    int size = 0;               // encoded size
    int originalSize = 0;       // size of the original instruction at address
    bool skipped = false;       // "???"/comment/empty line: keep original bytes
    QString error;              // encoding error, if any
};

// Result of assembling a whole multi-line block.
struct AssembleBlockResult
{
    QVector<AssembleLineResult> lines;
    int totalSize = 0;          // bytes from the first address to the end of the last line
    int originalSize = 0;       // size of the replaced range
    int errorCount = 0;
};

class AssembleDialog : public QDialog
{
    Q_OBJECT

public:
    explicit AssembleDialog(QWidget* parent = nullptr);
    ~AssembleDialog();

    // ---- helpers shared by live validation and the patcher ----
    static QStringList splitInstructionLines(const QString & text);
    static QString normalizeInstructionLine(const QString & line);
    static QStringList normalizeInstructionLines(const QString & text);
    static bool isKnownMnemonic(const QString & mnemonic);
    static const QStringList & mnemonicCompletions();
    static const QStringList & registerCompletions();
    static const QStringList & sizeKeywordCompletions();
    static QString composeFixSuggestion(const QString & line, duint va);
    static AssembleBlockResult assembleBlock(duint startVa, const QStringList & lines, duint originalSize);

    // ---- compatibility / configuration ----
    QString editText;
    static bool bWarningShowedOnce;
    void setTextEditValue(const QString & text);
    void setInstructionBlock(const QStringList & lines);
    QStringList getInstructionLines() const;

    bool bKeepSizeChecked;
    void setKeepSizeChecked(bool checked);
    void setKeepSizeLabel(const QString & text);

    bool bFillWithNopsChecked;
    void setFillWithNopsChecked(bool checked);

    void setSelectedInstrVa(duint va);
    void setOriginalSize(duint size);
    duint getOriginalSize() const;

    void setOkButtonEnabled(bool enabled);

    void validateInstruction(QString expression);

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void textChangedSlot(QString text);
    void linesChangedSlot(QStringList errors, QStringList suggestions);
    void instructionChangedSlot(dsint sizeDifference, QString data);
    void on_plainTextEdit_textChanged();
    void on_checkBoxKeepSize_toggled(bool checked);
    void on_checkBoxFillWithNops_toggled(bool checked);
    void on_radioXasm_clicked();
    void on_radioXEDParse_clicked();
    void on_radioAsmjit_clicked();
    void insertCompletionSlot(const QString & completion);
    void completionHighlightedSlot(const QString & completion);
    void applySuggestionSlot();
    void onContentsChange(int position, int charsRemoved, int charsAdded);

private:
    Ui::AssembleDialog* ui;
    duint mSelectedInstrVa;
    duint mOriginalSize;
    ValidateExpressionThread* mValidateThread;

    QCompleter* mCompleter;
    QStringListModel* mCompleterModel;
    QString mCompletionPrefix;
    bool mCompletionIsMnemonic;
    bool mInsertingCompletion;
    bool mPopupFilterInstalled;
    int mLastCharsAdded;
    int mLastCharsRemoved;

    QStringList mLineErrors;
    QStringList mLineSuggestions;
    int mSuggestionLineCount;
    int mLineErrorCount;
    bool mSettingText;

    void setupCompleter();
    void updateHintLabel();
    void updateLineIssues();
    void showCompleter(bool force);
    QString completionPrefix(bool & mnemonicContext) const;
    bool isCompletionVisible() const;
    void hideCompleter();
    void insertCompletion(const QString & completion);
    QString currentCompletion() const;
    void insertNewLine();
    static duint originalSpanForLines(duint startVa, const QStringList & lines);
    int instructionLineCount() const;
};
