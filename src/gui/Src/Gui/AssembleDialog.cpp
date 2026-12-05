#include "AssembleDialog.h"
#include "ui_AssembleDialog.h"
#include "ValidateExpressionThread.h"
#include <QMessageBox>
#include <QCompleter>
#include <QStringListModel>
#include <QAbstractItemView>
#include <QApplication>
#include <QKeyEvent>
#include <QHelpEvent>
#include <QToolTip>
#include <QTextBlock>
#include <QTextCursor>
#include <QTextDocument>
#include <QTextEdit>
#include <QFontDatabase>
#include <QRegularExpression>
#include <QSet>
#include <QMutex>
#include <QScrollBar>
#include <algorithm>
#include <zydis_wrapper.h>
#include "Configuration.h"

bool AssembleDialog::bWarningShowedOnce = false;
#define ASSEMBLE_ERROR (-1337)

namespace
{
    bool isTokenChar(QChar c)
    {
        return c.isLetterOrNumber() || c == '_' || c == '@' || c == '.' || c == '$' || c == '?' || c == ':';
    }

    QString stripComments(const QString & text)
    {
        QChar quote;
        for(int i = 0; i < text.size(); ++i)
        {
            const QChar c = text.at(i);
            if(!quote.isNull())
            {
                if(c == quote)
                    quote = QChar();
                continue;
            }
            if(c == '\'' || c == '"')
                quote = c;
            else if(c == ';' || (c == '/' && i + 1 < text.size() && text.at(i + 1) == '/'))
                return text.left(i).trimmed();
        }
        return text;
    }

    // Recognizes text pasted from the disassembly view (line/table copy format)
    // and extracts the instruction part from it.
    QString stripListingDecoration(const QString & line)
    {
        QString s = line;
        const int disassembly = s.indexOf(QStringLiteral("Disassembly="), 0, Qt::CaseInsensitive);
        if(disassembly >= 0)
            return s.mid(disassembly + 12).trimmed();
        if(s.startsWith(QStringLiteral("Address="), Qt::CaseInsensitive)
                || s.startsWith(QStringLiteral("Bytes="), Qt::CaseInsensitive)
                || s.startsWith(QStringLiteral("Comment="), Qt::CaseInsensitive)
                || s.startsWith(QStringLiteral("Label="), Qt::CaseInsensitive))
            return QString();

        static const QRegularExpression pipeRe(QStringLiteral("^\\s*[0-9A-Fa-f]{4,16}\\s*\\|\\s*(?:[0-9A-Fa-f]{2}\\s*)+\\|\\s*(.+)$"));
        QRegularExpressionMatch match = pipeRe.match(s);
        if(match.hasMatch())
            return match.captured(1).trimmed();

        static const QRegularExpression addrPipeRe(QStringLiteral("^\\s*[0-9A-Fa-f]{4,16}\\s*\\|\\s*([A-Za-z?][^|]*)$"));
        match = addrPipeRe.match(s);
        if(match.hasMatch())
            return match.captured(1).trimmed();

        static const QRegularExpression tableRe(QStringLiteral("^\\s*[0-9A-Fa-f]{4,16}\\s+(?:[0-9A-Fa-f]{2}\\s+)+(.+)$"));
        match = tableRe.match(s);
        if(match.hasMatch())
            return match.captured(1).trimmed();

        return s;
    }

    QString fixCommaSpacing(const QString & text)
    {
        QString out;
        out.reserve(text.size() + 4);
        QChar quote;
        for(int i = 0; i < text.size(); ++i)
        {
            const QChar c = text.at(i);
            out += c;
            if(!quote.isNull())
            {
                if(c == quote)
                    quote = QChar();
                continue;
            }
            if(c == '\'' || c == '"')
            {
                quote = c;
                continue;
            }
            if(c == ',' && i + 1 < text.size() && !text.at(i + 1).isSpace())
                out += ' ';
        }
        return out;
    }

    QString fixPointerSizeKeyword(const QString & text)
    {
        static const QRegularExpression re(QStringLiteral("\\b(xmmword|ymmword|zmmword|mmword|oword|qword|dword|tbyte|word|byte|real10|real8|real4)ptr\\b"),
                                           QRegularExpression::CaseInsensitiveOption);
        QString out = text;
        out.replace(re, QStringLiteral("\\1 ptr"));
        return out;
    }

    QStringList buildMnemonicList()
    {
        QStringList list;
        for(int i = 1; i <= static_cast<int>(ZYDIS_MNEMONIC_MAX_VALUE); ++i)
        {
            const char* name = ZydisMnemonicGetString(static_cast<ZydisMnemonic>(i));
            if(!name || !*name)
                continue;
            const QString mnemonic = QString::fromLatin1(name).trimmed().toLower();
            if(mnemonic.isEmpty() || mnemonic == QStringLiteral("invalid") || mnemonic.contains(' '))
                continue;
            list << mnemonic;
        }
        // Data directives handled by the debugger assembler and instruction prefixes.
        list << QStringLiteral("db") << QStringLiteral("dw") << QStringLiteral("dd") << QStringLiteral("dq");
        list << QStringLiteral("lock") << QStringLiteral("rep") << QStringLiteral("repe")
             << QStringLiteral("repz") << QStringLiteral("repne") << QStringLiteral("repnz")
             << QStringLiteral("xacquire") << QStringLiteral("xrelease") << QStringLiteral("bnd")
             << QStringLiteral("notrack");
        list.removeDuplicates();
        list.sort(Qt::CaseInsensitive);
        return list;
    }

    const QStringList & mnemonicList()
    {
        static const QStringList list = buildMnemonicList();
        return list;
    }

    const QSet<QString> & mnemonicSet()
    {
        static const QSet<QString> set = []()
        {
            QSet<QString> result;
            for(const QString & mnemonic : mnemonicList())
                result.insert(mnemonic);
            return result;
        }();
        return set;
    }

    QStringList buildRegisterList()
    {
        QStringList list;
        const char* gprs[] =
        {
            "rax", "eax", "ax", "al", "ah",
            "rbx", "ebx", "bx", "bl", "bh",
            "rcx", "ecx", "cx", "cl", "ch",
            "rdx", "edx", "dx", "dl", "dh",
            "rsi", "esi", "si", "sil",
            "rdi", "edi", "di", "dil",
            "rbp", "ebp", "bp", "bpl",
            "rsp", "esp", "sp", "spl",
            "rip", "eip", "ip"
        };
        for(const char* reg : gprs)
            list << QString::fromLatin1(reg);
        for(int i = 8; i <= 15; ++i)
        {
            list << QStringLiteral("r%1").arg(i)
                 << QStringLiteral("r%1d").arg(i)
                 << QStringLiteral("r%1w").arg(i)
                 << QStringLiteral("r%1b").arg(i);
        }
        for(int i = 0; i <= 31; ++i)
            list << QStringLiteral("xmm%1").arg(i)
                 << QStringLiteral("ymm%1").arg(i)
                 << QStringLiteral("zmm%1").arg(i);
        for(int i = 0; i <= 7; ++i)
            list << QStringLiteral("mm%1").arg(i)
                 << QStringLiteral("st%1").arg(i)
                 << QStringLiteral("k%1").arg(i);
        for(int i = 0; i <= 3; ++i)
            list << QStringLiteral("bnd%1").arg(i);
        for(int i = 0; i <= 15; ++i)
            list << QStringLiteral("cr%1").arg(i) << QStringLiteral("dr%1").arg(i);
        list << QStringLiteral("cs") << QStringLiteral("ds") << QStringLiteral("es")
             << QStringLiteral("fs") << QStringLiteral("gs") << QStringLiteral("ss")
             << QStringLiteral("flags") << QStringLiteral("eflags") << QStringLiteral("rflags");
        list.removeDuplicates();
        list.sort(Qt::CaseInsensitive);
        return list;
    }

    const QStringList & registerList()
    {
        static const QStringList list = buildRegisterList();
        return list;
    }

    const QSet<QString> & registerSet()
    {
        static const QSet<QString> set = []()
        {
            QSet<QString> result;
            for(const QString & reg : registerList())
                result.insert(reg);
            return result;
        }();
        return set;
    }

    QStringList buildSizeKeywordList()
    {
        QStringList list;
        list << QStringLiteral("byte") << QStringLiteral("word") << QStringLiteral("dword")
             << QStringLiteral("qword") << QStringLiteral("tbyte") << QStringLiteral("oword")
             << QStringLiteral("mmword") << QStringLiteral("xmmword") << QStringLiteral("ymmword")
             << QStringLiteral("zmmword") << QStringLiteral("float") << QStringLiteral("double")
             << QStringLiteral("real4") << QStringLiteral("real8") << QStringLiteral("real10")
             << QStringLiteral("ptr") << QStringLiteral("near") << QStringLiteral("far")
             << QStringLiteral("short");
        list.sort(Qt::CaseInsensitive);
        return list;
    }

    const QStringList & sizeKeywordList()
    {
        static const QStringList list = buildSizeKeywordList();
        return list;
    }

    bool startsWithOperand(const QString & rest)
    {
        if(rest.isEmpty())
            return false;
        const QChar first = rest.at(0);
        if(first == '[' || first == '(' || first == '-' || first == '+' || first.isDigit())
            return true;
        int i = 0;
        while(i < rest.size() && isTokenChar(rest.at(i)))
            ++i;
        const QString word = rest.left(i).toLower();
        if(word.isEmpty())
            return false;
        if(registerSet().contains(word))
            return true;
        for(const QString & keyword : sizeKeywordList())
            if(word.startsWith(keyword))
                return true;
        return false;
    }

    QString fixMnemonicSpacing(const QString & text)
    {
        int separator = 0;
        while(separator < text.size() && !text.at(separator).isSpace())
            ++separator;
        if(separator == 0 || separator >= text.size())
            return text;
        const QString token = text.left(separator);
        if(AssembleDialog::isKnownMnemonic(token))
            return text;
        if(token.isEmpty() || !token.at(0).isLetter())
            return text;
        for(int length = token.size() - 1; length >= 2; --length)
        {
            const QString mnemonic = token.left(length);
            if(!AssembleDialog::isKnownMnemonic(mnemonic))
                continue;
            const QString rest = token.mid(length) + text.mid(separator);
            if(startsWithOperand(rest))
                return mnemonic + ' ' + rest;
        }
        return text;
    }

    int instructionSizeAt(duint va)
    {
        BASIC_INSTRUCTION_INFO info;
        memset(&info, 0, sizeof(info));
        DbgDisasmFastAt(va, &info);
        return info.size > 0 ? info.size : 0;
    }

    // The dialog validates in a worker thread while the GUI can assemble the
    // accepted block at the same time; serialize the assembler engine calls.
    QMutex & assemblerMutex()
    {
        static QMutex mutex;
        return mutex;
    }

    bool encodeInstruction(duint va, const QString & line, QByteArray & bytes, int & size, QString & error)
    {
        QByteArray buffer(16, 0);
        QByteArray errorBuffer(MAX_ERROR_SIZE, 0);
        size = 0;
        QMutexLocker locker(&assemblerMutex());
        if(DbgFunctions()->Assemble(va, reinterpret_cast<unsigned char*>(buffer.data()), &size,
                                    line.toUtf8().constData(), errorBuffer.data()) && size > 0)
        {
            buffer.resize(size);
            bytes = buffer;
            return true;
        }
        error = QString::fromUtf8(errorBuffer.constData());
        size = 0;
        return false;
    }

    // True when the two strings differ by at most one edit (insert/delete/replace
    // or one adjacent transposition). Used for "did you mean" mnemonic hints.
    bool editDistanceAtMostOne(const QString & a, const QString & b)
    {
        if(a == b)
            return true;
        const int lenA = a.size();
        const int lenB = b.size();
        if(qAbs(lenA - lenB) > 1)
            return false;
        if(lenA == lenB)
        {
            int firstDiff = -1;
            for(int i = 0; i < lenA; ++i)
            {
                if(a.at(i) != b.at(i))
                {
                    if(firstDiff >= 0)
                    {
                        // second difference: only an adjacent transposition is fine
                        return i == firstDiff + 1 && a.at(firstDiff) == b.at(i) && a.at(i) == b.at(firstDiff);
                    }
                    firstDiff = i;
                }
            }
            return firstDiff >= 0;
        }
        const QString & shorter = lenA < lenB ? a : b;
        const QString & longer = lenA < lenB ? b : a;
        int i = 0;
        while(i < shorter.size() && shorter.at(i) == longer.at(i))
            ++i;
        return shorter.mid(i) == longer.mid(i + 1);
    }
}

AssembleDialog::AssembleDialog(QWidget* parent) :
    QDialog(parent),
    ui(new Ui::AssembleDialog)
{
    ui->setupUi(this);
    setModal(true);
    setWindowFlags(windowFlags() & ~Qt::WindowContextHelpButtonHint);
    setSizeGripEnabled(true);

    mSelectedInstrVa = 0;
    mOriginalSize = 0;
    bKeepSizeChecked = false;
    bFillWithNopsChecked = false;
    mCompletionIsMnemonic = false;
    mInsertingCompletion = false;
    mPopupFilterInstalled = false;
    mLastCharsAdded = 0;
    mLastCharsRemoved = 0;
    mSuggestionLineCount = -1;
    mLineErrorCount = 0;
    mSettingText = false;
    mCompleter = nullptr;
    mCompleterModel = nullptr;
    setKeepSizeLabel("");

    ui->plainTextEdit->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    ui->plainTextEdit->setPlaceholderText(tr("mov rax, rbx\nmov qword ptr [rax], rcx\n..."));
    ui->pushButtonFix->setVisible(false);
    ui->pushButtonOk->setToolTip(tr("Assemble the instructions (Ctrl+Enter)"));
    ui->pushButtonCancel->setToolTip(tr("Cancel (Esc)"));

    connect(ui->pushButtonFix, SIGNAL(clicked()), this, SLOT(applySuggestionSlot()));
    connect(ui->checkBoxKeepSize, SIGNAL(toggled(bool)), this, SLOT(on_checkBoxKeepSize_toggled(bool)));
    connect(ui->checkBoxFillWithNops, SIGNAL(toggled(bool)), this, SLOT(on_checkBoxFillWithNops_toggled(bool)));

    setupCompleter();

    mValidateThread = new ValidateExpressionThread(this);
    mValidateThread->setOnExpressionChangedCallback(std::bind(&AssembleDialog::validateInstruction, this, std::placeholders::_1));

    connect(mValidateThread, SIGNAL(instructionChanged(dsint, QString)), this, SLOT(instructionChangedSlot(dsint, QString)));
    connect(mValidateThread, SIGNAL(linesChanged(QStringList, QStringList)), this, SLOT(linesChangedSlot(QStringList, QStringList)));
    mValidateThread->start();

    duint setting;
    if(BridgeSettingGetUint("Engine", "Assembler", &setting))
    {
        if(setting == 1 || setting == 2)
            ui->radioAsmjit->setChecked(true);
        else if(setting == 0)
            ui->radioXEDParse->setChecked(true);
        else
            ui->radioXasm->setChecked(true);
    }

    Config()->loadWindowGeometry(this);
    updateHintLabel();
}

AssembleDialog::~AssembleDialog()
{
    mValidateThread->stop();
    mValidateThread->wait();
    Config()->saveWindowGeometry(this);
    delete ui;
}

// ============================================================================
// Line text helpers
// ============================================================================

QStringList AssembleDialog::splitInstructionLines(const QString & text)
{
    QStringList lines = text.split('\n', QString::KeepEmptyParts);
    for(QString & line : lines)
        line = line.trimmed();
    return lines;
}

QString AssembleDialog::normalizeInstructionLine(const QString & line)
{
    QString s = stripListingDecoration(line.trimmed());
    if(s.isEmpty())
        return s;
    s = stripComments(s);
    s = s.simplified();
    if(s.isEmpty())
        return s;
    s = fixMnemonicSpacing(s);
    s = fixPointerSizeKeyword(s);
    s = fixCommaSpacing(s);
    s.replace(QRegularExpression(QStringLiteral("0X(?=[0-9A-Fa-f])")), QStringLiteral("0x"));
    return s.trimmed();
}

QStringList AssembleDialog::normalizeInstructionLines(const QString & text)
{
    QStringList result;
    for(const QString & rawLine : splitInstructionLines(text))
    {
        const QString line = normalizeInstructionLine(rawLine);
        if(!line.isEmpty())
            result << line;
    }
    return result;
}

bool AssembleDialog::isKnownMnemonic(const QString & mnemonic)
{
    return mnemonicSet().contains(mnemonic.toLower());
}

const QStringList & AssembleDialog::mnemonicCompletions()
{
    return mnemonicList();
}

const QStringList & AssembleDialog::registerCompletions()
{
    return registerList();
}

const QStringList & AssembleDialog::sizeKeywordCompletions()
{
    return sizeKeywordList();
}

QString AssembleDialog::composeFixSuggestion(const QString & line, duint va)
{
    const QString source = line.trimmed();
    QStringList candidates;
    const QString normalized = normalizeInstructionLine(source);
    if(!normalized.isEmpty() && normalized != source)
        candidates << normalized;
    const QString spaced = fixMnemonicSpacing(normalized);
    if(!spaced.isEmpty() && spaced != normalized && !candidates.contains(spaced))
        candidates << spaced;

    // Mistyped mnemonic: only one edit away and only if the result actually encodes.
    const QString body = spaced.isEmpty() ? normalized : spaced;
    int separator = 0;
    while(separator < body.size() && !body.at(separator).isSpace())
        ++separator;
    const QString token = body.left(separator).toLower();
    const QString rest = body.mid(separator);
    if(token.size() >= 2 && token.at(0).isLetter() && !isKnownMnemonic(token))
    {
        int added = 0;
        for(const QString & mnemonic : mnemonicList())
        {
            if(mnemonic.size() < 2 || qAbs(mnemonic.size() - token.size()) > 1)
                continue;
            if(!editDistanceAtMostOne(token, mnemonic))
                continue;
            const QString candidate = mnemonic + rest;
            if(!candidates.contains(candidate))
            {
                candidates << candidate;
                if(++added >= 8)
                    break;
            }
        }
    }

    for(const QString & candidate : candidates)
    {
        QByteArray bytes;
        int size = 0;
        QString error;
        if(encodeInstruction(va, candidate, bytes, size, error) && size > 0)
            return candidate;
    }
    return QString();
}

duint AssembleDialog::originalSpanForLines(duint startVa, const QStringList & lines)
{
    // Walk the *original* instructions at startVa (one per typed line) and sum
    // their sizes. This is the number of bytes the multi-line block replaces,
    // so "Fill with NOP's"/"Keep Size" account for every line, not just the
    // first one.
    duint va = startVa;
    duint total = 0;
    for(const QString & rawLine : lines)
    {
        const QString line = normalizeInstructionLine(rawLine);
        if(line.isEmpty() || line.startsWith(';') || line.startsWith(QStringLiteral("//")))
            continue;
        const int size = instructionSizeAt(va);
        if(size <= 0)
            break;
        total += duint(size);
        va += duint(size);
    }
    return total;
}

AssembleBlockResult AssembleDialog::assembleBlock(duint startVa, const QStringList & lines, duint originalSize)
{
    AssembleBlockResult result;
    duint effectiveOriginalSize = originalSize;
    const duint coveredSize = originalSpanForLines(startVa, lines);
    if(coveredSize > effectiveOriginalSize)
        effectiveOriginalSize = coveredSize;
    result.originalSize = int(effectiveOriginalSize);
    duint va = startVa;
    result.lines.reserve(lines.size());
    for(const QString & rawLine : lines)
    {
        AssembleLineResult line;
        line.address = va;
        // Validate exactly the text that will be assembled: whitespace and
        // pasted disassembly decorations are normalized here, so the live
        // preview and the patcher can never disagree.
        line.text = normalizeInstructionLine(rawLine);
        if(line.text.isEmpty() || line.text.startsWith(';') || line.text.startsWith(QStringLiteral("//")))
        {
            line.skipped = true;
            result.lines.push_back(line);
            continue;
        }
        line.originalSize = instructionSizeAt(va);
        if(line.text == QStringLiteral("???") || line.text == QStringLiteral("?"))
        {
            line.skipped = true;
            va += line.originalSize > 0 ? line.originalSize : 1;
            result.lines.push_back(line);
            continue;
        }
        QByteArray bytes;
        int size = 0;
        QString error;
        if(!encodeInstruction(va, line.text, bytes, size, error))
        {
            line.error = error.isEmpty() ? tr("unknown encoding error") : error;
            ++result.errorCount;
            // Keep the original layout so that the following lines still map to
            // the addresses the user selected.
            va += line.originalSize > 0 ? line.originalSize : 1;
            result.lines.push_back(line);
            continue;
        }
        line.bytes = bytes;
        line.size = size;
        va += size;
        result.lines.push_back(line);
    }
    result.totalSize = int(va - startVa);
    return result;
}

// ============================================================================
// Dialog configuration
// ============================================================================

void AssembleDialog::setTextEditValue(const QString & text)
{
    if(mOriginalSize == 0)
    {
        BASIC_INSTRUCTION_INFO info;
        memset(&info, 0, sizeof(info));
        DbgDisasmFastAt(mSelectedInstrVa, &info);
        mOriginalSize = info.size;
    }
    setInstructionBlock(QStringList() << text);
}

void AssembleDialog::setInstructionBlock(const QStringList & lines)
{
    mSettingText = true;
    mLineErrors.clear();
    mLineSuggestions.clear();
    mSuggestionLineCount = -1;
    mLineErrorCount = 0;
    ui->plainTextEdit->setExtraSelections(QList<QTextEdit::ExtraSelection>());
    ui->pushButtonFix->setVisible(false);
    const QString text = lines.join('\n');
    ui->plainTextEdit->setPlainText(text);
    ui->plainTextEdit->selectAll();
    ui->plainTextEdit->setFocus();
    editText = text;
    mSettingText = false;
    hideCompleter();
    textChangedSlot(text);
    updateHintLabel();
}

QStringList AssembleDialog::getInstructionLines() const
{
    return normalizeInstructionLines(ui->plainTextEdit->toPlainText());
}

void AssembleDialog::setKeepSizeChecked(bool checked)
{
    bKeepSizeChecked = checked;
    ui->checkBoxKeepSize->setChecked(checked);
    if(mValidateThread)
        mValidateThread->additionalStateChanged();
}

void AssembleDialog::setKeepSizeLabel(const QString & text)
{
    ui->labelKeepSize->setText(text);
}

void AssembleDialog::setFillWithNopsChecked(bool checked)
{
    ui->checkBoxFillWithNops->setChecked(checked);
    bFillWithNopsChecked = checked;
}

void AssembleDialog::setSelectedInstrVa(const duint va)
{
    mSelectedInstrVa = va;
}

void AssembleDialog::setOriginalSize(duint size)
{
    mOriginalSize = size;
}

duint AssembleDialog::getOriginalSize() const
{
    return mOriginalSize;
}

void AssembleDialog::setOkButtonEnabled(bool enabled)
{
    ui->pushButtonOk->setEnabled(enabled);
}

int AssembleDialog::instructionLineCount() const
{
    int count = 0;
    for(const QString & rawLine : splitInstructionLines(ui->plainTextEdit->toPlainText()))
    {
        const QString line = normalizeInstructionLine(rawLine);
        if(!line.isEmpty() && !line.startsWith(';') && !line.startsWith(QStringLiteral("//")))
            ++count;
    }
    return count;
}

// ============================================================================
// Validation (runs in ValidateExpressionThread)
// ============================================================================

void AssembleDialog::validateInstruction(QString expression)
{
    const QStringList lines = splitInstructionLines(expression);
    const AssembleBlockResult block = assembleBlock(mSelectedInstrVa, lines, mOriginalSize);

    QStringList errors;
    QStringList suggestions;
    errors.reserve(lines.size());
    suggestions.reserve(lines.size());
    for(int i = 0; i < lines.size(); ++i)
    {
        errors << QString();
        suggestions << QString();
    }
    QStringList hexParts;
    bool hasInstruction = false;
    int suggestionBudget = 5;

    for(int i = 0; i < block.lines.size(); ++i)
    {
        const AssembleLineResult & line = block.lines.at(i);
        if(line.skipped)
            continue;
        hasInstruction = true;
        if(!line.error.isEmpty())
        {
            errors[i] = line.error;
            if(suggestionBudget > 0)
            {
                suggestions[i] = composeFixSuggestion(lines.at(i), line.address);
                --suggestionBudget;
            }
        }
        else
        {
            hexParts << QString::fromLatin1(line.bytes.toHex().toUpper());
        }
    }

    if(!hasInstruction)
    {
        QStringList emptyErrors;
        QStringList emptySuggestions;
        emptyErrors << tr("empty instruction");
        emptySuggestions << QString();
        emit mValidateThread->emitLinesChanged(emptyErrors, emptySuggestions);
        emit mValidateThread->emitInstructionChanged(ASSEMBLE_ERROR, tr("empty instruction"));
        return;
    }

    emit mValidateThread->emitLinesChanged(errors, suggestions);

    if(block.errorCount > 0)
    {
        QString firstError = tr("unknown encoding error");
        for(const AssembleLineResult & line : block.lines)
        {
            if(!line.error.isEmpty())
            {
                firstError = line.error;
                break;
            }
        }
        emit mValidateThread->emitInstructionChanged(ASSEMBLE_ERROR, firstError);
        return;
    }

    emit mValidateThread->emitInstructionChanged(dsint(block.totalSize) - dsint(block.originalSize), hexParts.join(QString()));
}

void AssembleDialog::textChangedSlot(QString text)
{
    mValidateThread->textChanged(text);
}

void AssembleDialog::linesChangedSlot(QStringList errors, QStringList suggestions)
{
    mLineErrors = errors;
    mLineSuggestions = suggestions;
    mSuggestionLineCount = errors.size();

    int errorCount = 0;
    bool hasSuggestion = false;
    for(int i = 0; i < errors.size(); ++i)
    {
        if(!errors.at(i).isEmpty())
            ++errorCount;
        if(!suggestions.value(i).isEmpty())
            hasSuggestion = true;
    }
    mLineErrorCount = errorCount;
    ui->pushButtonFix->setVisible(hasSuggestion);
    ui->pushButtonFix->setEnabled(hasSuggestion);

    updateLineIssues();

    if(errorCount > 0)
    {
        int firstLine = -1;
        for(int i = 0; i < errors.size(); ++i)
        {
            if(!errors.at(i).isEmpty())
            {
                firstLine = i;
                break;
            }
        }
        QString text = tr("Line %1: %2").arg(firstLine + 1).arg(errors.at(firstLine));
        const QString suggestion = suggestions.value(firstLine);
        if(!suggestion.isEmpty())
            text += tr(" (did you mean: %1?)").arg(suggestion);
        ui->labelHint->setStyleSheet(QStringLiteral("color:#c06000;"));
        ui->labelHint->setText(text);
        setOkButtonEnabled(false);
    }
    else
    {
        ui->labelHint->setStyleSheet(QString());
        updateHintLabel();
        if(mLineErrorCount == 0)
            setOkButtonEnabled(true);
    }
}

void AssembleDialog::instructionChangedSlot(dsint sizeDifference, QString data)
{
    const bool multi = instructionLineCount() > 1;
    const int instructionCount = instructionLineCount();

    if(sizeDifference == ASSEMBLE_ERROR)
    {
        QString message = data;
        int firstLine = -1;
        for(int i = 0; i < mLineErrors.size(); ++i)
        {
            if(!mLineErrors.at(i).isEmpty())
            {
                firstLine = i;
                break;
            }
        }
        if(firstLine >= 0)
            message = tr("Line %1: %2").arg(firstLine + 1).arg(mLineErrors.at(firstLine));
        setKeepSizeLabel(tr("<font color='orange'><b>Instruction encoding error: %1</b></font>").arg(message.toHtmlEscaped()));
        setOkButtonEnabled(false);
        return;
    }

    QString bytes = data;
    if(bytes.size() > 96)
        bytes = bytes.left(96) + QStringLiteral("...");

    if(ui->checkBoxKeepSize->isChecked())
    {
        if(sizeDifference > 0)
        {
            QString message = tr("<font color='red'><b>%1 bigger by %2 %3...</b></font>")
                              .arg(multi ? tr("Instructions") : tr("Instruction"))
                              .arg(sizeDifference)
                              .arg(sizeDifference == 1 ? tr("byte") : tr("bytes"))
                              .append(tr("<br>Bytes: %1").arg(bytes));
            setKeepSizeLabel(message);
            setOkButtonEnabled(false);
        }
        else if(sizeDifference < 0)
        {
            QString message = tr("<font color='#00cc00'><b>%1 smaller by %2 %3...</b></font>")
                              .arg(multi ? tr("Instructions") : tr("Instruction"))
                              .arg(-sizeDifference)
                              .arg(sizeDifference == -1 ? tr("byte") : tr("bytes"))
                              .append(tr("<br>Bytes: %1").arg(bytes));
            setKeepSizeLabel(message);
            setOkButtonEnabled(mLineErrorCount == 0);
        }
        else
        {
            QString message = tr("<font color='#00cc00'><b>%1 same size!</b></font>")
                              .arg(multi ? tr("Instructions are") : tr("Instruction is"))
                              .append(tr("<br>Bytes: %1").arg(bytes));
            setKeepSizeLabel(message);
            setOkButtonEnabled(mLineErrorCount == 0);
        }
    }
    else
    {
        QString message;
        if(multi)
            message = tr("<font color='#00cc00'><b>%1 instructions encoded successfully!</b></font>").arg(instructionCount);
        else
            message = tr("<font color='#00cc00'><b>Instruction encoded successfully!</b></font>");
        message.append(tr("<br>Bytes: %1").arg(bytes));
        setKeepSizeLabel(message);
        setOkButtonEnabled(mLineErrorCount == 0);
    }
}

// ============================================================================
// Editor events, completer and hints
// ============================================================================

void AssembleDialog::setupCompleter()
{
    mCompleterModel = new QStringListModel(this);
    mCompleter = new QCompleter(mCompleterModel, this);
    mCompleter->setWidget(ui->plainTextEdit);
    mCompleter->setCompletionMode(QCompleter::PopupCompletion);
    mCompleter->setCaseSensitivity(Qt::CaseInsensitive);
    mCompleter->setMaxVisibleItems(12);
    connect(mCompleter, SIGNAL(activated(QString)), this, SLOT(insertCompletionSlot(QString)));
    connect(mCompleter, SIGNAL(highlighted(QString)), this, SLOT(completionHighlightedSlot(QString)));
    connect(ui->plainTextEdit->document(), SIGNAL(contentsChange(int, int, int)), this, SLOT(onContentsChange(int, int, int)));
    ui->plainTextEdit->installEventFilter(this);
    ui->plainTextEdit->viewport()->installEventFilter(this);
}

QString AssembleDialog::completionPrefix(bool & mnemonicContext) const
{
    mnemonicContext = false;
    const QTextCursor cursor = ui->plainTextEdit->textCursor();
    const QString block = cursor.block().text();
    const int position = cursor.positionInBlock();
    int start = position;
    while(start > 0 && isTokenChar(block.at(start - 1)))
        --start;
    const QString prefix = block.mid(start, position - start);
    if(prefix.isEmpty())
        return prefix;

    const QString before = block.left(start).trimmed().toLower();
    mnemonicContext = before.isEmpty()
                      || before == QStringLiteral("lock") || before == QStringLiteral("rep")
                      || before == QStringLiteral("repe") || before == QStringLiteral("repz")
                      || before == QStringLiteral("repne") || before == QStringLiteral("repnz")
                      || before == QStringLiteral("xacquire") || before == QStringLiteral("xrelease")
                      || before == QStringLiteral("bnd") || before == QStringLiteral("notrack");
    return prefix;
}

void AssembleDialog::showCompleter(bool force)
{
    if(!mCompleter || mInsertingCompletion || mSettingText || !ui->plainTextEdit->hasFocus())
        return;
    bool mnemonicContext = false;
    const QString prefix = completionPrefix(mnemonicContext);
    if(prefix.isEmpty() && !force)
    {
        hideCompleter();
        return;
    }
    if(force)
        mnemonicContext = true;

    QStringList words;
    if(mnemonicContext)
    {
        words = mnemonicCompletions();
    }
    else
    {
        words = registerCompletions();
        words << sizeKeywordCompletions();
        if(DbgIsDebugging() && !prefix.isEmpty())
        {
            char* symbols[32] = {};
            const int count = DbgFunctions()->SymAutoComplete(prefix.toUtf8().constData(), symbols, 32);
            for(int i = 0; i < count; ++i)
            {
                if(symbols[i])
                {
                    words << QString::fromUtf8(symbols[i]);
                    BridgeFree(symbols[i]);
                }
            }
        }
    }
    std::sort(words.begin(), words.end(), [mnemonicContext](const QString & a, const QString & b)
    {
        // Mnemonics: shorter candidates first, so typing "mo" suggests "mov"
        // before "monitor". Operands stay in plain alphabetical order.
        if(mnemonicContext && a.size() != b.size())
            return a.size() < b.size();
        return a.compare(b, Qt::CaseInsensitive) < 0;
    });

    mCompleterModel->setStringList(words);
    mCompletionPrefix = prefix;
    mCompletionIsMnemonic = mnemonicContext;
    mCompleter->setCompletionPrefix(prefix);
    if(mCompleter->completionCount() == 0)
    {
        hideCompleter();
        return;
    }

    // QCompleter sends key events straight to the widget (bypassing event
    // filters), so Enter/Tab/Escape have to be handled on the popup itself.
    // Our filter is installed after QCompleter's and therefore runs first.
    QAbstractItemView* popup = mCompleter->popup();
    if(popup && !mPopupFilterInstalled)
    {
        popup->installEventFilter(this);
        mPopupFilterInstalled = true;
    }

    QRect rect = ui->plainTextEdit->cursorRect();
    rect.setWidth(280);
    rect.moveTopLeft(ui->plainTextEdit->viewport()->mapTo(ui->plainTextEdit, rect.topLeft()));
    mCompleter->complete(rect);
}

bool AssembleDialog::isCompletionVisible() const
{
    return mCompleter && mCompleter->popup() && mCompleter->popup()->isVisible();
}

void AssembleDialog::hideCompleter()
{
    if(mCompleter && mCompleter->popup())
        mCompleter->popup()->hide();
}

void AssembleDialog::insertCompletion(const QString & completion)
{
    if(completion.isEmpty())
        return;
    mInsertingCompletion = true;
    QTextCursor cursor = ui->plainTextEdit->textCursor();
    cursor.movePosition(QTextCursor::Left, QTextCursor::KeepAnchor, mCompletionPrefix.length());
    QString text = completion;
    if(mCompletionIsMnemonic && !text.endsWith(' '))
        text += ' ';
    cursor.insertText(text);
    ui->plainTextEdit->setTextCursor(cursor);
    mInsertingCompletion = false;
    hideCompleter();
    ui->plainTextEdit->setFocus();
}

void AssembleDialog::insertCompletionSlot(const QString & completion)
{
    insertCompletion(completion);
}

void AssembleDialog::completionHighlightedSlot(const QString & completion)
{
    if(completion.isEmpty())
    {
        ui->labelHint->setStyleSheet(QString());
        updateHintLabel();
        return;
    }
    char brief[MAX_STRING_SIZE] = "";
    DbgFunctions()->GetMnemonicBrief(completion.toUtf8().constData(), MAX_STRING_SIZE, brief);
    if(brief[0])
        ui->labelHint->setText(QStringLiteral("%1 - %2").arg(completion, QString::fromUtf8(brief)));
    else
        ui->labelHint->setText(completion);
    ui->labelHint->setStyleSheet(QStringLiteral("color:#2266aa;"));
}

QString AssembleDialog::currentCompletion() const
{
    if(!mCompleter)
        return QString();
    QString completion = mCompleter->currentCompletion();
    const QModelIndex index = mCompleter->popup()->currentIndex();
    if(index.isValid())
        completion = index.data().toString();
    if(completion.isEmpty() && mCompleter->completionCount() > 0)
        completion = mCompleter->completionModel()->index(0, 0).data().toString();
    return completion;
}

void AssembleDialog::insertNewLine()
{
    hideCompleter();
    // insertPlainText() replaces the selection just like a normal Enter does.
    ui->plainTextEdit->insertPlainText(QStringLiteral("\n"));
    ui->plainTextEdit->setFocus();
}

bool AssembleDialog::eventFilter(QObject* watched, QEvent* event)
{
    if(mCompleter && mCompleter->popup() && watched == mCompleter->popup() && event->type() == QEvent::KeyPress)
    {
        QKeyEvent* keyEvent = static_cast<QKeyEvent*>(event);
        switch(keyEvent->key())
        {
        case Qt::Key_Return:
        case Qt::Key_Enter:
        {
            if(keyEvent->modifiers() & Qt::ControlModifier)
            {
                hideCompleter();
                if(ui->pushButtonOk->isEnabled())
                    accept();
                return true;
            }
            const QString completion = currentCompletion();
            const bool addsText = !completion.isEmpty()
                                  && completion.compare(mCompletionPrefix, Qt::CaseInsensitive) != 0;
            if(addsText)
                insertCompletion(completion);
            else
                insertNewLine(); // Enter in the editor always starts a new line
            return true;
        }
        case Qt::Key_Tab:
        {
            const QString completion = currentCompletion();
            if(!completion.isEmpty())
                insertCompletion(completion);
            else
                hideCompleter();
            return true;
        }
        case Qt::Key_Escape:
            hideCompleter();
            return true;
        default:
            // Let QCompleter/QListView handle navigation and let typed text
            // reach the editor.
            return false;
        }
    }

    if(watched == ui->plainTextEdit && event->type() == QEvent::KeyPress)
    {
        QKeyEvent* keyEvent = static_cast<QKeyEvent*>(event);
        if(isCompletionVisible())
        {
            switch(keyEvent->key())
            {
            case Qt::Key_Return:
            case Qt::Key_Enter:
            {
                if(keyEvent->modifiers() & Qt::ControlModifier)
                {
                    hideCompleter();
                    if(ui->pushButtonOk->isEnabled())
                        accept();
                    return true;
                }
                const QString completion = currentCompletion();
                const bool addsText = !completion.isEmpty()
                                      && completion.compare(mCompletionPrefix, Qt::CaseInsensitive) != 0;
                if(addsText)
                    insertCompletion(completion);
                else
                    insertNewLine();
                return true;
            }
            case Qt::Key_Tab:
            {
                const QString completion = currentCompletion();
                if(!completion.isEmpty())
                    insertCompletion(completion);
                else
                    hideCompleter();
                return true;
            }
            case Qt::Key_Escape:
                hideCompleter();
                return true;
            case Qt::Key_Up:
            case Qt::Key_Down:
            case Qt::Key_PageUp:
            case Qt::Key_PageDown:
                QApplication::sendEvent(mCompleter->popup(), event);
                return true;
            default:
                break;
            }
        }
        else
        {
            // Down at the end of the last line creates the next line, so the
            // cursor can be moved "one line below" without knowing about Enter.
            if(keyEvent->key() == Qt::Key_Down
                    && !(keyEvent->modifiers() & (Qt::ControlModifier | Qt::ShiftModifier | Qt::AltModifier)))
            {
                const QTextCursor cursor = ui->plainTextEdit->textCursor();
                if(!cursor.hasSelection()
                        && cursor.position() == ui->plainTextEdit->toPlainText().size()
                        && !cursor.block().text().trimmed().isEmpty())
                {
                    insertNewLine();
                    return true;
                }
            }
            if(keyEvent->key() == Qt::Key_Left || keyEvent->key() == Qt::Key_Right
                    || keyEvent->key() == Qt::Key_Up || keyEvent->key() == Qt::Key_Down
                    || keyEvent->key() == Qt::Key_Home || keyEvent->key() == Qt::Key_End
                    || keyEvent->key() == Qt::Key_PageUp || keyEvent->key() == Qt::Key_PageDown)
            {
                hideCompleter();
            }
        }

        if(keyEvent->key() == Qt::Key_Space && (keyEvent->modifiers() & Qt::ControlModifier))
        {
            showCompleter(true);
            return true;
        }
        if(keyEvent->key() == Qt::Key_Return || keyEvent->key() == Qt::Key_Enter)
        {
            if(keyEvent->modifiers() & Qt::ControlModifier)
            {
                if(ui->pushButtonOk->isEnabled())
                    accept();
                return true;
            }
            // Plain Enter (and Shift+Enter) behaves like a normal multi-line
            // editor: insert a new line instead of applying the dialog.
            return false;
        }
    }
    else if(watched == ui->plainTextEdit->viewport() && event->type() == QEvent::ToolTip)
    {
        QHelpEvent* helpEvent = static_cast<QHelpEvent*>(event);
        const QTextCursor cursor = ui->plainTextEdit->cursorForPosition(helpEvent->pos());
        const int line = cursor.blockNumber();
        if(line >= 0 && line < mLineErrors.size())
        {
            QString message = mLineErrors.at(line);
            const QString suggestion = mLineSuggestions.value(line);
            if(message.isEmpty())
                message = suggestion;
            if(!message.isEmpty())
            {
                if(!suggestion.isEmpty() && suggestion != message)
                    message += tr("\nFix: %1").arg(suggestion);
                QToolTip::showText(helpEvent->globalPos(), message, ui->plainTextEdit);
                return true;
            }
        }
        QToolTip::hideText();
        return true;
    }
    return QDialog::eventFilter(watched, event);
}

void AssembleDialog::updateHintLabel()
{
    const int count = instructionLineCount();
    QString text = tr("Enter = new line | Ctrl+Enter = assemble | Ctrl+Space = suggestions");
    if(count > 1)
        text = tr("%1 instructions: ").arg(count) + text;
    ui->labelHint->setText(text);
    ui->labelHint->setStyleSheet(QString());
}

void AssembleDialog::updateLineIssues()
{
    QList<QTextEdit::ExtraSelection> selections;
    QTextDocument* document = ui->plainTextEdit->document();
    for(int i = 0; i < mLineErrors.size(); ++i)
    {
        const bool hasError = !mLineErrors.at(i).isEmpty();
        const bool hasSuggestion = !mLineSuggestions.value(i).isEmpty();
        if(!hasError && !hasSuggestion)
            continue;
        const QTextBlock block = document->findBlockByNumber(i);
        if(!block.isValid())
            continue;
        QTextCursor cursor(block);
        cursor.select(QTextCursor::LineUnderCursor);
        QTextEdit::ExtraSelection selection;
        selection.cursor = cursor;
        selection.format.setBackground(hasError ? QColor(255, 80, 80, 50) : QColor(255, 220, 120, 90));
        if(hasSuggestion)
        {
            selection.format.setUnderlineStyle(QTextCharFormat::WaveUnderline);
            selection.format.setUnderlineColor(QColor(200, 120, 0));
        }
        selections.append(selection);
    }
    ui->plainTextEdit->setExtraSelections(selections);
}

void AssembleDialog::applySuggestionSlot()
{
    QStringList lines = ui->plainTextEdit->toPlainText().split('\n');
    if(mSuggestionLineCount != lines.size())
        return; // validation results are for a different text
    int firstFixed = -1;
    bool changed = false;
    for(int i = 0; i < lines.size() && i < mLineSuggestions.size(); ++i)
    {
        if(!mLineSuggestions.at(i).isEmpty())
        {
            lines[i] = mLineSuggestions.at(i);
            if(firstFixed < 0)
                firstFixed = i;
            changed = true;
        }
    }
    if(!changed)
        return;

    mSettingText = true;
    ui->plainTextEdit->setPlainText(lines.join('\n'));
    QTextCursor cursor = ui->plainTextEdit->textCursor();
    cursor.movePosition(QTextCursor::Start);
    for(int i = 0; i < firstFixed; ++i)
        cursor.movePosition(QTextCursor::Down);
    cursor.movePosition(QTextCursor::EndOfLine);
    ui->plainTextEdit->setTextCursor(cursor);
    ui->plainTextEdit->setFocus();
    mSettingText = false;
    hideCompleter();
    textChangedSlot(ui->plainTextEdit->toPlainText());
    updateHintLabel();
    ui->pushButtonFix->setVisible(false);
}

// ============================================================================
// UI slots
// ============================================================================

void AssembleDialog::onContentsChange(int position, int charsRemoved, int charsAdded)
{
    Q_UNUSED(position);
    mLastCharsAdded = charsAdded;
    mLastCharsRemoved = charsRemoved;
}

void AssembleDialog::on_plainTextEdit_textChanged()
{
    if(mSettingText)
        return;
    editText = ui->plainTextEdit->toPlainText();
    textChangedSlot(editText);
    // Only react to typing/backspace (including typing over a selection).
    // Pasting a block must not open the suggestion popup over the code the
    // user wants to apply.
    const bool smallEdit = mLastCharsAdded <= 1
                           && (mLastCharsRemoved <= 1 || mLastCharsAdded == 1);
    if(!mInsertingCompletion && smallEdit)
        showCompleter(false);
    else
        hideCompleter();
    updateHintLabel();
}

void AssembleDialog::on_checkBoxKeepSize_toggled(bool checked)
{
    bKeepSizeChecked = checked;
    if(mValidateThread)
        mValidateThread->additionalStateChanged();
}

void AssembleDialog::on_checkBoxFillWithNops_toggled(bool checked)
{
    bFillWithNopsChecked = checked;
}

void AssembleDialog::on_radioXasm_clicked()
{
    BridgeSettingSetUint("Engine", "Assembler", 3);
    DbgSettingsUpdated();
    validateInstruction(ui->plainTextEdit->toPlainText());
}

void AssembleDialog::on_radioXEDParse_clicked()
{
    BridgeSettingSetUint("Engine", "Assembler", 0);
    DbgSettingsUpdated();
    validateInstruction(ui->plainTextEdit->toPlainText());
}

void AssembleDialog::on_radioAsmjit_clicked()
{
    BridgeSettingSetUint("Engine", "Assembler", 2);
    DbgSettingsUpdated();
    validateInstruction(ui->plainTextEdit->toPlainText());
}
