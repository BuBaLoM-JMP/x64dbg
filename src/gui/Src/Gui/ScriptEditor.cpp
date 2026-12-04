#include "ScriptEditor.h"

#include <QCompleter>
#include <QAbstractItemModel>
#include <QAbstractItemView>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QDir>
#include <QPair>
#include <QPainter>
#include <QScrollBar>
#include <QKeyEvent>
#include <QPaintEvent>
#include <QResizeEvent>
#include <QColor>
#include <QFont>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSet>
#include <QSyntaxHighlighter>
#include <QTextBlock>
#include <QTextCharFormat>
#include <QTextCodec>
#include <QTextCursor>
#include <QTextDocument>
#include <QStringList>
#include <QVector>
#include <QVBoxLayout>
#include <QWidget>

#include "Bridge.h"

namespace
{
    // Characters above which syntax highlighting is skipped to keep the editor
    // responsive on multi-megabyte scripts.
    constexpr int kMaxHighlightCharacters = 1024 * 1024;

    // Keep this list in sync with src/dbg/script_commands.txt: it drives both
    // syntax highlighting and the completion popup.
    const QStringList & scriptCommandList()
    {
        static const QStringList commands = QStringLiteral(
                                                "add alloc and asm asmtxt atoi bc bd bp bpcnd bpd bpgoto bphwc bphws bpl bplcnd bpmc bprm bpwm bpx buf call cmt cmp cob coe cret dbh dbs dec div dm dma dpe else end ende eob eoe erun esti esto eval exec fill find findcalls findcmd findmem findop free gapi gbpr gci gcmt gma gmemi gmi gn goto go gpa gpi gref gro help ifa ifae ifb ifbe ifeq ifneq ifnz ifz inc init ito lbl lc lclr len lm log logbuf loop mem memcpy mov msg msgyn mul neg nop not opcode opendump opentrace or pause pop preop push readstr ref refresh repl ret rev rol ror rtr rtu run scmp scmpi setoption set shl shr sti sto str sub tc test testassert ti ticnd tick to tocnd var varlist wrt wrta xchg xor")
                                                .split(QLatin1Char(' '), Qt::SkipEmptyParts);
        return commands;
    }

    const QSet<QString> & scriptCommandSet()
    {
        static QSet<QString> commands;
        if(commands.isEmpty())
            for(const QString & command : scriptCommandList())
                commands.insert(command);
        return commands;
    }

    enum class FileEncoding
    {
        Utf8,
        Utf8Bom,
        Utf16LE,
        Utf16BE,
        Ansi,
    };

    QString decodeFile(const QByteArray & raw, FileEncoding & encoding)
    {
        if(raw.startsWith(QByteArray("\xEF\xBB\xBF", 3)))
        {
            encoding = FileEncoding::Utf8Bom;
            return QString::fromUtf8(raw.constData() + 3, raw.size() - 3);
        }
        if(raw.startsWith(QByteArray("\xFF\xFE", 2)))
        {
            encoding = FileEncoding::Utf16LE;
            return QString::fromUtf16(reinterpret_cast<const ushort*>(raw.constData() + 2), (raw.size() - 2) / 2);
        }
        if(raw.startsWith(QByteArray("\xFE\xFF", 2)))
        {
            encoding = FileEncoding::Utf16BE;
            return QTextCodec::codecForName("UTF-16BE")->toUnicode(raw.mid(2));
        }
        // No BOM: prefer UTF-8, but keep legacy (ANSI) scripts readable and
        // byte-identical when they are saved again.
        QTextCodec::ConverterState state;
        auto utf8 = QTextCodec::codecForName("UTF-8");
        QString text = utf8->toUnicode(raw.constData(), raw.size(), &state);
        if(state.invalidChars == 0)
        {
            encoding = FileEncoding::Utf8;
            return text;
        }
        encoding = FileEncoding::Ansi;
        return QTextCodec::codecForLocale()->toUnicode(raw);
    }

    QByteArray encodeFile(const QString & text, FileEncoding encoding)
    {
        switch(encoding)
        {
        case FileEncoding::Utf8Bom:
            return QByteArray("\xEF\xBB\xBF", 3) + text.toUtf8();
        case FileEncoding::Utf16LE:
            return QByteArray("\xFF\xFE", 2) + QTextCodec::codecForName("UTF-16LE")->fromUnicode(text);
        case FileEncoding::Utf16BE:
            return QByteArray("\xFE\xFF", 2) + QTextCodec::codecForName("UTF-16BE")->fromUnicode(text);
        case FileEncoding::Ansi:
            return QTextCodec::codecForLocale()->fromUnicode(text);
        case FileEncoding::Utf8:
        default:
            return text.toUtf8();
        }
    }

    class LineNumberArea : public QWidget
    {
    public:
        explicit LineNumberArea(class ScriptPlainTextEdit* editor);
        QSize sizeHint() const override;
    protected:
        void paintEvent(QPaintEvent* event) override;
    private:
        ScriptPlainTextEdit* mEditor;
    };

    class ScriptPlainTextEdit : public QPlainTextEdit
    {
    public:
        explicit ScriptPlainTextEdit(QWidget* parent = nullptr);
        int lineNumberAreaWidth() const;
        void lineNumberAreaPaintEvent(QPaintEvent* event);
        void keyPressEvent(QKeyEvent* event) override;
    protected:
        void resizeEvent(QResizeEvent* event) override;
        bool eventFilter(QObject* watched, QEvent* event) override;
    private:
        bool handleCompleterKey(QKeyEvent* event);
        void insertCurrentCompletion();
        void updateCompleterPopup(bool forcePopup);
        LineNumberArea* mLineNumberArea;
        QCompleter* mCompleter;
        // Row chosen with Up/Down in the completion popup; -1 means "not chosen
        // yet" (the first row is the implicit selection).
        int mCompletionRow = -1;
        QString mLastCompletionPrefix;
        friend class LineNumberArea;
    };

    class ScriptHighlighter : public QSyntaxHighlighter
    {
    public:
        explicit ScriptHighlighter(QTextDocument* document) : QSyntaxHighlighter(document)
        {
            commandFormat.setForeground(QColor(86, 156, 214));
            commandFormat.setFontWeight(QFont::Bold);
            labelFormat.setForeground(QColor(78, 201, 176));
            stringFormat.setForeground(QColor(206, 145, 120));
            commentFormat.setForeground(QColor(106, 153, 85));
            numberFormat.setForeground(QColor(181, 206, 168));
            variableFormat.setForeground(QColor(156, 220, 254));
        }
    protected:
        void highlightBlock(const QString & text) override
        {
            const int len = text.size();
            if(len == 0)
                return;
            // Do not spend time coloring huge documents (5 MB scripts are not
            // meant for reading every line anyway); keep the UI responsive.
            const int characterCount = document()->characterCount();
            if(characterCount > kMaxHighlightCharacters)
                return;

            // One pass over the line: find quoted strings and the "//" comment.
            // A "//" inside a quoted string is not a comment, and vice versa.
            QVector<QPair<int, int>> protectedRanges;
            int i = 0;
            int commentStart = -1;
            while(i < len)
            {
                const QChar ch = text.at(i);
                if(ch == QLatin1Char('"'))
                {
                    const int start = i++;
                    while(i < len)
                    {
                        if(text.at(i) == QLatin1Char('\\') && i + 1 < len)
                        {
                            i += 2;
                            continue;
                        }
                        if(text.at(i) == QLatin1Char('"'))
                        {
                            i++;
                            break;
                        }
                        i++;
                    }
                    protectedRanges.append(qMakePair(start, i - start));
                    setFormat(start, i - start, stringFormat);
                    continue;
                }
                if(ch == QLatin1Char('/') && i + 1 < len && text.at(i + 1) == QLatin1Char('/'))
                {
                    commentStart = i;
                    protectedRanges.append(qMakePair(commentStart, len - commentStart));
                    setFormat(commentStart, len - commentStart, commentFormat);
                    break;
                }
                i++;
            }

            const auto isProtected = [&protectedRanges](int start, int length)
            {
                for(const auto & range : protectedRanges)
                    if(start < range.first + range.second && range.first < start + length)
                        return true;
                return false;
            };

            int first = 0;
            while(first < len && (text.at(first) == QLatin1Char(' ') || text.at(first) == QLatin1Char('\t')))
                first++;
            if(first < len && !isProtected(first, 1))
            {
                if(text.at(first) == QLatin1Char(';')) //line comment
                {
                    setFormat(first, len - first, commentFormat);
                    protectedRanges.append(qMakePair(first, len - first));
                }
                else
                {
                    // Trailing "// ..." does not prevent a label from being a label.
                    const int codeLen = commentStart >= 0 ? commentStart : len;
                    const QString code = text.left(codeLen);
                    if(code.trimmed().endsWith(QLatin1Char(':'))) //label
                    {
                        const int labelEnd = code.lastIndexOf(QLatin1Char(':'));
                        setFormat(first, labelEnd - first + 1, labelFormat);
                        protectedRanges.append(qMakePair(first, labelEnd - first + 1));
                    }
                    else //command
                    {
                        int end = first;
                        while(end < codeLen && !text.at(end).isSpace())
                            end++;
                        if(!isProtected(first, end - first) && end > first)
                        {
                            const QString command = text.mid(first, end - first).toLower();
                            if(scriptCommandSet().contains(command))
                            {
                                setFormat(first, end - first, commandFormat);
                                protectedRanges.append(qMakePair(first, end - first));
                            }
                        }
                    }
                }
            }

            // Numbers and $variables outside of strings/comments.
            static const QRegularExpression tokenRe(QStringLiteral("(\\$[A-Za-z_][A-Za-z0-9_]*)|(\\b[0-9][0-9A-Fa-fxX]*\\b)"));
            auto matches = tokenRe.globalMatch(text);
            while(matches.hasNext())
            {
                const auto match = matches.next();
                if(isProtected(match.capturedStart(), match.capturedLength()))
                    continue;
                setFormat(match.capturedStart(), match.capturedLength(), match.captured(1).isEmpty() ? numberFormat : variableFormat);
            }
        }
    private:
        QTextCharFormat commandFormat;
        QTextCharFormat labelFormat;
        QTextCharFormat stringFormat;
        QTextCharFormat commentFormat;
        QTextCharFormat numberFormat;
        QTextCharFormat variableFormat;
    };

    LineNumberArea::LineNumberArea(ScriptPlainTextEdit* editor) : QWidget(editor), mEditor(editor) {}

    QSize LineNumberArea::sizeHint() const
    {
        return QSize(mEditor->lineNumberAreaWidth(), 0);
    }

    void LineNumberArea::paintEvent(QPaintEvent* event)
    {
        mEditor->lineNumberAreaPaintEvent(event);
    }

    ScriptPlainTextEdit::ScriptPlainTextEdit(QWidget* parent)
        : QPlainTextEdit(parent), mLineNumberArea(new LineNumberArea(this)), mCompleter(nullptr)
    {
        setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        setTabStopDistance(fontMetrics().horizontalAdvance(QLatin1Char(' ')) * 4);
        setLineWrapMode(QPlainTextEdit::NoWrap);
        new ScriptHighlighter(document());
        connect(this, &QPlainTextEdit::blockCountChanged, this, [this](int)
        {
            setViewportMargins(lineNumberAreaWidth(), 0, 0, 0);
        });
        connect(this, &QPlainTextEdit::updateRequest, this, [this](const QRect & rect, int dy)
        {
            if(dy)
                mLineNumberArea->scroll(0, dy);
            else
                mLineNumberArea->update(0, rect.y(), mLineNumberArea->width(), rect.height());
            if(rect.contains(viewport()->rect()))
                setViewportMargins(lineNumberAreaWidth(), 0, 0, 0);
        });
        setViewportMargins(lineNumberAreaWidth(), 0, 0, 0);

        mCompleter = new QCompleter(scriptCommandList(), this);
        mCompleter->setCaseSensitivity(Qt::CaseInsensitive);
        mCompleter->setCompletionMode(QCompleter::PopupCompletion);
        mCompleter->setWidget(this);
        // The popup can get the key events depending on how the window manager
        // routes them, so handle navigation/accepting in both places.
        mCompleter->popup()->installEventFilter(this);
        connect(mCompleter, static_cast<void(QCompleter::*)(const QString &)>(&QCompleter::activated), this, [this](const QString & completion)
        {
            mCompleter->popup()->hide();
            mCompletionRow = -1;
            mLastCompletionPrefix.clear();
            QTextCursor cursor = textCursor();
            cursor.select(QTextCursor::WordUnderCursor);
            cursor.insertText(completion);
        });
    }

    int ScriptPlainTextEdit::lineNumberAreaWidth() const
    {
        int digits = 1;
        int maximum = qMax(1, blockCount());
        while(maximum >= 10)
        {
            maximum /= 10;
            ++digits;
        }
        return 8 + fontMetrics().horizontalAdvance(QLatin1Char('9')) * digits;
    }

    void ScriptPlainTextEdit::lineNumberAreaPaintEvent(QPaintEvent* event)
    {
        QPainter painter(mLineNumberArea);
        painter.fillRect(event->rect(), palette().alternateBase());
        QTextBlock block = firstVisibleBlock();
        int blockNumber = block.blockNumber();
        int top = qRound(blockBoundingGeometry(block).translated(contentOffset()).top());
        int bottom = top + qRound(blockBoundingRect(block).height());
        while(block.isValid() && top <= event->rect().bottom())
        {
            if(block.isVisible() && bottom >= event->rect().top())
            {
                painter.setPen(palette().text().color());
                painter.drawText(0, top, mLineNumberArea->width() - 4, fontMetrics().height(), Qt::AlignRight, QString::number(blockNumber + 1));
            }
            block = block.next();
            top = bottom;
            bottom = top + qRound(blockBoundingRect(block).height());
            ++blockNumber;
        }
    }

    void ScriptPlainTextEdit::resizeEvent(QResizeEvent* event)
    {
        QPlainTextEdit::resizeEvent(event);
        const QRect contents = contentsRect();
        mLineNumberArea->setGeometry(QRect(contents.left(), contents.top(), lineNumberAreaWidth(), contents.height()));
    }

    void ScriptPlainTextEdit::keyPressEvent(QKeyEvent* event)
    {
        // QCompleter only handles keys for the popup widget, so navigation and
        // accepting completions has to be forwarded from the editor explicitly.
        if(mCompleter && mCompleter->popup()->isVisible() && handleCompleterKey(event))
            return;
        if(event->key() == Qt::Key_Space && (event->modifiers() & Qt::ControlModifier))
        {
            updateCompleterPopup(true);
            if(!mCompleter->popup()->isVisible())
                mCompleter->complete(cursorRect());
            return;
        }
        QPlainTextEdit::keyPressEvent(event);
        updateCompleterPopup(false);
    }

    bool ScriptPlainTextEdit::eventFilter(QObject* watched, QEvent* event)
    {
        if(mCompleter && watched == mCompleter->popup() && event->type() == QEvent::KeyPress)
            if(handleCompleterKey(static_cast<QKeyEvent*>(event)))
                return true;
        return QPlainTextEdit::eventFilter(watched, event);
    }

    bool ScriptPlainTextEdit::handleCompleterKey(QKeyEvent* event)
    {
        auto popup = mCompleter->popup();
        const int rows = popup->model() ? popup->model()->rowCount() : 0;
        switch(event->key())
        {
        case Qt::Key_Down:
        case Qt::Key_Up:
        {
            if(rows <= 0)
                return false;
            const bool down = event->key() == Qt::Key_Down;
            const int base = mCompletionRow < 0 ? 0 : mCompletionRow;
            int row = base + (down ? 1 : -1);
            if(row < 0)
                row = rows - 1;
            else if(row >= rows)
                row = 0;
            mCompletionRow = row;
            popup->setCurrentIndex(popup->model()->index(row, mCompleter->completionColumn()));
            return true;
        }
        case Qt::Key_PageDown:
        case Qt::Key_PageUp:
            return false;
        case Qt::Key_Enter:
        case Qt::Key_Return:
        case Qt::Key_Tab:
            if(event->key() == Qt::Key_Tab && (event->modifiers() & Qt::ShiftModifier))
                break;
            insertCurrentCompletion();
            return true;
        case Qt::Key_Backtab:
        {
            if(rows <= 0)
                return false;
            const int base = mCompletionRow < 0 ? 0 : mCompletionRow;
            int row = base - 1;
            if(row < 0)
                row = rows - 1;
            mCompletionRow = row;
            popup->setCurrentIndex(popup->model()->index(row, mCompleter->completionColumn()));
            return true;
        }
        case Qt::Key_Escape:
            popup->hide();
            return true;
        default:
            break;
        }
        return false;
    }

    void ScriptPlainTextEdit::insertCurrentCompletion()
    {
        auto popup = mCompleter->popup();
        QModelIndex index;
        if(popup->model() && popup->model()->rowCount() > 0)
        {
            const int row = mCompletionRow < 0 ? 0 : qBound(0, mCompletionRow, popup->model()->rowCount() - 1);
            index = popup->model()->index(row, mCompleter->completionColumn());
        }
        const QString completion = index.isValid() ? index.data().toString() : mCompleter->currentCompletion();
        popup->hide();
        mCompletionRow = -1;
        mLastCompletionPrefix.clear();
        if(completion.isEmpty())
            return;
        QTextCursor cursor = textCursor();
        cursor.select(QTextCursor::WordUnderCursor);
        cursor.insertText(completion);
    }

    void ScriptPlainTextEdit::updateCompleterPopup(bool forcePopup)
    {
        if(!mCompleter)
            return;
        const QTextCursor cursor = textCursor();
        const QString block = cursor.block().text();
        const int pos = cursor.positionInBlock();
        int wordStart = pos;
        while(wordStart > 0 && !block.at(wordStart - 1).isSpace())
            wordStart--;
        // Only complete the command word: nothing but blanks may precede it,
        // so arguments are never replaced by a command name.
        if(!block.left(wordStart).trimmed().isEmpty())
        {
            mCompleter->popup()->hide();
            return;
        }
        const QString word = block.mid(wordStart, pos - wordStart);
        if(word.isEmpty() && !forcePopup)
        {
            mCompleter->popup()->hide();
            return;
        }
        if(word.size() < 2 && !forcePopup)
        {
            mCompleter->popup()->hide();
            return;
        }
        mCompleter->setCompletionPrefix(word);
        if(word != mLastCompletionPrefix)
        {
            mLastCompletionPrefix = word;
            mCompletionRow = -1;
        }
        if(mCompleter->completionCount() == 0)
        {
            mCompleter->popup()->hide();
            return;
        }
        QRect rect = cursorRect();
        rect.setWidth(rect.width() + mCompleter->popup()->sizeHintForColumn(0) + mCompleter->popup()->verticalScrollBar()->sizeHint().width());
        mCompleter->complete(rect);
    }
}

class ScriptEditorPrivate
{
public:
    explicit ScriptEditorPrivate(ScriptEditor* q) : q(q) {}

    void updateWindowTitle()
    {
        // The tab label is fixed when the tab is created, so the document name
        // is shown in the toolbar label instead.
        const QString name = filePath.isEmpty() ? ScriptEditor::tr("Untitled") : QFileInfo(filePath).fileName();
        if(documentLabel)
            documentLabel->setText(name + (editor->document()->isModified() ? QStringLiteral(" *") : QString()));
        q->setWindowTitle(ScriptEditor::tr("Script Editor"));
    }

    bool writeFile(const QString & path)
    {
        QFile file(path);
        if(!file.open(QIODevice::WriteOnly))
        {
            QMessageBox::critical(q, ScriptEditor::tr("Save script"), ScriptEditor::tr("Could not save '%1': %2").arg(path, file.errorString()));
            return false;
        }
        const QString text = editor->toPlainText();
        // Script files are Windows files: new documents and CRLF sources keep
        // CRLF, while a file that was opened with LF stays LF.
        QByteArray data;
        if(crlf && !text.isEmpty())
        {
            QString windowsText = text;
            windowsText.replace(QLatin1Char('\n'), QStringLiteral("\r\n"));
            data = encodeFile(windowsText, encoding);
        }
        else
            data = encodeFile(text, encoding);
        if(file.write(data) != data.size() || !file.flush())
        {
            QMessageBox::critical(q, ScriptEditor::tr("Save script"), ScriptEditor::tr("An error occurred while writing '%1'.").arg(path));
            return false;
        }
        file.close();
        filePath = QFileInfo(path).absoluteFilePath();
        editor->document()->setModified(false);
        updateWindowTitle();
        return true;
    }

    bool readFile(const QString & path)
    {
        QFile file(path);
        if(!file.open(QIODevice::ReadOnly))
        {
            QMessageBox::critical(q, ScriptEditor::tr("Open script"), ScriptEditor::tr("Could not open '%1': %2").arg(path, file.errorString()));
            return false;
        }
        const QByteArray raw = file.readAll();
        file.close();
        crlf = raw.contains(QByteArrayLiteral("\r\n")) || !raw.contains('\n');
        const QString text = decodeFile(raw, encoding);
        // Loading a multi-megabyte script must not freeze the GUI in the
        // per-block bookkeeping (gutter width, undo stack, highlighting).
        const bool largeFile = text.size() > 2 * 1024 * 1024;
        {
            const QSignalBlocker blocker(editor);
            editor->setUpdatesEnabled(false);
            if(largeFile)
                editor->setUndoRedoEnabled(false);
            editor->setPlainText(text);
            if(largeFile)
                editor->setUndoRedoEnabled(true);
            editor->setUpdatesEnabled(true);
        }
        filePath = QFileInfo(path).absoluteFilePath();
        editor->document()->setModified(false);
        updateWindowTitle();
        return true;
    }

    bool maybeSave()
    {
        if(!editor->document()->isModified())
            return true;
        const auto answer = QMessageBox::warning(q, ScriptEditor::tr("Unsaved script"), ScriptEditor::tr("Save changes before continuing?"), QMessageBox::Save | QMessageBox::Discard | QMessageBox::Cancel, QMessageBox::Save);
        if(answer == QMessageBox::Save)
            return saveFile();
        return answer == QMessageBox::Discard;
    }

    QString defaultDirectory() const
    {
        return filePath.isEmpty() ? QDir::homePath() : QFileInfo(filePath).absolutePath();
    }

    bool saveFile()
    {
        if(filePath.isEmpty())
            return saveFileAs();
        return writeFile(filePath);
    }

    bool saveFileAs()
    {
        QString path = QFileDialog::getSaveFileName(q, ScriptEditor::tr("Save script"), filePath.isEmpty() ? defaultDirectory() : filePath, ScriptEditor::tr("Script files (*.txt *.ud);;All files (*.*)"));
        if(path.isEmpty())
            return false;
        if(QFileInfo(path).suffix().isEmpty())
            path += QStringLiteral(".txt");
        return writeFile(path);
    }

    void newFile()
    {
        if(!maybeSave())
            return;
        editor->clear();
        filePath.clear();
        encoding = FileEncoding::Utf8;
        crlf = true;
        editor->document()->setModified(false);
        updateWindowTitle();
    }

    void openFile()
    {
        if(!maybeSave())
            return;
        const QString path = QFileDialog::getOpenFileName(q, ScriptEditor::tr("Open script"), defaultDirectory(), ScriptEditor::tr("Script files (*.txt *.ud);;All files (*.*)"));
        if(!path.isEmpty())
            readFile(path);
    }

    void runScript()
    {
        if(filePath.isEmpty() || editor->document()->isModified())
        {
            if(!saveFile())
                return;
        }
        if(filePath.isEmpty())
            return;
        const QByteArray path = QDir::toNativeSeparators(filePath).toUtf8();
        DbgScriptUnload();
        DbgScriptLoad(path.constData());
        DbgScriptRun(0);
    }

    ScriptEditor* q;
    ScriptPlainTextEdit* editor = nullptr;
    QLabel* documentLabel = nullptr;
    QString filePath;
    FileEncoding encoding = FileEncoding::Utf8;
    // Line ending style of the document on disk (true = CRLF).
    bool crlf = true;
};

ScriptEditor::ScriptEditor(QWidget* parent) : QWidget(parent), d(new ScriptEditorPrivate(this))
{
    d->editor = new ScriptPlainTextEdit(this);
    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(0, 0, 0, 0);
    auto* controls = new QHBoxLayout();
    auto addButton = [this, controls](const QString & text, const char* slot)
    {
        auto* button = new QPushButton(text, this);
        controls->addWidget(button);
        connect(button, SIGNAL(clicked()), this, slot);
    };
    addButton(tr("New"), SLOT(newFile()));
    addButton(tr("Open..."), SLOT(openFile()));
    addButton(tr("Save"), SLOT(saveFile()));
    addButton(tr("Save As..."), SLOT(saveFileAs()));
    addButton(tr("Run"), SLOT(runScript()));
    controls->addStretch();
    d->documentLabel = new QLabel(this);
    d->documentLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    controls->addWidget(d->documentLabel);
    layout->addLayout(controls);
    layout->addWidget(d->editor, 1);
    connect(d->editor->document(), &QTextDocument::modificationChanged, this, [this](bool)
    {
        d->updateWindowTitle();
    });
    d->updateWindowTitle();
}

ScriptEditor::~ScriptEditor()
{
    delete d;
}

void ScriptEditor::newFile()
{
    d->newFile();
}

void ScriptEditor::openFile()
{
    d->openFile();
}

void ScriptEditor::saveFile()
{
    d->saveFile();
}

void ScriptEditor::saveFileAs()
{
    d->saveFileAs();
}

void ScriptEditor::runScript()
{
    d->runScript();
}

bool ScriptEditor::requestClose()
{
    return d->maybeSave();
}
