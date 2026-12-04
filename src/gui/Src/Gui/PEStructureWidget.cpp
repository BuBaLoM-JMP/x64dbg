#include "PEStructureWidget.h"

#include "Bridge.h"
#include "Configuration.h"
#include "MemoryRegionManager.h"
#include "MiscUtil.h"
#include "StringUtil.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QFile>
#include <QFileDialog>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QKeyEvent>
#include <QKeySequence>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QShortcut>
#include <QTextStream>
#include <QTimer>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

#include <functional>

namespace
{
//Item data roles (kept on the first column of every tree item).
constexpr int RoleOffset = Qt::UserRole;            //quint32 offset from the image base
constexpr int RoleSize = Qt::UserRole + 1;         //quint32 size in bytes
constexpr int RoleIsField = Qt::UserRole + 2;      //int: 1 for a field, 0 for a structure
constexpr int RoleValue = Qt::UserRole + 3;        //qulonglong raw value
constexpr int RoleAddress = Qt::UserRole + 4;      //qulonglong absolute address
constexpr int RoleDefaultExpanded = Qt::UserRole + 5; //bool: expansion state to restore

QString hexPad(quint64 value, int width)
{
    return QString::number(value, 16).toUpper().rightJustified(width, QChar('0'));
}

QString offsetText(quint32 offset)
{
    return QString("+0x%1").arg(hexPad(offset, 4));
}

QString sizeText(quint32 size)
{
    return QString("0x%1").arg(hexPad(size, 2));
}

QString bytesToText(const QByteArray & bytes)
{
    QStringList parts;
    parts.reserve(bytes.size());
    for(int i = 0; i < bytes.size(); i++)
        parts << hexPad(static_cast<unsigned char>(bytes.at(i)), 2);
    return parts.join(' ');
}

QByteArray valueToBytes(quint64 value, quint32 size)
{
    QByteArray bytes(static_cast<int>(size), '\0');
    for(quint32 i = 0; i < size; i++)
        bytes[static_cast<int>(i)] = static_cast<char>((value >> (i * 8)) & 0xFF);
    return bytes;
}

//Accepts "4D 5A 90 00", "4d5a9000" or "0x4D5A9000" style byte sequences.
bool parseHexBytes(const QString & input, QByteArray & bytes)
{
    QString text;
    for(const QChar character : input)
    {
        if(character.isSpace() || character == ',' || character == '_' || character == '-')
            continue;
        text += character;
    }
    if(text.startsWith("0x", Qt::CaseInsensitive))
        text = text.mid(2);
    if(text.isEmpty() || (text.size() % 2) != 0)
        return false;
    bytes.clear();
    for(int i = 0; i < text.size(); i += 2)
    {
        bool ok = false;
        const int value = text.mid(i, 2).toInt(&ok, 16);
        if(!ok)
            return false;
        bytes.append(static_cast<char>(value));
    }
    return true;
}
}

PEStructureWidget::PEStructureWidget(QWidget* parent)
    : QWidget(parent)
{
    auto mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(2, 2, 2, 2);
    mainLayout->setSpacing(2);

    //Toolbar: image base, parse, follow the dump, refresh, automatic extraction.
    auto toolbar = new QHBoxLayout();
    toolbar->setContentsMargins(0, 0, 0, 0);
    toolbar->setSpacing(4);

    auto addressLabel = new QLabel(tr("Image base:"), this);
    mAddressEdit = new QLineEdit(this);
    mAddressEdit->setPlaceholderText(tr("address or expression"));
    mAddressEdit->setToolTip(tr("Address of the PE header (image base). Accepts hex/decimal and debugger expressions."));
    mAddressEdit->setMinimumWidth(160);

    mParseButton = new QPushButton(tr("Parse"), this);
    mParseButton->setToolTip(tr("Parse the memory at the given address as a PE image"));
    mFromDumpButton = new QPushButton(tr("From dump"), this);
    mFromDumpButton->setToolTip(tr("Parse the address that is currently shown in the dump"));
    mRefreshButton = new QPushButton(tr("Refresh"), this);
    mRefreshButton->setToolTip(tr("Re-read the image (use it after you changed something)"));

    mAutoParseCheckBox = new QCheckBox(tr("Auto-parse selected dump region"), this);
    mAutoParseCheckBox->setChecked(true);
    mAutoParseCheckBox->setToolTip(tr("When a memory region (Alt+Left click in the dump) starts with a PE header, parse it automatically"));
    connect(mAutoParseCheckBox, &QCheckBox::toggled, this, [this](bool checked)
    {
        mAutoParseFromRegion = checked;
    });

    toolbar->addWidget(addressLabel);
    toolbar->addWidget(mAddressEdit, 1);
    toolbar->addWidget(mParseButton);
    toolbar->addWidget(mFromDumpButton);
    toolbar->addWidget(mRefreshButton);
    toolbar->addSpacing(8);
    toolbar->addWidget(mAutoParseCheckBox);
    mainLayout->addLayout(toolbar);

    mSummaryLabel = new QLabel(this);
    mSummaryLabel->setTextFormat(Qt::RichText);
    mSummaryLabel->setWordWrap(true);
    mSummaryLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    mSummaryLabel->setText(tr("Select a region in the dump (Alt+Left click) or enter a PE image base and press Parse."));
    mainLayout->addWidget(mSummaryLabel);

    //Search row: filters the tree by field name / comment (and optionally by value/address).
    auto searchLayout = new QHBoxLayout();
    searchLayout->setContentsMargins(0, 0, 0, 0);
    searchLayout->setSpacing(4);

    auto searchLabel = new QLabel(tr("Find:"), this);
    mFilterEdit = new QLineEdit(this);
    mFilterEdit->setPlaceholderText(tr("field or comment, e.g. EntryPoint, section, timestamp (Ctrl+F)"));
    mFilterEdit->setToolTip(tr("Show only fields whose name or comment contains the text.\n"
                               "Several words are combined with AND. Esc clears the filter."));
    mFilterEdit->setClearButtonEnabled(true);
    mFilterEdit->setMinimumWidth(220);
    mFilterEdit->installEventFilter(this);

    mFilterValuesCheckBox = new QCheckBox(tr("values && addresses"), this);
    mFilterValuesCheckBox->setToolTip(tr("Also search in the Value, Offset, Address and Size columns"));

    mFilterStatusLabel = new QLabel(this);
    mFilterStatusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);

    searchLayout->addWidget(searchLabel);
    searchLayout->addWidget(mFilterEdit, 1);
    searchLayout->addWidget(mFilterValuesCheckBox);
    searchLayout->addWidget(mFilterStatusLabel);
    mainLayout->addLayout(searchLayout);

    mTree = new QTreeWidget(this);
    mTree->setColumnCount(ColCount);
    QStringList headers;
    headers << tr("Field") << tr("Offset") << tr("Address") << tr("Size") << tr("Value") << tr("Comment / meaning");
    mTree->setHeaderLabels(headers);
    mTree->setRootIsDecorated(true);
    mTree->setAlternatingRowColors(true);
    mTree->setUniformRowHeights(true);
    mTree->setSelectionBehavior(QAbstractItemView::SelectRows);
    mTree->setEditTriggers(QAbstractItemView::NoEditTriggers);
    mTree->setContextMenuPolicy(Qt::CustomContextMenu);
    mTree->setExpandsOnDoubleClick(false);
    mTree->header()->setStretchLastSection(true);
    mTree->setColumnWidth(ColField, 220);
    mTree->setColumnWidth(ColOffset, 70);
    mTree->setColumnWidth(ColAddress, 140);
    mTree->setColumnWidth(ColSize, 60);
    mTree->setColumnWidth(ColValue, 160);
    mTree->setWindowTitle(tr("PE structures"));
    mainLayout->addWidget(mTree, 1);

    //Context menu for the tree.
    mFieldMenu = new QMenu(this);
    mEditAction = mFieldMenu->addAction(DIcon("binary_edit"), tr("&Edit value..."), this, SLOT(editFieldSlot()));
    mEditAction->setShortcut(QKeySequence(Qt::Key_F2));
    mEditAction->setShortcutContext(Qt::WidgetShortcut);
    mFollowAction = mFieldMenu->addAction(DIcon("follow_in_dump"), tr("&Follow in dump"), this, SLOT(followFieldSlot()));
    mFieldMenu->addSeparator();
    mCopyValueAction = mFieldMenu->addAction(DIcon("copy"), tr("Copy &value"), this, SLOT(copyValueSlot()));
    mCopyCommentAction = mFieldMenu->addAction(tr("Copy &comment"), this, SLOT(copyCommentSlot()));
    mFieldMenu->addAction(tr("Filter by this &field"), this, SLOT(focusFilterSlot()));
    mFieldMenu->addSeparator();
    mFieldMenu->addAction(tr("Copy PE &report"), this, SLOT(copyReportSlot()));
    mFieldMenu->addAction(tr("&Save PE report..."), this, SLOT(saveReportSlot()));

    connect(mParseButton, &QPushButton::clicked, this, &PEStructureWidget::parseSlot);
    connect(mAddressEdit, &QLineEdit::returnPressed, this, &PEStructureWidget::parseSlot);
    connect(mFromDumpButton, &QPushButton::clicked, this, &PEStructureWidget::fromDumpSlot);
    connect(mRefreshButton, &QPushButton::clicked, this, &PEStructureWidget::refreshSlot);
    connect(mTree, &QTreeWidget::itemDoubleClicked, this, &PEStructureWidget::itemDoubleClickedSlot);
    connect(mTree, &QTreeWidget::customContextMenuRequested, this, &PEStructureWidget::contextMenuSlot);
    connect(mFilterEdit, &QLineEdit::textChanged, this, &PEStructureWidget::filterChangedSlot);
    connect(mFilterValuesCheckBox, &QCheckBox::toggled, this, &PEStructureWidget::filterChangedSlot);

    //Ctrl+F focuses the search field, Escape (handled in eventFilter) clears it.
    auto findShortcut = new QShortcut(QKeySequence::Find, this);
    findShortcut->setContext(Qt::WidgetWithChildrenShortcut);
    connect(findShortcut, &QShortcut::activated, this, &PEStructureWidget::focusFilterSlot);
    auto escapeShortcut = new QShortcut(QKeySequence(Qt::Key_Escape), mTree);
    escapeShortcut->setContext(Qt::WidgetShortcut);
    connect(escapeShortcut, &QShortcut::activated, this, &PEStructureWidget::clearFilterSlot);

    connect(Config(), SIGNAL(colorsUpdated()), this, SLOT(colorsUpdatedSlot()));
    connect(Config(), SIGNAL(fontsUpdated()), this, SLOT(fontsUpdatedSlot()));
    connect(MemoryRegionManager::instance(), SIGNAL(changed()), this, SLOT(regionsChangedSlot()));
    connect(Bridge::getBridge(), SIGNAL(dbgStateChanged(DBGSTATE)), this, SLOT(dbgStateChangedSlot(DBGSTATE)));

    //Do not treat the regions of the previous session as "newly created".
    for(const MemoryRegion & region : MemoryRegionManager::instance()->regions())
        mLastRegionNumber = qMax(mLastRegionNumber, region.number);

    colorsUpdatedSlot();
    fontsUpdatedSlot();
    updateControls();
}

void PEStructureWidget::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    if(mFirstShow)
    {
        mFirstShow = false;
        emit requestDumpAddress();
    }
}

bool PEStructureWidget::eventFilter(QObject* watched, QEvent* event)
{
    //Escape inside the search field clears the filter and returns to the tree.
    if(watched == mFilterEdit && event->type() == QEvent::KeyPress)
    {
        auto* keyEvent = static_cast<QKeyEvent*>(event);
        if(keyEvent->key() == Qt::Key_Escape)
        {
            clearFilterSlot();
            mTree->setFocus();
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void PEStructureWidget::colorsUpdatedSlot()
{
#ifdef X64DBG
    mTextColor = ConfigColor("StructTextColor");
    auto palette = mTree->palette();
    palette.setColor(QPalette::Text, mTextColor);
    palette.setColor(QPalette::HighlightedText, mTextColor);
    mTree->setPalette(palette);
    const auto background = ConfigColor("StructBackgroundColor");
    const auto alternate = ConfigColor("StructAlternateBackgroundColor");
    mTree->setStyleSheet(QString("QTreeWidget { background-color: %1; alternate-background-color: %2; }")
                         .arg(background.name(), alternate.name()));
    mEditedColor = ConfigColor("HexDumpModifiedBytesColor");
#else
    mEditedColor = QColor(0x15, 0x65, 0xC0);
#endif

    //Re-apply the "edited field" highlight after a theme switch.
    for(QTreeWidgetItemIterator it(mTree); *it; ++it)
    {
        auto* item = *it;
        if(item->data(ColField, RoleIsField).toInt() != 1)
            continue;
        const duint address = item->data(ColField, RoleAddress).toULongLong();
        if(mEditedFields.contains(address))
            item->setForeground(ColValue, mEditedColor);
    }
}

void PEStructureWidget::dbgStateChangedSlot(DBGSTATE state)
{
    //Re-read the image when the debuggee pauses again: the headers may have been changed
    //at runtime (e.g. by an unpacker or by the user in the dump).
    if(state == paused && mHasImage && mBase)
        refresh();
}

void PEStructureWidget::fontsUpdatedSlot()
{
    const auto font = ConfigFont("AbstractTableView");
    mTree->setFont(font);
    mTree->header()->setFont(font);
}

bool PEStructureWidget::parseAddressText(const QString & text, duint & value)
{
    const QString trimmed = text.trimmed();
    if(trimmed.isEmpty())
        return false;

    //Let the debugger evaluate the expression first (module names, symbols, hex without 0x...).
    duint parsed = 0;
    if(DbgFunctions()->ValFromString && DbgFunctions()->ValFromString(trimmed.toUtf8().constData(), &parsed))
    {
        value = parsed;
        return true;
    }

    bool ok = false;
    if(trimmed.startsWith("0x", Qt::CaseInsensitive))
        parsed = trimmed.mid(2).toULongLong(&ok, 16);
    else
        parsed = trimmed.toULongLong(&ok, 10);
    if(!ok)
        return false;
    value = parsed;
    return true;
}

bool PEStructureWidget::readMemory(duint address, void* dest, size_t size)
{
    return DbgMemRead(address, dest, static_cast<duint>(size));
}

void PEStructureWidget::parseSlot()
{
    duint address = 0;
    if(!parseAddressText(mAddressEdit->text(), address))
    {
        Bridge::getBridge()->addMsgToStatusBar(tr("PE structures: \"%1\" is not a valid address.").arg(mAddressEdit->text()));
        return;
    }
    parseAt(address);
}

void PEStructureWidget::fromDumpSlot()
{
    emit requestDumpAddress();
}

void PEStructureWidget::refreshSlot()
{
    refresh();
}

void PEStructureWidget::refresh()
{
    if(mBase)
        parseAt(mBase);
    else
        emit requestDumpAddress();
}

bool PEStructureWidget::parseAt(duint address)
{
    if(!address)
    {
        mHasImage = false;
        mBase = 0;
        resetTree();
        mSummaryLabel->setText(tr("Select a region in the dump (Alt+Left click) or enter a PE image base and press Parse."));
        updateControls();
        return false;
    }

    mBase = address;
    if(mAddressEdit->text() != ToPtrString(address))
        mAddressEdit->setText(ToPtrString(address));

    mImage = pe::parse(address, &PEStructureWidget::readMemory);
    mHasImage = true;
    buildTree(mImage);
    updateSummary(mImage);
    updateControls();
    return mImage.accepted;
}

void PEStructureWidget::updateControls()
{
    mRefreshButton->setEnabled(mBase != 0);
}

void PEStructureWidget::resetTree()
{
    mTree->clear();
    mFilterMatches = 0;
    mFilterTotal = 0;
    if(mFilterStatusLabel)
        mFilterStatusLabel->clear();
}

void PEStructureWidget::updateSummary(const pe::Image & image)
{
    if(!image.accepted)
    {
        mSummaryLabel->setText(tr("<b>%1</b> - not a PE header: <span style=\"color:#c0392b\">%2</span>")
                               .arg(ToPtrString(image.base), QString::fromStdString(image.error)));
        return;
    }

    char moduleName[MAX_MODULE_SIZE] = "";
    QString moduleText = tr("not inside a loaded module");
    duint moduleBase = 0;
    if(DbgFunctions()->ModBaseFromAddr)
        moduleBase = DbgFunctions()->ModBaseFromAddr(image.base);
    if(DbgFunctions()->ModNameFromAddr && DbgFunctions()->ModNameFromAddr(image.base, moduleName, true))
    {
        moduleText = moduleBase == image.base
                     ? tr("module <b>%1</b> (this is its image base)").arg(QString::fromStdString(moduleName))
                     : tr("module <b>%1</b> (base %2)").arg(QString::fromStdString(moduleName), ToPtrString(moduleBase));
    }

    QString text = tr("<b>%1</b> image at <b>%2</b> | machine: %3 | subsystem: %4")
                   .arg(QString::fromStdString(image.pe64 ? "PE32+" : "PE32"), ToPtrString(image.base),
                        QString::fromStdString(pe::machineName(image.machine)),
                        QString::fromStdString(pe::subsystemName(image.subsystem)));
    text += tr(" | entry point: RVA 0x%1 (VA %2)")
            .arg(QString::number(image.entryPoint, 16).toUpper(), ToPtrString(image.base + image.entryPoint));
    text += tr(" | sections: %1 | SizeOfImage: 0x%2 | SizeOfHeaders: 0x%3")
            .arg(image.numberOfSections)
            .arg(QString::number(image.sizeOfImage, 16).toUpper())
            .arg(QString::number(image.sizeOfHeaders, 16).toUpper());
    text += " | " + moduleText;
    if(!image.error.empty())
        text += tr("<br><span style=\"color:#d9822b\">warning: %1</span>").arg(QString::fromStdString(image.error));
    mSummaryLabel->setText(text);
}

void PEStructureWidget::buildTree(const pe::Image & image)
{
    mTree->setUpdatesEnabled(false);
    mTree->clear();
    for(const pe::Node & node : image.nodes)
        addNodeItem(nullptr, node);
    mTree->setUpdatesEnabled(true);

    //Keep an active search when the structure is re-parsed (e.g. after an edit).
    applyFilter();
}

void PEStructureWidget::filterChangedSlot()
{
    applyFilter();
}

void PEStructureWidget::focusFilterSlot()
{
    //If a row is selected, start the search from its name (that is usually what the
    //user wants: "show me everything about this field").
    const FieldRef field = fieldFromItem(mTree->currentItem());
    if(field.valid && mFilterEdit->text().trimmed().isEmpty())
        mFilterEdit->setText(field.name);

    mFilterEdit->setFocus();
    mFilterEdit->selectAll();
}

void PEStructureWidget::clearFilterSlot()
{
    if(mFilterEdit->text().isEmpty() && !mFilterActive)
        return;
    mFilterEdit->clear();
    applyFilter();
}

QStringList PEStructureWidget::filterTerms() const
{
    const QString text = mFilterEdit->text().trimmed();
    if(text.isEmpty())
        return QStringList();
    return text.split(QRegularExpression("[\\s,]+"), Qt::SkipEmptyParts);
}

bool PEStructureWidget::itemMatchesFilter(const QTreeWidgetItem* item) const
{
    const QStringList terms = filterTerms();
    if(terms.isEmpty())
        return true;

    //Field name and comment are always searched; the numeric columns only on request.
    QStringList haystack;
    haystack << item->text(ColField) << item->text(ColComment);
    if(mFilterValuesCheckBox->isChecked())
    {
        haystack << item->text(ColValue) << item->text(ColOffset)
                 << item->text(ColAddress) << item->text(ColSize);
    }

    for(const QString & term : terms)
    {
        bool found = false;
        for(const QString & text : haystack)
        {
            if(text.contains(term, Qt::CaseInsensitive))
            {
                found = true;
                break;
            }
        }
        if(!found) //all words must match somewhere in the row
            return false;
    }
    return true;
}

void PEStructureWidget::revealItem(QTreeWidgetItem* item)
{
    if(!item)
        return;
    for(QTreeWidgetItem* parent = item->parent(); parent; parent = parent->parent())
        parent->setExpanded(true);
    mTree->scrollToItem(item, QAbstractItemView::PositionAtCenter);
    mTree->setCurrentItem(item);
}

void PEStructureWidget::applyFilter()
{
    if(!mTree)
        return;

    mFilterActive = !filterTerms().isEmpty();
    mFilterMatches = 0;
    mFilterTotal = 0;

    mTree->setUpdatesEnabled(false);

    //Bottom-up walk: a structure node stays visible when it matches itself or when at
    //least one of its children is visible, so the tree keeps its shape around the hits.
    std::function<bool(QTreeWidgetItem*)> visit = [&](QTreeWidgetItem* item) -> bool
    {
        const bool isField = item->data(ColField, RoleIsField).toInt() == 1;
        if(isField)
            mFilterTotal++;

        bool childVisible = false;
        for(int i = 0; i < item->childCount(); i++)
        {
            if(visit(item->child(i)))
                childVisible = true;
        }

        bool visible = false;
        if(!mFilterActive)
            visible = true;
        else if(isField)
            visible = itemMatchesFilter(item);
        else
            visible = childVisible || itemMatchesFilter(item);

        item->setHidden(!visible);
        if(isField && visible && mFilterActive)
            mFilterMatches++;

        //While searching, open the branches that lead to a hit; when the search is
        //cleared, restore the expansion state the structure was built with.
        if(mFilterActive)
        {
            if(!isField && childVisible)
                item->setExpanded(true);
        }
        else if(!isField)
            item->setExpanded(item->data(ColField, RoleDefaultExpanded).toBool());

        return visible;
    };

    bool firstMatchSet = false;
    for(int i = 0; i < mTree->topLevelItemCount(); i++)
    {
        auto* item = mTree->topLevelItem(i);
        visit(item);

        if(mFilterActive && !firstMatchSet)
        {
            //Find the first visible field to select it, so "Enter"/"Edit value" works at once.
            std::function<QTreeWidgetItem*(QTreeWidgetItem*)> firstVisibleField =
                [&](QTreeWidgetItem* node) -> QTreeWidgetItem*
            {
                if(node->isHidden())
                    return nullptr;
                if(node->data(ColField, RoleIsField).toInt() == 1)
                    return node;
                for(int i = 0; i < node->childCount(); i++)
                {
                    if(auto* found = firstVisibleField(node->child(i)))
                        return found;
                }
                return nullptr;
            };
            if(auto* found = firstVisibleField(item))
            {
                firstMatchSet = true;
                mTree->scrollToItem(found, QAbstractItemView::PositionAtCenter);
                mTree->setCurrentItem(found);
            }
        }
    }

    mTree->setUpdatesEnabled(true);

    if(mFilterActive)
    {
        if(mFilterMatches == 0)
            mFilterStatusLabel->setText(tr("<span style=\"color:#c0392b\">no match</span> (%1 fields searched)").arg(mFilterTotal));
        else
            mFilterStatusLabel->setText(tr("<b>%1</b> of %2 field(s)").arg(mFilterMatches).arg(mFilterTotal));
    }
    else
    {
        mFilterStatusLabel->setText(tr("%1 field(s)").arg(mFilterTotal));
    }
}

QTreeWidgetItem* PEStructureWidget::addNodeItem(QTreeWidgetItem* parent, const pe::Node & node)
{
    QStringList texts;
    texts << QString::fromStdString(node.name)
          << offsetText(node.offset)
          << ToPtrString(mBase + node.offset)
          << sizeText(node.size)
          << QString()
          << QString::fromStdString(node.comment);

    auto* item = parent ? new QTreeWidgetItem(parent, texts) : new QTreeWidgetItem(mTree, texts);
    item->setData(ColField, RoleIsField, 0);
    item->setData(ColField, RoleOffset, node.offset);
    item->setData(ColField, RoleSize, node.size);
    item->setData(ColField, RoleAddress, QVariant::fromValue<qulonglong>(mBase + node.offset));
    item->setData(ColField, RoleDefaultExpanded, node.expanded);

    QFont font = mTree->font();
    font.setBold(true);
    item->setFont(ColField, font);
    item->setExpanded(node.expanded);
    item->setToolTip(ColComment, QString::fromStdString(node.comment));

    for(const pe::Field & field : node.fields)
        addFieldItem(item, field);
    for(const pe::Node & child : node.children)
        addNodeItem(item, child);
    return item;
}

QTreeWidgetItem* PEStructureWidget::addFieldItem(QTreeWidgetItem* parent, const pe::Field & field)
{
    const duint address = mBase + field.offset;
    QStringList texts;
    texts << QString::fromStdString(field.name)
          << offsetText(field.offset)
          << ToPtrString(address)
          << sizeText(field.size)
          << QString::fromStdString(field.valueText)
          << QString::fromStdString(field.comment);

    auto* item = new QTreeWidgetItem(parent, texts);
    item->setData(ColField, RoleIsField, 1);
    item->setData(ColField, RoleOffset, field.offset);
    item->setData(ColField, RoleSize, field.size);
    item->setData(ColField, RoleValue, QVariant::fromValue<qulonglong>(field.value));
    item->setData(ColField, RoleAddress, QVariant::fromValue<qulonglong>(address));
    item->setToolTip(ColField, tr("%1 (%2, %3 byte(s))").arg(QString::fromStdString(field.name),
                      ToPtrString(address)).arg(field.size));
    item->setToolTip(ColValue, tr("Double click to edit the value, the new value is written to the debuggee memory."));

    if(mEditedFields.contains(address))
        item->setForeground(ColValue, mEditedColor);
    return item;
}

PEStructureWidget::FieldRef PEStructureWidget::fieldFromItem(QTreeWidgetItem* item) const
{
    FieldRef ref;
    if(!item || item->data(ColField, RoleIsField).toInt() != 1)
        return ref;
    ref.valid = true;
    ref.address = item->data(ColField, RoleAddress).toULongLong();
    ref.size = item->data(ColField, RoleSize).toUInt();
    ref.value = item->data(ColField, RoleValue).toULongLong();
    ref.name = item->text(ColField);
    ref.comment = item->text(ColComment);
    ref.valueText = item->text(ColValue);
    return ref;
}

void PEStructureWidget::itemDoubleClickedSlot(QTreeWidgetItem* item, int column)
{
    if(!item)
        return;
    const FieldRef field = fieldFromItem(item);
    if(field.valid)
    {
        editField(field);
        return;
    }
    if(column != ColField || item->childCount() == 0)
        return;
    item->setExpanded(!item->isExpanded());
}

void PEStructureWidget::contextMenuSlot(const QPoint & pos)
{
    auto* item = mTree->itemAt(pos);
    if(!item)
        return;
    const FieldRef field = fieldFromItem(item);
    mTree->setCurrentItem(item);
    mEditAction->setEnabled(field.valid);
    mFollowAction->setEnabled(item->data(ColField, RoleAddress).toULongLong() != 0);
    mCopyValueAction->setEnabled(field.valid);
    mCopyCommentAction->setEnabled(!item->text(ColComment).isEmpty());
    mFieldMenu->exec(mTree->viewport()->mapToGlobal(pos));
}

void PEStructureWidget::editFieldSlot()
{
    const FieldRef field = fieldFromItem(mTree->currentItem());
    if(field.valid)
        editField(field);
}

bool PEStructureWidget::editField(const FieldRef & field)
{
    if(!field.valid || field.size == 0)
        return false;

    const bool bytesMode = field.size > 8;
    QString initial;
    if(bytesMode)
    {
        QByteArray current(static_cast<int>(field.size), '\0');
        if(DbgMemRead(field.address, current.data(), field.size))
            initial = bytesToText(current);
    }
    else
    {
        initial = "0x" + hexPad(field.value, static_cast<int>(field.size * 2));
    }

    const QString hint = bytesMode
                         ? tr("hex bytes, e.g. 4D 5A 90 00 (%1 bytes expected)").arg(field.size)
                         : tr("hex value (0x...) or decimal (%1 byte(s))").arg(field.size);
    const QString label = tr("Field: %1\nAddress: %2\nOffset in image: +0x%3\nSize: %4 byte(s)\n"
                             "Meaning: %5\n\nNew value - %6:")
                          .arg(field.name, ToPtrString(field.address),
                               QString::number(field.address - mBase, 16).toUpper())
                          .arg(field.size)
                          .arg(field.comment, hint);

    bool ok = false;
    const QString input = QInputDialog::getText(this, tr("Edit PE field"), label, QLineEdit::Normal, initial, &ok);
    if(!ok)
        return false;

    QByteArray bytes;
    if(bytesMode)
    {
        if(!parseHexBytes(input, bytes) || bytes.size() != static_cast<int>(field.size))
        {
            QMessageBox::warning(this, tr("Invalid value"),
                                 tr("Expected exactly %1 hex byte(s), for example: %2")
                                 .arg(field.size)
                                 .arg(bytesToText(valueToBytes(field.value, field.size))));
            return false;
        }
    }
    else
    {
        QString text;
        for(const QChar character : input)
        {
            if(!character.isSpace())
                text += character;
        }
        if(text.startsWith("0x", Qt::CaseInsensitive))
            text = text.mid(2);

        bool parsed = false;
        quint64 value = 0;
        if(text.startsWith("0x", Qt::CaseInsensitive))
        {
            value = text.mid(2).toULongLong(&parsed, 16);
        }
        else
        {
            //Decimal unless the text contains hex-only characters (A-F) or is prefixed with 0x.
            bool allDigits = !text.isEmpty();
            for(const QChar character : text)
            {
                if(!character.isDigit())
                {
                    allDigits = false;
                    break;
                }
            }
            value = allDigits ? text.toULongLong(&parsed, 10) : text.toULongLong(&parsed, 16);
        }
        if(!parsed)
        {
            QMessageBox::warning(this, tr("Invalid value"), tr("\"%1\" is not a valid number.").arg(input.trimmed()));
            return false;
        }
        if(field.size < 8)
        {
            const quint64 maximum = (quint64(1) << (field.size * 8)) - 1;
            if(value > maximum)
            {
                QMessageBox::warning(this, tr("Invalid value"),
                                     tr("The value 0x%1 does not fit into %2 byte(s) (maximum 0x%3).")
                                     .arg(QString::number(value, 16).toUpper())
                                     .arg(field.size)
                                     .arg(QString::number(maximum, 16).toUpper()));
                return false;
            }
        }
        bytes = valueToBytes(value, field.size);
    }

    return writeField(field, bytes);
}

bool PEStructureWidget::writeField(const FieldRef & field, const QByteArray & bytes)
{
    if(!DbgMemWrite(field.address, bytes.constData(), static_cast<duint>(bytes.size())))
    {
        QMessageBox::warning(this, tr("Write failed"),
                             tr("Could not write %1 byte(s) at %2 (the memory may be read-only).")
                             .arg(bytes.size()).arg(ToPtrString(field.address)));
        return false;
    }

    //Read the bytes back: the debuggee may silently reject a write to a protected page.
    QByteArray verify(static_cast<int>(bytes.size()), '\0');
    if(!DbgMemRead(field.address, verify.data(), bytes.size()) || verify != bytes)
    {
        Bridge::getBridge()->addMsgToStatusBar(tr("PE structures: write to %1 (%2) could not be verified, "
                                                "the page is probably read-only.")
                                               .arg(field.name, ToPtrString(field.address)));
        return false;
    }

    mEditedFields.insert(field.address);
    Bridge::getBridge()->addMsgToStatusBar(tr("PE field %1 = %2 written at %3 (%4 byte(s)).")
                                           .arg(field.name, bytesToText(bytes), ToPtrString(field.address))
                                           .arg(bytes.size()));
    Bridge::getBridge()->repaintTableView();

    //Re-parse everything: fields that depend on the value (sections, directories...) change too.
    refresh();
    return true;
}

void PEStructureWidget::followFieldSlot()
{
    auto* item = mTree->currentItem();
    if(!item)
        return;
    const duint address = item->data(ColField, RoleAddress).toULongLong();
    if(!address)
        return;
    Bridge::getBridge()->dumpAt(address);
}

void PEStructureWidget::copyValueSlot()
{
    const FieldRef field = fieldFromItem(mTree->currentItem());
    if(field.valid)
        QApplication::clipboard()->setText(field.valueText);
}

void PEStructureWidget::copyCommentSlot()
{
    auto* item = mTree->currentItem();
    if(item)
        QApplication::clipboard()->setText(item->text(ColComment));
}

QString PEStructureWidget::reportText() const
{
    if(!mHasImage)
        return QString();

    QStringList lines;
    lines << QString("PE image at %1 (%2)")
          .arg(ToPtrString(mImage.base), mImage.pe64 ? "PE32+" : "PE32");
    lines << QString("  machine: %1").arg(QString::fromStdString(pe::machineName(mImage.machine)));
    lines << QString("  subsystem: %1").arg(QString::fromStdString(pe::subsystemName(mImage.subsystem)));
    lines << QString("  entry point: RVA 0x%1 (VA %2)")
          .arg(QString::number(mImage.entryPoint, 16).toUpper(), ToPtrString(mImage.base + mImage.entryPoint));
    lines << QString("  SizeOfImage: 0x%1, SizeOfHeaders: 0x%2, sections: %3")
          .arg(QString::number(mImage.sizeOfImage, 16).toUpper(),
               QString::number(mImage.sizeOfHeaders, 16).toUpper())
          .arg(mImage.numberOfSections);
    if(!mImage.error.empty())
        lines << QString("  warning: %1").arg(QString::fromStdString(mImage.error));
    lines << QString();

    std::function<void(const pe::Node &, const QString &)> dumpNode =
        [&](const pe::Node & node, const QString & indent)
    {
        QString line = QString("%1%2").arg(indent, QString::fromStdString(node.name));
        line = line.leftJustified(indent.size() + 34);
        line += QString("%1  %2  %3").arg(offsetText(node.offset).leftJustified(9),
                                          ToPtrString(mBase + node.offset).leftJustified(18),
                                          sizeText(node.size));
        if(!node.comment.empty())
            line += QString("  ; %1").arg(QString::fromStdString(node.comment));
        lines << line;

        for(const pe::Field & field : node.fields)
        {
            QString fieldLine = QString("%1  %2").arg(indent + "  ",
                                  QString::fromStdString(field.name)).leftJustified(indent.size() + 34);
            fieldLine += QString("%1  %2  %3  %4").arg(
                             offsetText(field.offset).leftJustified(9),
                             ToPtrString(mBase + field.offset).leftJustified(18),
                             sizeText(field.size).leftJustified(6),
                             QString::fromStdString(field.valueText));
            if(!field.comment.empty())
                fieldLine += QString("  ; %1").arg(QString::fromStdString(field.comment));
            lines << fieldLine;
        }
        for(const pe::Node & child : node.children)
            dumpNode(child, indent + "  ");
    };

    for(const pe::Node & node : mImage.nodes)
        dumpNode(node, QString());

    return lines.join('\n');
}

void PEStructureWidget::copyReportSlot()
{
    const QString report = reportText();
    if(report.isEmpty())
        return;
    QApplication::clipboard()->setText(report);
    Bridge::getBridge()->addMsgToStatusBar(tr("PE report copied to the clipboard."));
}

void PEStructureWidget::saveReportSlot()
{
    const QString report = reportText();
    if(report.isEmpty())
        return;

    const QString suggested = QString("%1_pe.txt").arg(ToPtrString(mBase).remove("`"));
    const QString fileName = QFileDialog::getSaveFileName(this, tr("Save PE report"), suggested,
                             tr("Text files (*.txt *.asm);;All files (*)"));
    if(fileName.isEmpty())
        return;

    QFile file(fileName);
    if(!file.open(QIODevice::WriteOnly | QIODevice::Text))
    {
        QMessageBox::warning(this, tr("Save failed"), tr("Could not open \"%1\" for writing.").arg(fileName));
        return;
    }
    QTextStream stream(&file);
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
    stream.setCodec("UTF-8");
#endif
    stream << report << '\n';
    file.close();
    Bridge::getBridge()->addMsgToStatusBar(tr("PE report saved to %1.").arg(fileName));
}

void PEStructureWidget::regionsChangedSlot()
{
    auto* manager = MemoryRegionManager::instance();
    int maxNumber = 0;
    for(const MemoryRegion & region : manager->regions())
        maxNumber = qMax(maxNumber, region.number);

    const int previous = mLastRegionNumber;
    mLastRegionNumber = maxNumber;
    if(!mAutoParseFromRegion || maxNumber <= previous)
        return;

    const MemoryRegion* region = manager->find(maxNumber);
    if(!region)
        return;

    if(!parseAt(region->start))
    {
        //A region that starts with 'MZ' but does not parse is worth mentioning; everything
        //else (code/data regions) is simply not a PE header.
        unsigned short mz = 0;
        if(DbgMemRead(region->start, &mz, sizeof(mz)) && mz == 0x5A4D)
        {
            const QString message = tr("Region #%1 starts with 'MZ' at %2, but the PE header is "
                                       "damaged: %3")
                                    .arg(region->number)
                                    .arg(ToPtrString(region->start))
                                    .arg(QString::fromStdString(mImage.error));
            QTimer::singleShot(0, this, [message]()
            {
                Bridge::getBridge()->addMsgToStatusBar(message);
            });
            emit imageParsed();
        }
        return;
    }

    //The region message ("Region #N created: ...") is written by the dump view after this
    //slot returns, so report the parse result in the next event loop iteration.
    const QString message = tr("Region #%1 starts with a %2 header at %3: %4 section(s), "
                               "entry point RVA 0x%5.")
                            .arg(region->number)
                            .arg(mImage.pe64 ? "PE32+" : "PE32")
                            .arg(ToPtrString(region->start))
                            .arg(mImage.numberOfSections)
                            .arg(QString::number(mImage.entryPoint, 16).toUpper());
    QTimer::singleShot(0, this, [message]()
    {
        Bridge::getBridge()->addMsgToStatusBar(message);
    });
    emit imageParsed();
}
