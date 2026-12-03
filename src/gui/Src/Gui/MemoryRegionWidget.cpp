#include "MemoryRegionWidget.h"

#include <QClipboard>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFontDatabase>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSet>
#include <QSplitter>
#include <QStringList>
#include <QStyledItemDelegate>
#include <QTabWidget>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <functional>
#include <limits>

#include "Bridge.h"
#include "MiscUtil.h"
#include "StringUtil.h"

//Only the comment column of a region can be edited in place; the other columns are
//read-only information about the region.
class RegionCommentDelegate : public QStyledItemDelegate
{
public:
    explicit RegionCommentDelegate(QObject* parent = nullptr) : QStyledItemDelegate(parent) {}

    QWidget* createEditor(QWidget* parent, const QStyleOptionViewItem & option, const QModelIndex & index) const override
    {
        if(index.column() != 3 || index.parent().isValid())
            return nullptr;
        return QStyledItemDelegate::createEditor(parent, option, index);
    }
};

static const duint kChunkSize = 0x10000;   //64 KiB, memory is read in chunks
static const duint kPreviewSize = 0x4000;  //16 KiB is shown in the preview tabs

using LineSink = std::function<void(const QString &)>;

static bool readRegionBytes(duint start, duint size, QByteArray & bytes)
{
    bytes.clear();
    if(!size)
        return true;
    if(size > duint(std::numeric_limits<int>::max()))
        return false;
    bytes.resize(int(size));
    return DbgMemRead(start, bytes.data(), size);
}

static bool writeUtf8(QFile & file, const QString & text)
{
    const QByteArray bytes = text.toUtf8();
    return file.write(bytes) == bytes.size();
}

static QString regionHeader(const MemoryRegion & region, const QString & commentPrefix)
{
    return QString("%1 Region #%2 | %3 - %4 | %5 byte(s)")
           .arg(commentPrefix, QString::number(region.number), ToPtrString(region.start), ToPtrString(region.end), QString::number(region.size()));
}

//Generates the HEX dump of a region line by line. Returns false when the memory can not be read.
static bool generateHexLines(duint start, duint size, const LineSink & sink)
{
    QByteArray chunk;
    for(duint offset = 0; offset < size; offset += kChunkSize)
    {
        const duint count = std::min(kChunkSize, size - offset);
        if(!readRegionBytes(start + offset, count, chunk))
            return false;
        const duint rowCount = (count + 15) / 16;
        for(duint row = 0; row < rowCount; row++)
        {
            const duint rowOffset = row * 16;
            const int rowBytes = int(std::min<duint>(16, count - rowOffset));
            QString hex;
            QString ascii;
            for(int i = 0; i < 16; i++)
            {
                if(i < rowBytes)
                {
                    const unsigned char byte = static_cast<unsigned char>(chunk.at(int(rowOffset) + i));
                    hex += QString("%1 ").arg(byte, 2, 16, QChar('0')).toUpper();
                    ascii += (byte >= 32 && byte <= 126) ? QChar(byte) : QChar('.');
                }
                else
                    hex += "   ";
            }
            sink(QString("%1: %2 |%3|").arg(ToPtrString(start + offset + rowOffset), hex, ascii));
        }
    }
    return true;
}

//Generates the plain text representation of a region.
static bool generateTextChunks(duint start, duint size, const LineSink & sink)
{
    QByteArray chunk;
    for(duint offset = 0; offset < size; offset += kChunkSize)
    {
        const duint count = std::min(kChunkSize, size - offset);
        if(!readRegionBytes(start + offset, count, chunk))
            return false;
        QString text;
        text.reserve(int(count));
        for(char raw : chunk)
        {
            const unsigned char byte = static_cast<unsigned char>(raw);
            text += (byte == '\r' || byte == '\n' || (byte >= 32 && byte <= 126)) ? QChar(byte) : QChar('.');
        }
        sink(text);
    }
    return true;
}

//Generates the disassembly listing of a region (address, bytes and instruction).
static bool generateDisassemblyLines(duint start, duint size, const LineSink & sink)
{
    if(!size)
        return true;
    const duint end = start + size - 1;
    duint addr = start;
    while(addr <= end)
    {
        BASIC_INSTRUCTION_INFO info = {};
        DbgDisasmFastAt(addr, &info);
        int instructionSize = info.size > 0 ? info.size : 1;
        const duint remaining = end - addr + 1;
        if(duint(instructionSize) > remaining)
            instructionSize = int(remaining);

        QByteArray bytes;
        if(!readRegionBytes(addr, duint(instructionSize), bytes))
            return false;
        QString hex;
        for(int i = 0; i < bytes.size(); i++)
            hex += QString("%1 ").arg(static_cast<unsigned char>(bytes.at(i)), 2, 16, QChar('0')).toUpper();

        QString text = info.instruction;
        if(text.isEmpty())
            text = "???";
        sink(QString("%1: %2 %3").arg(ToPtrString(addr), hex.leftJustified(24, ' '), text));
        addr += duint(instructionSize);
    }
    return true;
}

//Runs a generator and joins the produced lines. Returns a null QString when the memory
//of the region can not be read.
static QString collectLines(const std::function<bool(const LineSink &)> & generator)
{
    QStringList lines;
    const bool ok = generator([&lines](const QString & line) { lines.append(line); });
    if(!ok)
        return QString();
    return lines.join('\n');
}

MemoryRegionWidget::MemoryRegionWidget(QWidget* parent)
    : QWidget(parent)
{
    setObjectName("MemoryRegionWidget");
    setWindowTitle(tr("Memory regions"));
    setWindowIcon(DIcon("bookmark"));

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setSpacing(4);

    mSummaryLabel = new QLabel(this);
    mSummaryLabel->setObjectName("memoryRegionSummary");
    layout->addWidget(mSummaryLabel);

    mSplitter = new QSplitter(Qt::Vertical, this);
    mSplitter->setObjectName("memoryRegionSplitter");
    layout->addWidget(mSplitter, 1);

    mTree = new QTreeWidget(mSplitter);
    mTree->setObjectName("memoryRegionTree");
    mTree->setColumnCount(4);
    mTree->setHeaderLabels({tr("Save"), tr("Number"), tr("Address range"), tr("Comment")});
    mTree->setRootIsDecorated(true);
    mTree->setAlternatingRowColors(true);
    mTree->setSelectionMode(QAbstractItemView::SingleSelection);
    mTree->setContextMenuPolicy(Qt::CustomContextMenu);
    mTree->setItemDelegate(new RegionCommentDelegate(mTree));
    mTree->setEditTriggers(QAbstractItemView::DoubleClicked | QAbstractItemView::EditKeyPressed | QAbstractItemView::SelectedClicked);
    mTree->header()->setStretchLastSection(true);
    mTree->header()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
    mTree->header()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
    mTree->header()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
    mSplitter->addWidget(mTree);

    mTabs = new QTabWidget(mSplitter);
    mTabs->setObjectName("memoryRegionTabs");
    const auto fixedFont = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    mDisassemblyView = new QPlainTextEdit(mTabs);
    mDisassemblyView->setObjectName("memoryRegionDisassemblyView");
    mDisassemblyView->setReadOnly(true);
    mDisassemblyView->setFont(fixedFont);
    mDisassemblyView->setLineWrapMode(QPlainTextEdit::NoWrap);
    mHexView = new QPlainTextEdit(mTabs);
    mHexView->setObjectName("memoryRegionHexView");
    mHexView->setReadOnly(true);
    mHexView->setFont(fixedFont);
    mHexView->setLineWrapMode(QPlainTextEdit::NoWrap);
    mTextView = new QPlainTextEdit(mTabs);
    mTextView->setObjectName("memoryRegionTextView");
    mTextView->setReadOnly(true);
    mTextView->setFont(fixedFont);
    mTextView->setLineWrapMode(QPlainTextEdit::NoWrap);
    mTabs->addTab(mDisassemblyView, tr("Disassembler"));
    mTabs->addTab(mHexView, tr("HEX"));
    mTabs->addTab(mTextView, tr("Text"));
    mSplitter->addWidget(mTabs);
    mSplitter->setStretchFactor(0, 3);
    mSplitter->setStretchFactor(1, 2);
    mSplitter->setSizes({ 320, 260 });

    connect(mTree, SIGNAL(itemChanged(QTreeWidgetItem*, int)), this, SLOT(itemChangedSlot(QTreeWidgetItem*, int)));
    connect(mTree, SIGNAL(itemDoubleClicked(QTreeWidgetItem*, int)), this, SLOT(itemDoubleClickedSlot(QTreeWidgetItem*, int)));
    connect(mTree, SIGNAL(currentItemChanged(QTreeWidgetItem*, QTreeWidgetItem*)), this, SLOT(currentItemChangedSlot(QTreeWidgetItem*, QTreeWidgetItem*)));
    connect(mTree, SIGNAL(customContextMenuRequested(QPoint)), this, SLOT(contextMenuSlot(QPoint)));

    //The list is rebuilt asynchronously so that the tree is never modified while Qt is
    //inside one of its own item callbacks (for example when a checkbox was just toggled).
    connect(MemoryRegionManager::instance(), SIGNAL(changed()), this, SLOT(refresh()), Qt::QueuedConnection);

    auto* buttons = new QHBoxLayout();
    mSaveHex = new QPushButton(tr("Save as HEX..."), this);
    mSaveHex->setObjectName("saveRegionsHex");
    mSaveText = new QPushButton(tr("Save as text..."), this);
    mSaveText->setObjectName("saveRegionsText");
    mSaveDisassembly = new QPushButton(tr("Save disassembly..."), this);
    mSaveDisassembly->setObjectName("saveRegionsDisassembly");
    mRemoveChecked = new QPushButton(tr("Remove checked"), this);
    mRemoveChecked->setObjectName("removeCheckedRegions");
    mClearAll = new QPushButton(tr("Clear all"), this);
    mClearAll->setObjectName("clearMemoryRegions");
    buttons->addWidget(mSaveHex);
    buttons->addWidget(mSaveText);
    buttons->addWidget(mSaveDisassembly);
    buttons->addStretch(1);
    buttons->addWidget(mRemoveChecked);
    buttons->addWidget(mClearAll);
    layout->addLayout(buttons);

    connect(mSaveHex, SIGNAL(clicked()), this, SLOT(saveHexSlot()));
    connect(mSaveText, SIGNAL(clicked()), this, SLOT(saveTextSlot()));
    connect(mSaveDisassembly, SIGNAL(clicked()), this, SLOT(saveDisassemblySlot()));
    connect(mRemoveChecked, SIGNAL(clicked()), this, SLOT(removeCheckedSlot()));
    connect(mClearAll, SIGNAL(clicked()), this, SLOT(clearAllSlot()));

    refresh();
}

void MemoryRegionWidget::refresh()
{
    QSet<int> expandedNumbers;
    for(int i = 0; i < mTree->topLevelItemCount(); i++)
    {
        auto* item = mTree->topLevelItem(i);
        if(item->isExpanded())
            expandedNumbers.insert(item->data(0, Qt::UserRole).toInt());
    }
    const int previewNumber = mPreviewNumber;

    mUpdating = true;
    mTree->clear();
    const auto regions = MemoryRegionManager::instance()->regions();
    for(const auto & region : regions)
    {
        auto* item = makeRegionItem(region);
        //A region that was expanded before the rebuild stays expanded; a single region is
        //expanded by default so that the details are discoverable.
        item->setExpanded(expandedNumbers.contains(region.number) || regions.size() == 1);
    }
    mUpdating = false;
    updateSummary();

    //Keep showing the region that was displayed before the rebuild.
    if(previewNumber && MemoryRegionManager::instance()->find(previewNumber))
        selectRegionNumber(previewNumber);
    else if(!regions.isEmpty())
        selectRegionNumber(regions.first().number);
    else
        updatePreview();
}

void MemoryRegionWidget::selectRegionNumber(int number)
{
    for(int i = 0; i < mTree->topLevelItemCount(); i++)
    {
        auto* item = mTree->topLevelItem(i);
        if(item->data(0, Qt::UserRole).toInt() == number)
        {
            mTree->setCurrentItem(item);
            return;
        }
    }
}

QTreeWidgetItem* MemoryRegionWidget::makeRegionItem(const MemoryRegion & region)
{
    auto* item = new QTreeWidgetItem(mTree);
    item->setData(0, Qt::UserRole, region.number);
    item->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsSelectable | Qt::ItemIsEnabled | Qt::ItemIsEditable);
    item->setCheckState(0, region.checked ? Qt::Checked : Qt::Unchecked);
    item->setText(1, QString("#%1").arg(region.number));
    item->setText(2, QString("%1 - %2 (%3 bytes)").arg(ToPtrString(region.start), ToPtrString(region.end), QString::number(region.size())));
    item->setText(3, region.comment);
    item->setToolTip(2, tr("Select the region to see its disassembly, HEX and text below. Double-click to show it in the CPU view."));
    item->setToolTip(3, tr("Double-click to edit the comment."));

    const char* tabNames[] = { "Disassembler", "HEX", "Text" };
    for(int tab = TabDisassembly; tab <= TabText; tab++)
    {
        auto* child = new QTreeWidgetItem(item);
        child->setText(0, QString("%1 - %2").arg(QString(tabNames[tab]), tr("show in the tab below")));
        child->setFirstColumnSpanned(true);
        child->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
        child->setData(0, Qt::UserRole + 1, tab);
    }

    return item;
}

void MemoryRegionWidget::updateSummary()
{
    const auto* manager = MemoryRegionManager::instance();
    mSummaryLabel->setText(tr("Regions: %1    checked for export: %2    (Alt+Left click twice in the dump or the disassembly to add a region)")
                           .arg(manager->count()).arg(manager->checkedCount()));
    mSaveHex->setEnabled(manager->checkedCount() > 0);
    mSaveText->setEnabled(manager->checkedCount() > 0);
    mSaveDisassembly->setEnabled(manager->checkedCount() > 0);
    mRemoveChecked->setEnabled(manager->checkedCount() > 0);
    mClearAll->setEnabled(manager->count() > 0);
}

const MemoryRegion* MemoryRegionWidget::regionFromItem(QTreeWidgetItem* item) const
{
    if(!item)
        return nullptr;
    if(item->parent())
        item = item->parent();
    return MemoryRegionManager::instance()->find(item->data(0, Qt::UserRole).toInt());
}

void MemoryRegionWidget::updatePreview()
{
    const auto* region = regionFromItem(mTree->currentItem());
    if(!region)
    {
        mPreviewNumber = 0;
        const QString placeholder = tr("Select a region to see its disassembly, HEX and text here.");
        mDisassemblyView->setPlainText(placeholder);
        mHexView->setPlainText(placeholder);
        mTextView->setPlainText(placeholder);
        return;
    }

    mPreviewNumber = region->number;
    const duint shown = std::min(region->size(), kPreviewSize);
    const bool truncated = region->size() > shown;
    const QString truncatedNote = truncated
                                  ? tr("... truncated: %1 of %2 byte(s) shown. Use the save buttons to export the whole region.")
                                  .arg(QString::number(shown), QString::number(region->size()))
                                  : QString();
    const QString unreadable = tr("The memory of this region can not be read.");

    //Disassembler
    QString disassembly = collectLines([&](const LineSink & sink)
    {
        sink(regionHeader(*region, ";"));
        if(!region->comment.isEmpty())
            sink(tr("; Comment: %1").arg(region->comment));
        return generateDisassemblyLines(region->start, shown, sink);
    });
    if(disassembly.isNull())
        disassembly = unreadable;
    else if(truncated)
        disassembly += "\n" + truncatedNote;
    mDisassemblyView->setPlainText(disassembly);

    //HEX
    QString hex = collectLines([&](const LineSink & sink)
    {
        sink(regionHeader(*region, ";"));
        if(!region->comment.isEmpty())
            sink(tr("; Comment: %1").arg(region->comment));
        return generateHexLines(region->start, shown, sink);
    });
    if(hex.isNull())
        hex = unreadable;
    else if(truncated)
        hex += "\n" + truncatedNote;
    mHexView->setPlainText(hex);

    //Text
    QString text = collectLines([&](const LineSink & sink)
    {
        sink(regionHeader(*region, "#"));
        if(!region->comment.isEmpty())
            sink(tr("# Comment: %1").arg(region->comment));
        return generateTextChunks(region->start, shown, sink);
    });
    if(text.isNull())
        text = unreadable;
    else if(truncated)
        text += "\n" + truncatedNote;
    mTextView->setPlainText(text);
}

void MemoryRegionWidget::currentItemChangedSlot(QTreeWidgetItem* current, QTreeWidgetItem* previous)
{
    Q_UNUSED(previous);
    if(mUpdating)
        return;
    //Selecting a detail row switches to the matching tab of the details.
    if(current && current->parent())
    {
        const int tab = current->data(0, Qt::UserRole + 1).toInt();
        if(tab >= TabDisassembly && tab <= TabText)
            mTabs->setCurrentIndex(tab);
    }
    updatePreview();
}

void MemoryRegionWidget::itemChangedSlot(QTreeWidgetItem* item, int column)
{
    if(mUpdating || !item)
        return;
    if(item->parent())
        item = item->parent();
    const int number = item->data(0, Qt::UserRole).toInt();
    if(column == 0)
        MemoryRegionManager::instance()->setChecked(number, item->checkState(0) == Qt::Checked);
    else if(column == 3)
        MemoryRegionManager::instance()->setComment(number, item->text(3));
}

void MemoryRegionWidget::itemDoubleClickedSlot(QTreeWidgetItem* item, int column)
{
    if(!item)
        return;
    if(item->parent()) //a detail row: show the matching tab
    {
        const int tab = item->data(0, Qt::UserRole + 1).toInt();
        if(tab >= TabDisassembly && tab <= TabText)
            mTabs->setCurrentIndex(tab);
        return;
    }
    if(column == 3) //the comment column opens the in-place editor by itself
        return;
    goToRegionSlot();
}

void MemoryRegionWidget::contextMenuSlot(const QPoint & pos)
{
    auto* item = mTree->itemAt(pos);
    if(item && !item->isSelected())
        mTree->setCurrentItem(item);

    QMenu menu(this);
    menu.addAction(tr("Show in CPU view"), this, SLOT(goToRegionSlot()));
    menu.addAction(tr("Edit comment..."), this, SLOT(editCommentSlot()));
    menu.addAction(tr("Copy HEX to clipboard"), this, SLOT(copyHexSlot()));
    menu.addSeparator();
    menu.addAction(tr("Check all"), this, SLOT(checkAllSlot()));
    menu.addAction(tr("Uncheck all"), this, SLOT(uncheckAllSlot()));
    menu.addSeparator();
    menu.addAction(tr("Save checked as HEX..."), this, SLOT(saveHexSlot()));
    menu.addAction(tr("Save checked as text..."), this, SLOT(saveTextSlot()));
    menu.addAction(tr("Save checked as disassembly..."), this, SLOT(saveDisassemblySlot()));
    menu.addSeparator();
    menu.addAction(tr("Remove checked"), this, SLOT(removeCheckedSlot()));
    menu.addAction(tr("Clear all"), this, SLOT(clearAllSlot()));
    menu.exec(mTree->viewport()->mapToGlobal(pos));
}

void MemoryRegionWidget::goToRegionSlot()
{
    const auto* region = regionFromItem(mTree->currentItem());
    if(region)
        emit navigateToAddress(region->start);
}

void MemoryRegionWidget::editCommentSlot()
{
    auto* item = mTree->currentItem();
    if(!item)
        return;
    if(item->parent())
        item = item->parent();
    mTree->setCurrentItem(item);
    mTree->editItem(item, 3);
}

void MemoryRegionWidget::copyHexSlot()
{
    const auto* region = regionFromItem(mTree->currentItem());
    if(!region)
        return;
    if(!DbgIsDebugging())
    {
        QMessageBox::information(this, tr("Memory regions"), tr("There is no debuggee."));
        return;
    }
    QByteArray bytes;
    if(!readRegionBytes(region->start, std::min<duint>(region->size(), 4096), bytes))
    {
        QMessageBox::warning(this, tr("Memory regions"), tr("Could not read the memory of region #%1.").arg(region->number));
        return;
    }
    QStringList parts;
    for(int i = 0; i < bytes.size(); i++)
        parts.push_back(QString("%1").arg(static_cast<unsigned char>(bytes.at(i)), 2, 16, QChar('0')).toUpper());
    Bridge::CopyToClipboard(parts.join(' '));
}

bool MemoryRegionWidget::checkedRegions(QVector<MemoryRegion> & result) const
{
    result.clear();
    for(const auto & region : MemoryRegionManager::instance()->regions())
    {
        if(region.checked)
            result.push_back(region);
    }
    if(result.isEmpty())
    {
        QMessageBox::information(const_cast<MemoryRegionWidget*>(this), tr("Memory regions"), tr("Check at least one region to save."));
        return false;
    }
    return true;
}

bool MemoryRegionWidget::saveRegions(ExportFormat format)
{
    QVector<MemoryRegion> selected;
    if(!checkedRegions(selected))
        return false;
    if(!DbgIsDebugging())
    {
        QMessageBox::information(this, tr("Memory regions"), tr("There is no debuggee."));
        return false;
    }

    QString title;
    QString filter;
    QString extension;
    switch(format)
    {
    case ExportFormat::Hex:
        title = tr("Save checked regions as HEX");
        filter = tr("HEX dump (*.hex);;Text files (*.txt);;All files (*.*)");
        extension = ".hex";
        break;
    case ExportFormat::Text:
        title = tr("Save checked regions as text");
        filter = tr("Text files (*.txt);;All files (*.*)");
        extension = ".txt";
        break;
    case ExportFormat::Disassembly:
        title = tr("Save checked regions as disassembly");
        filter = tr("Disassembly listing (*.asm);;Text files (*.txt);;All files (*.*)");
        extension = ".asm";
        break;
    }

    QString fileName = QFileDialog::getSaveFileName(this, title, QDir::currentPath(), filter);
    if(fileName.isEmpty())
        return false;
    const bool hasKnownExtension = fileName.endsWith(".hex", Qt::CaseInsensitive)
                                   || fileName.endsWith(".txt", Qt::CaseInsensitive)
                                   || fileName.endsWith(".asm", Qt::CaseInsensitive);
    if(!hasKnownExtension)
        fileName += extension;

    QFile file(fileName);
    if(!file.open(QIODevice::WriteOnly | QIODevice::Truncate))
    {
        QMessageBox::warning(this, tr("Memory regions"), tr("Could not open %1 for writing.").arg(fileName));
        return false;
    }

    bool ok = true;
    for(const auto & region : selected)
    {
        const QString prefix = format == ExportFormat::Text ? "#" : ";";
        ok = writeUtf8(file, regionHeader(region, prefix) + "\r\n");
        if(ok && !region.comment.isEmpty())
            ok = writeUtf8(file, QString("%1 Comment: %2\r\n").arg(prefix, region.comment));
        if(!ok)
            break;

        switch(format)
        {
        case ExportFormat::Hex:
        case ExportFormat::Disassembly:
        {
            const LineSink sink = [&file, &ok](const QString & line)
            {
                if(ok)
                    ok = writeUtf8(file, line + "\r\n");
            };
            ok = (format == ExportFormat::Hex
                  ? generateHexLines(region.start, region.size(), sink)
                  : generateDisassemblyLines(region.start, region.size(), sink)) && ok;
            break;
        }
        case ExportFormat::Text:
        {
            const LineSink sink = [&file, &ok](const QString & chunk)
            {
                if(ok)
                    ok = writeUtf8(file, chunk);
            };
            ok = generateTextChunks(region.start, region.size(), sink) && ok;
            if(ok)
                ok = writeUtf8(file, "\r\n");
            break;
        }
        }
        if(!ok)
            break;
        ok = writeUtf8(file, "\r\n");
        if(!ok)
            break;
    }

    file.close();
    if(!ok)
    {
        file.remove();
        QMessageBox::warning(this, tr("Memory regions"), tr("Could not read the memory of the selected region(s) or write the export file."));
        return false;
    }
    Bridge::getBridge()->addMsgToStatusBar(tr("Saved %1 region(s) to %2").arg(selected.size()).arg(fileName));
    return true;
}

void MemoryRegionWidget::saveHexSlot()
{
    saveRegions(ExportFormat::Hex);
}

void MemoryRegionWidget::saveTextSlot()
{
    saveRegions(ExportFormat::Text);
}

void MemoryRegionWidget::saveDisassemblySlot()
{
    saveRegions(ExportFormat::Disassembly);
}

void MemoryRegionWidget::removeCheckedSlot()
{
    QVector<MemoryRegion> selected;
    if(!checkedRegions(selected))
        return;
    for(const auto & region : selected)
        MemoryRegionManager::instance()->remove(region.number);
}

void MemoryRegionWidget::clearAllSlot()
{
    if(MemoryRegionManager::instance()->count() == 0)
        return;
    if(QMessageBox::question(this, tr("Memory regions"), tr("Remove all saved regions?"),
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        return;
    MemoryRegionManager::instance()->clear();
}

void MemoryRegionWidget::checkAllSlot()
{
    MemoryRegionManager::instance()->checkAll(true);
}

void MemoryRegionWidget::uncheckAllSlot()
{
    MemoryRegionManager::instance()->checkAll(false);
}
