#pragma once

#include <QWidget>
#include <QVector>

#include "Imports.h"
#include "MemoryRegionManager.h"

class QTreeWidget;
class QTreeWidgetItem;
class QLabel;
class QPushButton;
class QSplitter;
class QTabWidget;
class QPlainTextEdit;

//Tab that shows all memory regions selected by the user (Alt+Left click in the dump or
//in the disassembly). Every region is a numbered entry that can be checked for export and
//commented. The selected region is shown in separate tabs: Disassembler, HEX and Text.
class MemoryRegionWidget : public QWidget
{
    Q_OBJECT
public:
    explicit MemoryRegionWidget(QWidget* parent = nullptr);
    ~MemoryRegionWidget() override = default;

signals:
    //Emitted when the user asks to show a region in the CPU view.
    void navigateToAddress(duint address);

public slots:
    //Re-reads the region list from MemoryRegionManager and rebuilds the tree.
    void refresh();

private slots:
    void itemChangedSlot(QTreeWidgetItem* item, int column);
    void itemDoubleClickedSlot(QTreeWidgetItem* item, int column);
    void currentItemChangedSlot(QTreeWidgetItem* current, QTreeWidgetItem* previous);
    void contextMenuSlot(const QPoint & pos);
    void saveHexSlot();
    void saveTextSlot();
    void saveDisassemblySlot();
    void editCommentSlot();
    void copyHexSlot();
    void goToRegionSlot();
    void removeCheckedSlot();
    void clearAllSlot();
    void checkAllSlot();
    void uncheckAllSlot();

private:
    enum class ExportFormat
    {
        Hex,
        Text,
        Disassembly,
    };

    enum TabIndex
    {
        TabDisassembly = 0,
        TabHex = 1,
        TabText = 2,
    };

    QTreeWidgetItem* makeRegionItem(const MemoryRegion & region);
    void updateSummary();
    void updatePreview();
    void selectRegionNumber(int number);
    //Returns the region referenced by an item (also works for child items).
    const MemoryRegion* regionFromItem(QTreeWidgetItem* item) const;

    bool saveRegions(ExportFormat format);
    bool checkedRegions(QVector<MemoryRegion> & result) const;

    QTreeWidget* mTree = nullptr;
    QLabel* mSummaryLabel = nullptr;
    QSplitter* mSplitter = nullptr;
    QTabWidget* mTabs = nullptr;
    QPlainTextEdit* mDisassemblyView = nullptr;
    QPlainTextEdit* mHexView = nullptr;
    QPlainTextEdit* mTextView = nullptr;
    QPushButton* mSaveHex = nullptr;
    QPushButton* mSaveText = nullptr;
    QPushButton* mSaveDisassembly = nullptr;
    QPushButton* mRemoveChecked = nullptr;
    QPushButton* mClearAll = nullptr;
    bool mUpdating = false;
    int mPreviewNumber = 0;
};
