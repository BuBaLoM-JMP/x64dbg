#pragma once

#include <QWidget>
#include <QByteArray>
#include <QColor>
#include <QSet>
#include <QStringList>

#include "Imports.h"
#include "PEStructure.h"

class QTreeWidget;
class QTreeWidgetItem;
class QLabel;
class QLineEdit;
class QPushButton;
class QCheckBox;
class QMenu;

//"PE structures" tab of the dump panel (CPU view).
//
//Shows a parsed PE image (PE32 and PE32+) with every field of IMAGE_DOS_HEADER,
//IMAGE_FILE_HEADER, IMAGE_OPTIONAL_HEADER32/64, the data directories and the
//section table. Fields can be edited in place: the new value is written to the
//debuggee memory and the whole structure is re-parsed afterwards.
//
//The tab follows the dump: a memory region created in the dump with Alt+Left click
//is parsed automatically when it starts with a PE header (can be switched off).
class PEStructureWidget : public QWidget
{
    Q_OBJECT
public:
    explicit PEStructureWidget(QWidget* parent = nullptr);
    ~PEStructureWidget() override = default;

    //Parses the PE image mapped at `address` and shows it. Returns true when the
    //memory really is a PE header.
    bool parseAt(duint address);
    //Re-parses the image that is currently shown.
    void refresh();
    //Image base of the structure currently shown (0 if nothing was parsed yet).
    duint imageBase() const
    {
        return mBase;
    }

signals:
    //A valid PE image was parsed; the host (CPUMultiDump) switches to this tab.
    void imageParsed();
    //The widget needs the address that is shown in the dump right now.
    void requestDumpAddress();

public slots:
    void parseSlot();            //parse the address typed into the address field
    void fromDumpSlot();         //ask the host for the current dump address and parse it
    void refreshSlot();          //re-parse the current image
    void regionsChangedSlot();   //a memory region was created/removed in the dump
    void colorsUpdatedSlot();
    void fontsUpdatedSlot();
    void dbgStateChangedSlot(DBGSTATE state);
    void filterChangedSlot();    //the search text / search mode changed
    void focusFilterSlot();      //Ctrl+F: jump into the search field
    void clearFilterSlot();      //Escape / "clear": show the whole structure again

protected:
    void showEvent(QShowEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void itemDoubleClickedSlot(QTreeWidgetItem* item, int column);
    void contextMenuSlot(const QPoint & pos);
    void editFieldSlot();
    void followFieldSlot();
    void copyValueSlot();
    void copyCommentSlot();
    void copyReportSlot();
    void saveReportSlot();

private:
    enum Column
    {
        ColField = 0,
        ColOffset,
        ColAddress,
        ColSize,
        ColValue,
        ColComment,
        ColCount
    };

    //Reference to one editable field, taken from the tree item roles.
    struct FieldRef
    {
        bool valid = false;
        duint address = 0;
        quint32 size = 0;
        QString name;
        QString comment;
        QString valueText;
        quint64 value = 0;
    };

    static bool parseAddressText(const QString & text, duint & value);
    static bool readMemory(duint address, void* dest, size_t size);
    static QString formatBytes(const QByteArray & bytes);

    void buildTree(const pe::Image & image);
    QTreeWidgetItem* addNodeItem(QTreeWidgetItem* parent, const pe::Node & node);
    QTreeWidgetItem* addFieldItem(QTreeWidgetItem* parent, const pe::Field & field);
    void updateSummary(const pe::Image & image);
    void updateControls();
    void resetTree();

    //Search / filter over the parsed structure: matches field names and comments
    //(and, optionally, values, offsets, addresses and sizes).
    void applyFilter();
    bool itemMatchesFilter(const QTreeWidgetItem* item) const;
    void revealItem(QTreeWidgetItem* item);
    QStringList filterTerms() const;

    FieldRef fieldFromItem(QTreeWidgetItem* item) const;
    bool editField(const FieldRef & field);
    bool writeField(const FieldRef & field, const QByteArray & bytes);
    QString reportText() const;

    QLineEdit* mAddressEdit = nullptr;
    QPushButton* mParseButton = nullptr;
    QPushButton* mFromDumpButton = nullptr;
    QPushButton* mRefreshButton = nullptr;
    QCheckBox* mAutoParseCheckBox = nullptr;
    QLabel* mSummaryLabel = nullptr;
    QLineEdit* mFilterEdit = nullptr;
    QCheckBox* mFilterValuesCheckBox = nullptr;
    QLabel* mFilterStatusLabel = nullptr;
    QTreeWidget* mTree = nullptr;
    QMenu* mFieldMenu = nullptr;
    QAction* mEditAction = nullptr;
    QAction* mFollowAction = nullptr;
    QAction* mCopyValueAction = nullptr;
    QAction* mCopyCommentAction = nullptr;

    pe::Image mImage;
    duint mBase = 0;
    bool mHasImage = false;
    bool mFirstShow = true;
    int mLastRegionNumber = 0;
    bool mAutoParseFromRegion = true;
    bool mFilterActive = false;
    int mFilterMatches = 0;   //fields shown while the filter is active
    int mFilterTotal = 0;     //fields in the whole structure

    QSet<duint> mEditedFields; //fields written by the user (highlighted in the tree)
    QColor mTextColor;
    QColor mEditedColor;
};
