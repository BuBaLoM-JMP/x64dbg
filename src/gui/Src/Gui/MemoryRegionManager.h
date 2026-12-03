#pragma once

#include <QObject>
#include <QVector>
#include <QString>

#include "Imports.h"

//A memory region selected by the user in the hex dump view (Alt+Left click).
struct MemoryRegion
{
    int number = 0;         //stable, unique number of the region (shown to the user)
    duint start = 0;        //first byte of the region (inclusive)
    duint end = 0;          //last byte of the region (inclusive)
    bool checked = false;   //whether the region is selected for export
    QString comment;        //user comment

    duint size() const
    {
        return end >= start ? duint(end - start + 1) : 0;
    }
};

//Process-wide (in-memory) storage of all user defined memory regions.
//The regions survive switching tabs and view changes and are only cleared
//when the user explicitly removes them (or on application exit).
class MemoryRegionManager : public QObject
{
    Q_OBJECT
public:
    static MemoryRegionManager* instance();

    //Creates a new region and returns its number. The order of start/end does not matter.
    int add(duint start, duint end, const QString & comment = QString());
    //Removes the region with the given number. Returns false if it does not exist.
    bool remove(int number);
    //Removes all regions.
    void clear();
    void setChecked(int number, bool checked);
    void checkAll(bool checked);
    void setComment(int number, const QString & comment);

    const MemoryRegion* find(int number) const;
    //Returns the region that contains the given address or nullptr.
    const MemoryRegion* findContaining(duint address) const;
    //Returns the region that intersects [start, end] or nullptr.
    const MemoryRegion* findIntersecting(duint start, duint end) const;
    //Returns all regions sorted by their number.
    QVector<MemoryRegion> regions() const;

    int count() const
    {
        return mRegions.size();
    }

    int checkedCount() const;

signals:
    //Emitted after any change of the region list. The widgets showing the list
    //re-read the data from this manager.
    void changed();

private:
    MemoryRegionManager() = default;

    QVector<MemoryRegion> mRegions;
    int mNextNumber = 1;
};
