#include "MemoryRegionManager.h"

#include <algorithm>

MemoryRegionManager* MemoryRegionManager::instance()
{
    static MemoryRegionManager* manager = new MemoryRegionManager();
    return manager;
}

int MemoryRegionManager::add(duint start, duint end, const QString & comment)
{
    if(end < start)
        std::swap(start, end);

    MemoryRegion region;
    region.number = mNextNumber++;
    region.start = start;
    region.end = end;
    region.checked = false;
    region.comment = comment;
    mRegions.push_back(region);

    emit changed();
    return region.number;
}

bool MemoryRegionManager::remove(int number)
{
    for(int i = 0; i < mRegions.size(); i++)
    {
        if(mRegions[i].number == number)
        {
            mRegions.remove(i);
            emit changed();
            return true;
        }
    }
    return false;
}

void MemoryRegionManager::clear()
{
    if(mRegions.isEmpty())
        return;
    mRegions.clear();
    emit changed();
}

void MemoryRegionManager::setChecked(int number, bool checked)
{
    for(auto & region : mRegions)
    {
        if(region.number == number)
        {
            if(region.checked == checked)
                return;
            region.checked = checked;
            emit changed();
            return;
        }
    }
}

void MemoryRegionManager::checkAll(bool checked)
{
    bool modified = false;
    for(auto & region : mRegions)
    {
        if(region.checked != checked)
        {
            region.checked = checked;
            modified = true;
        }
    }
    if(modified)
        emit changed();
}

void MemoryRegionManager::setComment(int number, const QString & comment)
{
    for(auto & region : mRegions)
    {
        if(region.number == number)
        {
            if(region.comment == comment)
                return;
            region.comment = comment;
            emit changed();
            return;
        }
    }
}

const MemoryRegion* MemoryRegionManager::find(int number) const
{
    for(const auto & region : mRegions)
    {
        if(region.number == number)
            return &region;
    }
    return nullptr;
}

const MemoryRegion* MemoryRegionManager::findContaining(duint address) const
{
    return findIntersecting(address, address);
}

const MemoryRegion* MemoryRegionManager::findIntersecting(duint start, duint end) const
{
    if(end < start)
        std::swap(start, end);
    for(const auto & region : mRegions)
    {
        if(start <= region.end && end >= region.start)
            return &region;
    }
    return nullptr;
}

QVector<MemoryRegion> MemoryRegionManager::regions() const
{
    QVector<MemoryRegion> result = mRegions;
    std::sort(result.begin(), result.end(), [](const MemoryRegion & a, const MemoryRegion & b)
    {
        return a.number < b.number;
    });
    return result;
}

int MemoryRegionManager::checkedCount() const
{
    int result = 0;
    for(const auto & region : mRegions)
    {
        if(region.checked)
            result++;
    }
    return result;
}
