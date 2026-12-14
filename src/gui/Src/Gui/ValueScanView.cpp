#include "ValueScanView.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLocale>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QTableWidget>
#include <QVBoxLayout>
#include <cstring>
#include "Bridge.h"
#include "StringUtil.h"

namespace
{
    constexpr int MaxCandidates = 5000;
}

ValueScanView::ValueScanView(QWidget* parent)
    : QWidget(parent),
      mValueType(new QComboBox(this)),
      mCondition(new QComboBox(this)),
      mScope(new QComboBox(this)),
      mSigned(new QCheckBox(tr("Signed"), this)),
      mAligned(new QCheckBox(tr("Aligned"), this)),
      mValue(new QLineEdit(this)),
      mResults(new QTableWidget(this)),
      mStatus(new QLabel(this)),
      mFirstScan(new QPushButton(tr("First Scan"), this)),
      mNextScan(new QPushButton(tr("Next Scan"), this)),
      mRefresh(new QPushButton(tr("Refresh"), this))
{
    setWindowTitle(tr("Value Scan"));

    auto* controls = new QHBoxLayout();
    controls->addWidget(new QLabel(tr("Value type:"), this));
    mValueType->addItems({tr("Byte"), tr("2 Bytes"), tr("4 Bytes"), tr("8 Bytes"), tr("Float"), tr("Double")});
    controls->addWidget(mValueType);
    controls->addWidget(new QLabel(tr("Scan type:"), this));
    mCondition->addItems({tr("Exact value"), tr("Changed"), tr("Unchanged"), tr("Increased"), tr("Decreased"), tr("Greater than"), tr("Less than")});
    controls->addWidget(mCondition);
    controls->addWidget(new QLabel(tr("Value:"), this));
    mValue->setPlaceholderText(tr("e.g. 100 or 0x64"));
    controls->addWidget(mValue, 1);
    controls->addWidget(mFirstScan);
    controls->addWidget(mNextScan);
    auto* reset = new QPushButton(tr("New Scan"), this);
    controls->addWidget(reset);

    // The memory scope is passed straight to the engine's findallmem (..., user|system|module),
    // the signed/alignment options only change how the candidates are interpreted and filtered.
    auto* options = new QHBoxLayout();
    options->addWidget(new QLabel(tr("Memory scope:"), this));
    mScope->addItems({tr("All memory"), tr("User modules"), tr("System modules"), tr("All modules")});
    options->addWidget(mScope);
    options->addWidget(mSigned);
    options->addWidget(mAligned);
    options->addWidget(mRefresh);
    options->addStretch(1);

    mResults->setColumnCount(2);
    mResults->setHorizontalHeaderLabels({tr("Address"), tr("Value")});
    mResults->horizontalHeader()->setStretchLastSection(true);
    mResults->setSelectionBehavior(QAbstractItemView::SelectRows);
    mResults->setSelectionMode(QAbstractItemView::SingleSelection);
    mResults->setEditTriggers(QAbstractItemView::NoEditTriggers);
    mResults->setAlternatingRowColors(true);
    mResults->setContextMenuPolicy(Qt::CustomContextMenu);
    mStatus->setWordWrap(true);

    // Stable accessible names: they make the tab usable with a screen reader and
    // give UI automation tests a reliable handle on every control.
    mValueType->setAccessibleName(tr("Value type"));
    mCondition->setAccessibleName(tr("Scan type"));
    mValue->setAccessibleName(tr("Scan value"));
    mResults->setAccessibleName(tr("Scan results"));
    mFirstScan->setAccessibleName(tr("First Scan"));
    mNextScan->setAccessibleName(tr("Next Scan"));
    mRefresh->setAccessibleName(tr("Refresh results"));
    reset->setAccessibleName(tr("New Scan"));
    mScope->setAccessibleName(tr("Memory scope"));
    mSigned->setAccessibleName(tr("Signed values"));
    mAligned->setAccessibleName(tr("Aligned addresses only"));
    // The status label keeps its text as the accessible name: it is the state of
    // the last scan, which both the screen reader and the UI test read back.

    auto* layout = new QVBoxLayout(this);
    layout->addLayout(controls);
    layout->addLayout(options);
    layout->addWidget(mResults, 1);
    layout->addWidget(mStatus);

    connect(mFirstScan, &QPushButton::clicked, this, &ValueScanView::firstScan);
    connect(mNextScan, &QPushButton::clicked, this, &ValueScanView::nextScan);
    connect(reset, &QPushButton::clicked, this, &ValueScanView::resetScan);
    connect(mRefresh, &QPushButton::clicked, this, &ValueScanView::refreshResults);
    connect(mResults, &QTableWidget::cellDoubleClicked, this, &ValueScanView::resultDoubleClicked);
    connect(mResults, &QTableWidget::customContextMenuRequested, this, &ValueScanView::resultContextMenu);
    connect(mValue, &QLineEdit::returnPressed, this, [this]()
    {
        // Enter continues an existing scan (Cheat Engine behaviour), otherwise it starts one.
        if(mHasScan && mNextScan->isEnabled())
            nextScan();
        else
            firstScan();
    });
    // The signed interpretation changes what the stored candidate bits mean, so a
    // running scan must be restarted - same guard as for the value type itself.
    connect(mSigned, &QCheckBox::toggled, this, [this](bool)
    {
        if(mHasScan)
            setStatus(tr("Signed interpretation changed. Start a new scan to avoid interpreting old results incorrectly."));
    });
    mNextScan->setEnabled(false);
    mRefresh->setEnabled(false);
    setStatus(tr("Attach to or start a debuggee, then scan its readable committed memory. Double-click a result to open its address in the CPU view."));
}

int ValueScanView::valueSize() const
{
    switch(valueType())
    {
    case ValueType::Byte: return 1;
    case ValueType::Word: return 2;
    case ValueType::Dword: return 4;
    case ValueType::Qword: return 8;
    case ValueType::Float: return sizeof(float);
    case ValueType::Double: return sizeof(double);
    }
    return 4;
}

ValueScanView::ValueType ValueScanView::valueType() const
{
    return static_cast<ValueType>(mValueType->currentIndex());
}

ValueScanView::ScanCondition ValueScanView::scanCondition() const
{
    return static_cast<ScanCondition>(mCondition->currentIndex());
}

bool ValueScanView::isFloatingType() const
{
    return valueType() == ValueType::Float || valueType() == ValueType::Double;
}

bool ValueScanView::isSigned() const
{
    return mSigned->isChecked() && !isFloatingType();
}

bool ValueScanView::parseText(const QString& raw, quint64& bits) const
{
    const QString text = raw.trimmed();
    if(text.isEmpty())
        return false;
    if(valueType() == ValueType::Float)
    {
        bool ok = false;
        const float number = text.toFloat(&ok);
        if(!ok)
            return false;
        std::memcpy(&bits, &number, sizeof(number));
        return true;
    }
    if(valueType() == ValueType::Double)
    {
        bool ok = false;
        const double number = text.toDouble(&ok);
        if(!ok)
            return false;
        std::memcpy(&bits, &number, sizeof(number));
        return true;
    }
    if(isSigned())
    {
        bool ok = false;
        const qint64 number = text.toLongLong(&ok, 0);
        if(!ok)
            return false;
        const int size = valueSize();
        if(size < 8)
        {
            const qint64 low = -(qint64(1) << (size * 8 - 1));
            const qint64 high = (qint64(1) << (size * 8 - 1)) - 1;
            if(number < low || number > high)
                return false;
        }
        bits = static_cast<quint64>(number);
        if(size < 8)
            bits &= (quint64(1) << (size * 8)) - 1;
        return true;
    }
    bool ok = false;
    const auto number = text.toULongLong(&ok, 0);
    if(!ok)
        return false;
    if(valueSize() < 8 && number > ((quint64(1) << (valueSize() * 8)) - 1))
        return false;
    bits = number;
    return true;
}

bool ValueScanView::parseInput(quint64& bits) const
{
    return parseText(mValue->text(), bits);
}

qint64 ValueScanView::signExtend(quint64 bits) const
{
    const int size = valueSize();
    quint64 value = bits;
    if(size < 8 && (value >> (size * 8 - 1)) & 1)
        value |= (~quint64(0) << (size * 8));
    qint64 result = 0;
    std::memcpy(&result, &value, sizeof(result));
    return result;
}

int ValueScanView::compareValues(quint64 a, quint64 b) const
{
    if(isFloatingType())
    {
        const double da = numericValue(a);
        const double db = numericValue(b);
        if(da < db)
            return -1;
        if(da > db)
            return 1;
        return 0;
    }
    if(isSigned())
    {
        const qint64 sa = signExtend(a);
        const qint64 sb = signExtend(b);
        if(sa < sb)
            return -1;
        if(sa > sb)
            return 1;
        return 0;
    }
    if(a < b)
        return -1;
    if(a > b)
        return 1;
    return 0;
}

QString ValueScanView::formatValue(quint64 bits) const
{
    if(isFloatingType())
        return QString::number(numericValue(bits), 'g', 12);
    if(isSigned())
        return QString::number(signExtend(bits));
    return QString::number(bits);
}

QString ValueScanView::scopeArgument() const
{
    // findallmem's fourth argument: "", "user", "system" or "module".
    static const char* scopes[] = { "", ", user", ", system", ", module" };
    const int index = qBound(0, mScope->currentIndex(), 3);
    return QLatin1String(scopes[index]);
}

double ValueScanView::numericValue(quint64 bits) const
{
    switch(valueType())
    {
    case ValueType::Float:
    {
        float value;
        std::memcpy(&value, &bits, sizeof(value));
        return value;
    }
    case ValueType::Double:
    {
        double value;
        std::memcpy(&value, &bits, sizeof(value));
        return value;
    }
    default:
        return static_cast<double>(bits);
    }
}

void ValueScanView::buildPattern(quint64 bits, QString& pattern) const
{
    const int size = valueSize();
    pattern.clear();
    for(int i = 0; i < size; ++i)
    {
        if(i)
            pattern += QLatin1Char(' ');
        pattern += QStringLiteral("%1").arg((bits >> (i * 8)) & 0xFF, 2, 16, QLatin1Char('0')).toUpper();
    }
}

void ValueScanView::firstScan()
{
    quint64 target = 0;
    if(!parseInput(target))
    {
        setStatus(tr("Enter a valid value for the selected type."));
        return;
    }
    if(!DbgIsDebugging())
    {
        setStatus(tr("Start or attach to a debuggee before scanning memory."));
        return;
    }
    if(DbgIsRunning())
    {
        setStatus(tr("Pause the debuggee before scanning memory."));
        return;
    }

    QString pattern;
    buildPattern(target, pattern);
    mCandidates.clear();
    mHasScan = true;
    mScanType = static_cast<int>(valueType());
    mScanSigned = isSigned();
    mNextScan->setEnabled(false);
    mRefresh->setEnabled(false);
    mFirstScan->setEnabled(false);
    setStatus(tr("Scanning process memory with x64dbg's optimized pattern search…"));
    if(!DbgCmdExecDirect(QStringLiteral("findallmem 0, %1, &data&%2").arg(pattern, scopeArgument()).toUtf8().constData()))
    {
        mHasScan = false;
        mFirstScan->setEnabled(true);
        setStatus(tr("The debugger could not start the optimized pattern scan."));
        return;
    }

    // findallmem stores its match count in $result; that is the true total even
    // when the candidate list is capped below at MaxCandidates.
    const int totalMatches = static_cast<int>(DbgValFromString("$result"));
    const int resultCount = qMin(GuiReferenceGetRowCount(), MaxCandidates);
    const bool alignedOnly = mAligned->isChecked();
    const duint alignment = static_cast<duint>(valueSize());
    mCandidates.reserve(resultCount);
    for(int row = 0; row < resultCount; ++row)
    {
        char* text = GuiReferenceGetCellContent(row, 0);
        if(!text)
            continue;
        bool ok = false;
        const duint address = QString::fromUtf8(text).toULongLong(&ok, 16);
        BridgeFree(text);
        if(!ok)
            continue;
        if(alignedOnly && alignment > 1 && address % alignment != 0)
            continue;
        quint64 current = 0;
        if(!DbgMemRead(address, reinterpret_cast<unsigned char*>(&current), valueSize()))
            continue;
        mCandidates.push_back({address, current});
    }
    updateResults();
    mFirstScan->setEnabled(true);
    mNextScan->setEnabled(!mCandidates.isEmpty());
    mRefresh->setEnabled(!mCandidates.isEmpty());
    QString capped;
    if(totalMatches > MaxCandidates)
        capped = tr(" The engine found %1 match(es); only the first %2 are kept - the engine cap is \"setmaxfindresult\".").arg(QLocale().toString(totalMatches), MaxCandidates);
    else if(totalMatches > mCandidates.size())
        capped = tr(" The engine found %1 match(es); %2 are shown after the aligned filter.").arg(QLocale().toString(totalMatches), QLocale().toString(mCandidates.size()));
    setStatus(tr("First scan complete using x64dbg's optimized pattern engine: %1 result(s).%2")
              .arg(QLocale().toString(mCandidates.size()))
              .arg(capped));
}

void ValueScanView::nextScan()
{
    if(!mHasScan)
    {
        setStatus(tr("Run First Scan before filtering results."));
        return;
    }
    if(DbgIsRunning())
    {
        setStatus(tr("Pause the debuggee before scanning memory."));
        return;
    }
    if(mScanType != static_cast<int>(valueType()))
    {
        setStatus(tr("The value type changed. Start a new scan to avoid interpreting old results incorrectly."));
        return;
    }
    if(mScanSigned != isSigned())
    {
        setStatus(tr("Signed interpretation changed. Start a new scan to avoid interpreting old results incorrectly."));
        return;
    }

    quint64 target = 0;
    const ScanCondition condition = scanCondition();
    const bool needsValue = condition == ScanCondition::Exact || condition == ScanCondition::GreaterThan || condition == ScanCondition::LessThan;
    if(needsValue && !parseInput(target))
    {
        setStatus(tr("Enter a valid value for the selected type."));
        return;
    }
    int writeIndex = 0;
    for(int i = 0; i < mCandidates.size(); ++i)
    {
        Candidate candidate = mCandidates[i];
        quint64 current = 0;
        if(!DbgMemRead(candidate.address, reinterpret_cast<unsigned char*>(&current), valueSize()))
            continue;
        bool keep = false;
        switch(condition)
        {
        case ScanCondition::Exact:
            // Exact scans compare raw bits, including NaN payloads and signed zero.
            keep = current == target;
            break;
        case ScanCondition::Changed: keep = current != candidate.previousBits; break;
        case ScanCondition::Unchanged: keep = current == candidate.previousBits; break;
        case ScanCondition::Increased: keep = compareValues(current, candidate.previousBits) > 0; break;
        case ScanCondition::Decreased: keep = compareValues(current, candidate.previousBits) < 0; break;
        case ScanCondition::GreaterThan: keep = compareValues(current, target) > 0; break;
        case ScanCondition::LessThan: keep = compareValues(current, target) < 0; break;
        }
        if(keep)
        {
            candidate.previousBits = current;
            mCandidates[writeIndex++] = candidate;
        }
    }
    mCandidates.resize(writeIndex);
    updateResults();
    mRefresh->setEnabled(!mCandidates.isEmpty());
    setStatus(tr("Next scan complete: %1 result(s) remain.").arg(QLocale().toString(mCandidates.size())));
}

void ValueScanView::resetScan()
{
    mCandidates.clear();
    mHasScan = false;
    mScanType = static_cast<int>(valueType());
    mScanSigned = isSigned();
    mResults->setRowCount(0);
    mNextScan->setEnabled(false);
    mRefresh->setEnabled(false);
    setStatus(tr("Scan reset. Choose a type, enter a value, and run First Scan."));
}

void ValueScanView::refreshResults()
{
    if(mCandidates.isEmpty())
    {
        setStatus(tr("Run a scan first, then Refresh re-reads the listed values without filtering."));
        return;
    }
    if(!DbgIsDebugging() || DbgIsRunning())
    {
        setStatus(tr("Pause the debuggee before refreshing the results."));
        return;
    }
    int read = 0;
    for(auto& candidate : mCandidates)
    {
        quint64 current = 0;
        if(DbgMemRead(candidate.address, reinterpret_cast<unsigned char*>(&current), valueSize()))
        {
            candidate.previousBits = current;
            ++read;
        }
    }
    updateResults();
    setStatus(tr("Results refreshed: %1 of %2 value(s) re-read.").arg(QLocale().toString(read), QLocale().toString(mCandidates.size())));
}

void ValueScanView::updateResults()
{
    mResults->setUpdatesEnabled(false);
    const int count = qMin(mCandidates.size(), 10000);
    mResults->setRowCount(count);
    for(int row = 0; row < count; ++row)
    {
        const Candidate& candidate = mCandidates.at(row);
        auto* address = new QTableWidgetItem(ToPtrString(candidate.address));
        address->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(candidate.address));
        mResults->setItem(row, 0, address);
        mResults->setItem(row, 1, new QTableWidgetItem(formatValue(candidate.previousBits)));
    }
    mResults->setUpdatesEnabled(true);
    if(mCandidates.size() > count)
        mStatus->setText(tr("Showing first %1 of %2 results; use Next Scan to narrow the list.").arg(count).arg(QLocale().toString(mCandidates.size())));
}

void ValueScanView::setStatus(const QString& message)
{
    mStatus->setText(message);
}

void ValueScanView::resultDoubleClicked(int row, int column)
{
    Q_UNUSED(column);
    if(row >= 0 && row < mCandidates.size())
        emit navigateToAddress(mCandidates.at(row).address);
}

void ValueScanView::resultContextMenu(const QPoint& pos)
{
    const int row = mResults->rowAt(pos.y());
    if(row < 0 || row >= mCandidates.size())
        return;
    mResults->selectRow(row);
    Candidate& candidate = mCandidates[row];

    QMenu menu(this);
    auto* goTo = menu.addAction(tr("Go to address"));
    auto* copyAddress = menu.addAction(tr("Copy address"));
    auto* copyValue = menu.addAction(tr("Copy value"));
    menu.addSeparator();
    auto* editValue = menu.addAction(tr("Edit value…"));
    auto* chosen = menu.exec(mResults->viewport()->mapToGlobal(pos));
    if(chosen == goTo)
    {
        emit navigateToAddress(candidate.address);
    }
    else if(chosen == copyAddress)
    {
        QGuiApplication::clipboard()->setText(ToPtrString(candidate.address));
    }
    else if(chosen == copyValue)
    {
        QGuiApplication::clipboard()->setText(formatValue(candidate.previousBits));
    }
    else if(chosen == editValue)
    {
        bool ok = false;
        const QString input = QInputDialog::getText(this, tr("Edit value"),
                                                    tr("Value at %1:").arg(ToPtrString(candidate.address)),
                                                    QLineEdit::Normal, formatValue(candidate.previousBits), &ok);
        if(!ok)
            return;
        quint64 bits = 0;
        if(!parseText(input, bits))
        {
            setStatus(tr("Enter a valid value for the selected type."));
            return;
        }
        if(!DbgMemWrite(candidate.address, &bits, valueSize()))
        {
            setStatus(tr("Unable to write the value at %1.").arg(ToPtrString(candidate.address)));
            return;
        }
        candidate.previousBits = bits;
        GuiUpdatePatches();
        updateResults();
        setStatus(tr("Value at %1 set to %2.").arg(ToPtrString(candidate.address), formatValue(bits)));
    }
}
