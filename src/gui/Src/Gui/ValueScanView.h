#pragma once

#include <QWidget>
#include <QVector>
#include "Imports.h"

class QCheckBox;
class QComboBox;
class QLineEdit;
class QLabel;
class QTableWidget;
class QPushButton;

class ValueScanView : public QWidget
{
    Q_OBJECT
public:
    explicit ValueScanView(QWidget* parent = nullptr);

signals:
    void navigateToAddress(duint address);

private slots:
    void firstScan();
    void nextScan();
    void resetScan();
    void refreshResults();
    void resultDoubleClicked(int row, int column);
    void resultContextMenu(const QPoint& pos);

private:
    enum class ValueType
    {
        Byte,
        Word,
        Dword,
        Qword,
        Float,
        Double
    };

    enum class ScanCondition
    {
        Exact,
        Changed,
        Unchanged,
        Increased,
        Decreased,
        GreaterThan,
        LessThan
    };

    struct Candidate
    {
        duint address;
        quint64 previousBits;
    };

    int valueSize() const;
    ValueType valueType() const;
    ScanCondition scanCondition() const;
    bool isFloatingType() const;
    bool isSigned() const;
    bool parseText(const QString& raw, quint64& bits) const;
    bool parseInput(quint64& bits) const;
    double numericValue(quint64 bits) const;
    qint64 signExtend(quint64 bits) const;
    int compareValues(quint64 a, quint64 b) const;
    QString formatValue(quint64 bits) const;
    QString scopeArgument() const;
    void buildPattern(quint64 bits, QString& pattern) const;
    void updateResults();
    void setStatus(const QString& message);

    QComboBox* mValueType;
    QComboBox* mCondition;
    QComboBox* mScope;
    QCheckBox* mSigned;
    QCheckBox* mAligned;
    QLineEdit* mValue;
    QTableWidget* mResults;
    QLabel* mStatus;
    QPushButton* mFirstScan;
    QPushButton* mNextScan;
    QPushButton* mRefresh;
    QVector<Candidate> mCandidates;
    bool mHasScan = false;
    int mScanType = -1;
    bool mScanSigned = false;
};
