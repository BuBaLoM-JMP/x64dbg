#pragma once

#include <QWidget>

class ScriptEditorPrivate;

class ScriptEditor : public QWidget
{
    Q_OBJECT
public:
    explicit ScriptEditor(QWidget* parent = nullptr);
    ~ScriptEditor() override;

    // Returns false when the user cancelled closing a modified document.
    bool requestClose();

public slots:
    void newFile();
    void openFile();
    void saveFile();
    void saveFileAs();
    void runScript();

private:
    ScriptEditorPrivate* d;
};
