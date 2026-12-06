/**
@file database.cpp

@brief Implements runtime database saving and loading.
*/

#include "lz4/lz4file.h"
#include "lz4/lz4file_memory.h"
#include "jansson/json_parallel.h"

#include <cstdlib>
#include <string>
#include <vector>
#include "console.h"
#include "breakpoint.h"
#include "patches.h"
#include "comment.h"
#include "label.h"
#include "bookmark.h"
#include "function.h"
#include "loop.h"
#include "watch.h"
#include "commandline.h"
#include "database.h"
#include "threading.h"
#include "filehelper.h"
#include "xrefs.h"
#include "TraceRecord.h"
#include "encodemap.h"
#include "plugin_loader.h"
#include "argument.h"
#include "filemap.h"
#include "debugger.h"
#include "stringformat.h"
#include "addresscolor.h"
#include "database_profiler.h"

/**
\brief Directory where program databases are stored (usually in \db). UTF-8 encoding.
*/
char dbbasepath[deflen];

/**
\brief The hash of the debuggee stored in the database
*/
duint dbhash = 0;

/**
\brief Path of the current program database. UTF-8 encoding.
*/
char dbpath[deflen];

/**
\brief Size of a file in bytes, 0 when the file cannot be opened (used by the DB profiler).
*/
static uint64_t dbFileSize(const WString & pathW)
{
    auto hFile = CreateFileW(pathW.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    if(hFile == INVALID_HANDLE_VALUE)
        return 0;
    LARGE_INTEGER size = {};
    if(!GetFileSizeEx(hFile, &size))
        size.QuadPart = 0;
    CloseHandle(hFile);
    return uint64_t(size.QuadPart);
}

/**
\brief Whether the direct (non-jansson) loaders for the big tables are enabled.

Defaults to on. X64DBG_DB_DIRECT_LOAD=0 forces the previous jansson chunk path;
this exists so both paths can be A/B measured in one binary.
*/
static bool dbDirectLoadEnabled()
{
    static const bool enabled = []
    {
        char buffer[16] = "";
        size_t required = 0;
        if(getenv_s(&required, buffer, sizeof(buffer), "X64DBG_DB_DIRECT_LOAD") != 0)
            return true;
        return buffer[0] != '0';
    }();
    return enabled;
}

void DbSave(DbLoadSaveType saveType, const char* dbfile, bool disablecompression)
{
    EXCLUSIVE_ACQUIRE(LockDatabase);

    auto file = dbfile ? dbfile : dbpath;
    auto filename = strrchr(file, '\\');
    auto cmdlinepath = filename ? StringUtils::sprintf("%s%s.cmdline", dbbasepath, filename) : file + String(".cmdline");
    dprintf(QT_TRANSLATE_NOOP("DBG", "Saving database to %s "), file);
    DWORD ticks = GetTickCount();
    DbProfiler::Session dbProfile("save", file);

    // Compression is decided once, before anything is written.
    const bool useCompression = !disablecompression && !settingboolget("Engine", "DisableDatabaseCompression", false);
    auto wdbpath = StringUtils::Utf8ToUtf16(file);

    // What has to be written is not known before serializing (some tables only
    // write themselves when they are non-empty), so the document is streamed into
    // the file and removed again when nothing was added - exactly like the old
    // "empty root -> no database" behaviour.
    bool dumpSuccess = false;
    {
        DbProfiler::Zone zone("save.dump");
        if(!dbfile)
        {
            DbProfiler::Zone backupZone("save.backup");
            CopyFileW(wdbpath.c_str(), (wdbpath + L".bak").c_str(), FALSE); //make a backup
        }

        auto hFile = CreateFileW(wdbpath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
        if(hFile != INVALID_HANDLE_VALUE)
        {
            BufferedWriter bufWriter(hFile);
            DbJsonWriter writer(bufWriter);
            writer.beginObject();

            // Command line
            if(saveType == DbLoadSaveType::CommandLine || saveType == DbLoadSaveType::All)
            {
                DbProfiler::Zone cmdlineZone("save.cmdline");
                CmdLineCacheSave(writer, cmdlinepath);
            }

            if(saveType == DbLoadSaveType::DebugData || saveType == DbLoadSaveType::All)
            {
                AddressColorCacheSave(writer);
                CommentCacheSave(writer);
                LabelCacheSave(writer);
                BookmarkCacheSave(writer);
                FunctionCacheSave(writer);
                ArgumentCacheSave(writer);
                LoopCacheSave(writer);
                XrefCacheSave(writer);
                EncodeMapCacheSave(writer);
                TraceRecord.saveToDb(writer);
                BpCacheSave(writer);
                ModCacheSave(writer);
                WatchCacheSave(writer);

                //save notes
                char* text = nullptr;
                GuiGetDebuggeeNotes(&text);
                if(text)
                {
                    if(writer.beginMember("notes"))
                        writer.value(text);
                    BridgeFree(text);
                }

                //save initialization script
                const char* initscript = dbggetdebuggeeinitscript();
                if(initscript[0] != 0)
                {
                    if(writer.beginMember("initscript"))
                        writer.value(initscript);
                }

                //plugin data
                PLUG_CB_LOADSAVEDB pluginSaveDb;
                // Some plugins may wish to change this value so that all plugins after their plugin will save data into plugin-supplied storage instead of the system's.
                // We back up this value so that the debugger is not fooled by such plugins.
                JSON pluginRoot = json_object();
                pluginSaveDb.root = pluginRoot;
                switch(saveType)
                {
                case DbLoadSaveType::DebugData:
                    pluginSaveDb.loadSaveType = PLUG_DB_LOADSAVE_DATA;
                    break;
                case DbLoadSaveType::All:
                    pluginSaveDb.loadSaveType = PLUG_DB_LOADSAVE_ALL;
                    break;
                default:
                    pluginSaveDb.loadSaveType = 0;
                    break;
                }
                {
                    DbProfiler::Zone pluginsZone("save.plugins");
                    plugincbcall(CBTYPE::CB_SAVEDB, &pluginSaveDb);
                }
                if(json_object_size(pluginRoot) && writer.beginMember("plugins"))
                    writer.value(pluginRoot);
                json_decref(pluginRoot);

                //store the file hash only if other data is saved in the database
                if(dbhash != 0 && writer.memberCount())
                {
                    if(writer.beginMember("hashAlgorithm"))
                        writer.value("murmurhash");
                    if(writer.beginMember("hash"))
                    {
                        JSON hex = json_hex(dbhash);
                        writer.value(hex);
                        json_decref(hex);
                    }
                }
            }

            writer.endObject();
            DbProfiler::add("json.bytes", writer.bytesWritten());
            DbProfiler::meta("json.members", writer.memberCount());
            dumpSuccess = writer.ok();
        }
    }

    if(!dumpSuccess)
    {
        String error = stringformatinline(StringUtils::sprintf("{winerror@%x}", GetLastError()));
        dprintf(QT_TRANSLATE_NOOP("DBG", "\nFailed to write database file !(GetLastError() = %s)\n"), error.c_str());
        return;
    }

    // Nothing but "{}" was written: there is no database to keep.
    if(dbFileSize(wdbpath) <= 2)
    {
        DeleteFileW(wdbpath.c_str());
        DeleteFileW(StringUtils::Utf8ToUtf16(cmdlinepath).c_str());
    }
    else if(useCompression)
    {
        {
            DbProfiler::Zone zone("save.compress");
            DbProfiler::meta("json.size", dbFileSize(wdbpath));
            Lz4FileMemory::CompressFileW(wdbpath.c_str());
        }
        DbProfiler::meta("dd64.size", dbFileSize(wdbpath));
    }
    else
    {
        DbProfiler::meta("dd64.size", dbFileSize(wdbpath));
        DbProfiler::meta("compression.disabled", 1);
    }

    dprintf(QT_TRANSLATE_NOOP("DBG", "%ums\n"), GetTickCount() - ticks);
}

void DbLoad(DbLoadSaveType loadType, const char* dbfile)
{
    EXCLUSIVE_ACQUIRE(LockDatabase);

    auto file = dbfile ? dbfile : dbpath;
    // If the file is "bak", load from database backup instead
    if(_stricmp(file, "bak") == 0)
    {
        String dbpath_backup(dbpath);
        dbpath_backup.append(".bak");
        DbLoad(loadType, dbpath_backup.c_str());
        return;
    }
    // If the file doesn't exist, there is no DB to load
    if(!FileExists(file))
        return;

    if(loadType == DbLoadSaveType::CommandLine)
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "Loading commandline..."));
        String content;
        if(FileHelper::ReadAllText(file + String(".cmdline"), content))
        {
            copyCommandLine(content.c_str());
            return;
        }
    }
    else
        dprintf(QT_TRANSLATE_NOOP("DBG", "Loading database from %s "), file);
    DWORD ticks = GetTickCount();
    DbProfiler::Session dbProfile("load", file);

    // Multi-byte (UTF8) file path converted to UTF16
    WString databasePathW = StringUtils::Utf8ToUtf16(file);

    // Check if we should migrate the breakpoints
    bool migrateBreakpoints = false;
    {
        DbProfiler::Zone zone("load.filetime");
        HANDLE hFile = CreateFileW(databasePathW.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, 0);
        if(hFile != INVALID_HANDLE_VALUE)
        {
            FILETIME written;
            if(GetFileTime(hFile, nullptr, nullptr, &written))
            {
                // On 2023-06-10 the default of the command condition was changed
                SYSTEMTIME smigration = {};
                smigration.wYear = 2023;
                smigration.wMonth = 6;
                smigration.wDay = 10;
                FILETIME migration = {};
                if(SystemTimeToFileTime(&smigration, &migration))
                {
                    if(CompareFileTime(&written, &migration) < 0)
                    {
                        dprintf(QT_TRANSLATE_NOOP("DBG", "(migrating breakpoints) "));
                        migrateBreakpoints = true;
                    }
                }
            }
            CloseHandle(hFile);
        }
    }

    // Read the file into memory, decompressing it into a buffer instead of into the
    // database file itself: the old path rewrote the .dd64 twice (decompress, parse,
    // recompress) and left a decompressed database behind if the process died.
    const bool useCompression = !settingboolget("Engine", "DisableDatabaseCompression", false);
    std::vector<char> dbData;
    LZ4_STATUS lzmaStatus;
    {
        DbProfiler::Zone zone("load.decompress");
        DbProfiler::meta("dd64.size", dbFileSize(databasePathW));
        lzmaStatus = Lz4FileMemory::ReadIntoMemory(databasePathW.c_str(), dbData);
        DbProfiler::meta("json.size", dbData.size());
    }

    if(lzmaStatus == LZ4_FAILED_OPEN_INPUT)
    {
        String error = stringformatinline(StringUtils::sprintf("{winerror@%x}", GetLastError()));
        dprintf(QT_TRANSLATE_NOOP("DBG", "\nFailed to read database file !(GetLastError() = %s)\n"), error.c_str());
        return;
    }

    // Check return code
    if(useCompression && lzmaStatus != LZ4_SUCCESS && lzmaStatus != LZ4_INVALID_ARCHIVE)
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "\nInvalid database file!"));
        return;
    }

    // Deserialize JSON and validate.
    //
    // The two largest tables (functions and xrefs) are *not* parsed here: they are
    // kept in the document buffer and streamed chunk by chunk after the small
    // tables are loaded, so the tree of a multi-million-record table never exists
    // as a whole. That tree was both the peak memory (gigabytes for a database of
    // ~3 million xrefs) and a multi-second cost to build and to free.
    static const char* const streamedTables[] = { "functions", "autofunctions", "xrefs" };
    JSON root;
    JsonParallel::Document document;
    bool streamed = false;
    {
        DbProfiler::Zone zone("load.parse");
        root = document.parse(dbData.data(), dbData.size(), streamedTables, _countof(streamedTables));
        if(root)
        {
            streamed = true;
            DbProfiler::meta("json.streamed", 1);
        }
        else
        {
            // Fall back to the whole-document parse (also covers documents that do
            // not have the expected shape).
            DbProfiler::meta("json.streamed", 0);
            JsonParallel::Stats jsonStats;
            root = JsonParallel::load(dbData.data(), dbData.size(), &jsonStats);
            if(!root)
            {
                DbProfiler::meta("json.parallel", 0);
                root = json_loadb(dbData.data(), dbData.size(), 0, 0);
            }
            else
            {
                DbProfiler::add("json.chunks", jsonStats.chunks);
                DbProfiler::meta("json.threads", jsonStats.threads);
                DbProfiler::meta("json.parallelBytes", jsonStats.parallelBytes);
                DbProfiler::meta("json.serialBytes", jsonStats.serialBytes);
            }
        }
    }

    if(!root)
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "\nInvalid database file (JSON)!"));
        return;
    }

    // The document buffer must stay alive while the streamed tables are consumed;
    // in the fallback path nothing references it any more.
    if(!streamed)
    {
        dbData.clear();
        dbData.shrink_to_fit();
    }

    // Load only command line
    if(loadType == DbLoadSaveType::CommandLine || loadType == DbLoadSaveType::All)
    {
        DbProfiler::Zone zone("load.cmdline");
        CmdLineCacheLoad(root);
    }

    if(loadType == DbLoadSaveType::DebugData || loadType == DbLoadSaveType::All)
    {
        auto hashalgo = json_string_value(json_object_get(root, "hashAlgorithm"));
        if(hashalgo && strcmp(hashalgo, "murmurhash") == 0) //Checking checksum of the debuggee.
            dbhash = duint(json_hex_value(json_object_get(root, "hash")));
        else
            dbhash = 0;

        // Finally load all structures
        AddressColorCacheLoad(root);
        CommentCacheLoad(root);
        LabelCacheLoad(root);
        BookmarkCacheLoad(root);
        if(!streamed)
            FunctionCacheLoad(root); // the streaming path loads it below
        ArgumentCacheLoad(root);
        LoopCacheLoad(root);
        if(!streamed)
            XrefCacheLoad(root); // the streaming path loads it below
        EncodeMapCacheLoad(root);
        {
            DbProfiler::TableScope profile("tracerecord");
            TraceRecord.loadFromDb(root);
            profile.entries(json_object_size(json_object_get(root, "tracerecord")));
        }
        {
            DbProfiler::TableScope profile("breakpoints");
            BpCacheLoad(root, migrateBreakpoints);
            profile.entries(json_array_size(json_object_get(root, "breakpoints")));
        }
        ModCacheLoad(root);
        WatchCacheLoad(root);

        // Load notes
        const char* text = json_string_value(json_object_get(root, "notes"));
        GuiSetDebuggeeNotes(text);

        // Initialization script
        text = json_string_value(json_object_get(root, "initscript"));
        dbgsetdebuggeeinitscript(text);

        // Plugins
        JSON pluginRoot = json_object_get(root, "plugins");
        if(pluginRoot)
        {
            PLUG_CB_LOADSAVEDB pluginLoadDb;
            pluginLoadDb.root = pluginRoot;
            switch(loadType)
            {
            case DbLoadSaveType::DebugData:
                pluginLoadDb.loadSaveType = PLUG_DB_LOADSAVE_DATA;
                break;
            case DbLoadSaveType::All:
                pluginLoadDb.loadSaveType = PLUG_DB_LOADSAVE_ALL;
                break;
            default:
                pluginLoadDb.loadSaveType = 0;
                break;
            }
            DbProfiler::Zone zone("load.plugins");
            plugincbcall(CB_LOADDB, &pluginLoadDb);
        }

        // The two big tables: parsed and deserialized chunk by chunk, so only a few
        // chunks are alive at any time.
        if(streamed)
        {
            JsonParallel::Stats jsonStats;
            {
                DbProfiler::Zone zone("load.stream.functions");
                DbCallbackBatcher batcher(true);
                bool ok = dbDirectLoadEnabled() && FunctionCacheLoadDirect(document, &jsonStats);
                if(ok)
                {
                    DbProfiler::meta("json.directFunctions", 1);
                }
                else
                {
                    // Direct parsing is strict; any deviation reloads both tables
                    // through jansson (entries already inserted are overwritten).
                    DbProfiler::meta("json.directFunctions", 0);
                    ok = document.forEachChunk("autofunctions", [](JSON jsonValues)
                    {
                        FunctionCacheLoadArray(jsonValues);
                        return true;
                    }, &jsonStats)
                                 && document.forEachChunk("functions", [](JSON jsonValues)
                    {
                        FunctionCacheLoadArray(jsonValues);
                        return true;
                    }, &jsonStats);
                }
                if(!ok)
                    dputs(QT_TRANSLATE_NOOP("DBG", "\nFailed to load the function table!"));
            }
            {
                DbProfiler::Zone zone("load.stream.xrefs");
                DbCallbackBatcher batcher(true);
                bool ok = dbDirectLoadEnabled() && XrefCacheLoadDirect(document, &jsonStats);
                if(ok)
                {
                    DbProfiler::meta("json.directXrefs", 1);
                }
                else
                {
                    DbProfiler::meta("json.directXrefs", 0);
                    ok = document.forEachChunk("xrefs", [](JSON jsonValues)
                    {
                        XrefCacheLoadArray(jsonValues);
                        return true;
                    }, &jsonStats, [](size_t count)
                    {
                        XrefPrepareForLoad(count);
                    });
                }
                if(!ok)
                    dputs(QT_TRANSLATE_NOOP("DBG", "\nFailed to load the cross-reference table!"));
            }
            DbProfiler::add("json.chunks", jsonStats.chunks);
            DbProfiler::meta("json.threads", jsonStats.threads);
            DbProfiler::meta("json.parallelBytes", jsonStats.parallelBytes);
        }
    }

    // Free root (for the small tables; the streamed ones were already released).
    {
        DbProfiler::Zone zone("load.freeJson");
        json_decref(root);
    }

    // The document buffer is no longer needed.
    dbData.clear();
    dbData.shrink_to_fit();

    if(loadType != DbLoadSaveType::CommandLine)
        dprintf(QT_TRANSLATE_NOOP("DBG", "%ums\n"), GetTickCount() - ticks);
}

void DbClose()
{
    DbSave(DbLoadSaveType::All);
    DbClear(true);
}

void DbClear(bool terminating)
{
    DbProfiler::Session dbProfile("clear", dbpath);
    AddressColorClear(terminating);
    CommentClear(terminating);
    LabelClear(terminating);
    BookmarkClear(terminating);
    FunctionClear(terminating);
    ArgumentClear(terminating);
    LoopClear(terminating);
    XrefClear(terminating);
    EncodeMapClear(terminating);
    TraceRecord.clear();
    BpClear(terminating);
    ModCacheClear(terminating);
    WatchClear(terminating);
    GuiSetDebuggeeNotes("");

    if(terminating)
    {
        PatchClear();
        dbhash = 0;
    }
}

void DbSetPath(const char* Directory, const char* ModulePath)
{
    EXCLUSIVE_ACQUIRE(LockDatabase);

    // Initialize directory only if it was supplied
    if(Directory)
    {
        ASSERT_TRUE(strlen(Directory) > 0);

        // Copy to global
        strcpy_s(dbbasepath, Directory);

        // Create directory
        if(!CreateDirectoryW(StringUtils::Utf8ToUtf16(Directory).c_str(), nullptr))
        {
            if(GetLastError() != ERROR_ALREADY_EXISTS)
            {
                String error = stringformatinline(StringUtils::sprintf("{winerror@%x}", GetLastError()));
                dprintf(QT_TRANSLATE_NOOP("DBG", "Warning: Failed to create database folder '%s'. GetLastError() = %s\n"), Directory, error.c_str());
            }
        }
    }

    // The database file path may be relative (dbbasepath) or a full path
    if(ModulePath)
    {
        ASSERT_TRUE(strlen(ModulePath) > 0);

#ifdef _WIN64
        const char* dbType = "dd64";
#else
        const char* dbType = "dd32";
#endif // _WIN64

        // Get the module name and directory
        char dbName[deflen];
        char fileDir[deflen];
        {
            // Dir <- file path
            strcpy_s(fileDir, ModulePath);

            // Find the last instance of a path delimiter (slash)
            char* fileStart = strrchr(fileDir, '\\');

            if(fileStart)
            {
                strcpy_s(dbName, fileStart + 1);
                fileStart[0] = '\0';
            }
            else
            {
                // Directory or file with no extension
                strcpy_s(dbName, fileDir);
            }
        }

        auto checkWritable = [](const char* fileDir)
        {
            auto testfile = StringUtils::Utf8ToUtf16(StringUtils::sprintf("%s\\%X.x64dbg", fileDir, GetTickCount()));
            auto hFile = CreateFileW(testfile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, 0, nullptr);
            if(hFile == INVALID_HANDLE_VALUE)
            {
                String error = stringformatinline(StringUtils::sprintf("{winerror@%x}", GetLastError()));
                dprintf(QT_TRANSLATE_NOOP("DBG", "Cannot write to the program directory (GetLastError() = %s), try running x64dbg as admin...\n"), error.c_str());
                return false;
            }
            CloseHandle(hFile);
            DeleteFileW(testfile.c_str());
            return true;
        };

        if(settingboolget("Engine", "SaveDatabaseInProgramDirectory", false) && checkWritable(fileDir))
        {
            // Absolute path in the program directory
            sprintf_s(dbpath, "%s\\%s.%s", fileDir, dbName, dbType);
        }
        else
        {
            // Relative path in debugger directory
            sprintf_s(dbpath, "%s\\%s.%s", dbbasepath, dbName, dbType);
        }

        dprintf(QT_TRANSLATE_NOOP("DBG", "Database file: %s\n"), dbpath);
    }
}

/**
\brief Warn the user if the hash in the database and the executable mismatch.
*/
bool DbCheckHash(duint currentHash)
{
    if(dbhash != 0 && currentHash != 0 && dbhash != currentHash)
    {
        dputs(QT_TRANSLATE_NOOP("DBG", "WARNING: The database has a checksum that is different from the module you are debugging. It is possible that your debuggee has been modified since last session. The content of this database may be incorrect."));
        dbhash = currentHash;
        return false;
    }
    else
    {
        dbhash = currentHash;
        return true;
    }
}

duint DbGetHash()
{
    return dbhash;
}
