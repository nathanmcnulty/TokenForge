using Microsoft.Data.Sqlite;

namespace TokenForge.Core;

internal sealed class SqliteStore(int applicationId, int version, string definition, bool acceptsVersionOne = false, bool foreignKeys = false)
{
    internal static readonly SqliteStore Scopes = new(0x54464745, 1, """
        CREATE TABLE observations(id TEXT PRIMARY KEY,tenant TEXT,principal TEXT,client TEXT NOT NULL,resource TEXT NOT NULL,observed TEXT NOT NULL,payload TEXT NOT NULL);
        CREATE INDEX coverage ON observations(tenant,principal,resource,client,observed);
        CREATE TABLE sources(observation_id TEXT NOT NULL,source TEXT NOT NULL,imported TEXT NOT NULL,PRIMARY KEY(observation_id,source));
        CREATE TABLE registration_attempts(id TEXT PRIMARY KEY,payload TEXT NOT NULL);
        CREATE TABLE plans(id TEXT PRIMARY KEY,batch_size INTEGER NOT NULL,payload TEXT NOT NULL);
        CREATE TABLE checkpoints(plan TEXT NOT NULL,client TEXT NOT NULL,outcome TEXT NOT NULL,completed TEXT NOT NULL,PRIMARY KEY(plan,client));
        """);

    internal static readonly SqliteStore Flows = new(0x54464746, 1, """
        CREATE TABLE flow_plans(id TEXT PRIMARY KEY,tenant TEXT NOT NULL,principal TEXT NOT NULL,client TEXT NOT NULL,resource TEXT NOT NULL,planned TEXT NOT NULL,payload TEXT NOT NULL);
        CREATE INDEX flow_context ON flow_plans(tenant,principal,client,resource,planned);
        CREATE TABLE flow_attempts(sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,slot TEXT NOT NULL,plan TEXT NOT NULL REFERENCES flow_plans(id),observed TEXT NOT NULL,outcome TEXT NOT NULL,payload TEXT NOT NULL);
        CREATE INDEX flow_latest ON flow_attempts(plan,slot,observed DESC,sequence DESC);
        """, foreignKeys: true);

    // Catalog versions 1 and 2 share the same SQL schema. The version change affects payload validation.
    internal static readonly SqliteStore Applications = new(0x54464741, 2, """
        CREATE TABLE catalog_info(id INTEGER PRIMARY KEY CHECK(id=1),created TEXT NOT NULL,updated TEXT NOT NULL);
        CREATE TABLE catalog_apps(id TEXT PRIMARY KEY,first TEXT NOT NULL,last TEXT NOT NULL);
        CREATE TABLE catalog_runs(sequence INTEGER PRIMARY KEY AUTOINCREMENT,id TEXT NOT NULL UNIQUE,kind TEXT NOT NULL,observed TEXT NOT NULL,payload TEXT NOT NULL,request TEXT);
        CREATE TABLE catalog_origins(id TEXT PRIMARY KEY,kind TEXT NOT NULL,observed TEXT NOT NULL,run TEXT NOT NULL REFERENCES catalog_runs(id),payload TEXT NOT NULL);
        CREATE TABLE catalog_records(app TEXT NOT NULL REFERENCES catalog_apps(id),origin TEXT NOT NULL,first TEXT NOT NULL,last TEXT NOT NULL,present INTEGER NOT NULL,hash TEXT NOT NULL,payload TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(app,origin),FOREIGN KEY(origin) REFERENCES catalog_origins(id) DEFERRABLE INITIALLY DEFERRED);
        CREATE INDEX catalog_origin ON catalog_records(origin,app);
        CREATE TABLE catalog_versions(sequence INTEGER PRIMARY KEY AUTOINCREMENT,app TEXT NOT NULL,origin TEXT NOT NULL,id TEXT NOT NULL,first TEXT NOT NULL,last TEXT NOT NULL,payload TEXT NOT NULL,hash TEXT NOT NULL,UNIQUE(app,origin,id),FOREIGN KEY(app,origin) REFERENCES catalog_records(app,origin));
        CREATE INDEX catalog_history ON catalog_versions(app,origin,first,last,sequence);
        CREATE INDEX catalog_version_payload ON catalog_versions(app,origin,hash);
        """, acceptsVersionOne: true, foreignKeys: true);

    internal bool Supports(int app, int storeVersion) =>
        app == applicationId && (storeVersion == version || (acceptsVersionOne && storeVersion == 1));

    internal void ValidateDefinition(SqliteCommand command)
    {
        // Official schemas are created by these same statements. SQLite strips the terminal
        // semicolon and the legacy IF NOT EXISTS clause from its stored definitions.
        var expected = definition.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .ToHashSet(StringComparer.Ordinal);
        command.CommandText = "SELECT sql FROM sqlite_schema WHERE substr(name,1,7) <> 'sqlite_';";
        using var reader = command.ExecuteReader();
        while (reader.Read())
            if (reader.IsDBNull(0) || !expected.Remove(reader.GetString(0)))
                throw new InvalidOperationException("Unsupported SQLite schema.");
        if (expected.Count != 0) throw new InvalidOperationException("Incomplete SQLite schema.");
    }

    internal static SqliteConnection Open(string path, SqliteStore schema, bool readOnly, bool requireExisting,
        InvalidOperationException invalidFormat)
    {
        bool canInitialize = !readOnly && !requireExisting;
        path = canInitialize ? PrivatePath.Prepare(path) : PrivatePath.ValidateExisting(path);
        var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Pooling = false,
            DefaultTimeout = 5,
            Mode = readOnly ? SqliteOpenMode.ReadOnly : SqliteOpenMode.ReadWrite
        }.ToString());
        try
        {
            connection.Open();
            using var command = connection.CreateCommand();
            command.CommandText = schema.foreignKeysEnabled
                ? "PRAGMA trusted_schema=OFF; PRAGMA foreign_keys=ON;"
                : "PRAGMA trusted_schema=OFF;";
            command.ExecuteNonQuery();

            int app, storeVersion;
            using (var read = connection.BeginTransaction(deferred: true))
            {
                command.Transaction = read;
                (app, storeVersion) = ReadMarkers(command);
                read.Commit();
            }
            if (schema.Supports(app, storeVersion)) return connection;
            if (!canInitialize || app != 0 || storeVersion != 0) throw invalidFormat;

            using (var transaction = connection.BeginTransaction(deferred: false))
            {
                command.Transaction = transaction;
                // Another process may have initialized the file while this opener waited.
                (app, storeVersion) = ReadMarkers(command);
                if (schema.Supports(app, storeVersion))
                {
                    transaction.Commit();
                    return connection;
                }

                if (app != 0 || storeVersion != 0 || new FileInfo(path).Length != 0)
                    throw invalidFormat;

                command.CommandText = schema.createSql;
                command.ExecuteNonQuery();
                transaction.Commit();
            }

            // Journal mode cannot change inside the initialization transaction. A concurrent
            // opener can acquire a lock after commit, leaving a usable rollback-journal store.
            command.Transaction = null;
            command.CommandText = "PRAGMA journal_mode=WAL;";
            try { command.ExecuteNonQuery(); }
            catch (SqliteException e) when (e.SqliteErrorCode is 5 or 6) { }
            return connection;
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private readonly bool foreignKeysEnabled = foreignKeys;
    private readonly string createSql = FormattableString.Invariant(
        $"{definition}\nPRAGMA application_id={applicationId}; PRAGMA user_version={version};");

    private static (int ApplicationId, int Version) ReadMarkers(SqliteCommand command)
    {
        command.CommandText = "SELECT application_id, user_version FROM pragma_application_id(), pragma_user_version();";
        using var reader = command.ExecuteReader();
        if (!reader.Read()) throw new InvalidOperationException("SQLite store markers are unavailable.");
        return (reader.GetInt32(0), reader.GetInt32(1));
    }
}
