using System.Text.Json;
using TokenForge.Core;

internal static class NativeStorageCommand
{
    internal static int Run(string[] args)
    {
        if (args.Length < 2 || args[1] != "snapshot")
            return ArgumentError("Use storage snapshot --database <source> --output-path <destination> --domain <domain> [--json].");

        var options = new Dictionary<string, string>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 2; i < args.Length; i++)
        {
            string key = args[i];
            if (key is not ("--database" or "--output-path" or "--domain" or "--json"))
                return ArgumentError("Use only --database, --output-path, --domain, and --json with storage snapshot.");
            if (!seen.Add(key))
                return ArgumentError($"Specify {key} only once.");
            if (key == "--json") continue;

            if (++i >= args.Length || args[i].Length == 0 || args[i].StartsWith("--", StringComparison.Ordinal))
                return ArgumentError($"Provide a value after {key}.");
            if (args[i].Length > 4096)
                return ArgumentError($"Use a value of at most 4096 characters for {key}.");
            options.Add(key, args[i]);
        }
        foreach (string key in new[] { "--database", "--output-path", "--domain" })
            if (!options.ContainsKey(key))
                return ArgumentError($"Specify the required {key} option.");

        // Match the domain names accepted by SqliteSnapshot.Save.
        string domain = options["--domain"];
        if (domain is not ("scopes" or "flows" or "applications"))
            return ArgumentError("Use scopes, flows, or applications for --domain.");

        using var stop = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) => { e.Cancel = true; stop.Cancel(); }; Console.CancelKeyPress += handler;
        try { Console.WriteLine(JsonSerializer.Serialize(SqliteSnapshot.Save(options["--database"], options["--output-path"], domain, stop.Token))); return 0; }
        catch (SqliteSnapshotCleanupException error) { Console.Error.WriteLine(JsonSerializer.Serialize(new { Code = "OperationFailed", error.SnapshotCreated, CleanupFailed = true })); return 1; }
        catch (SqliteSnapshotRecoveryException error)
        {
            var (reason, message) = error.Reason switch
            {
                SqliteSnapshotRecoveryReason.SourceMissing =>
                    ("SourceMissing", "Provide an existing private database for --database."),
                SqliteSnapshotRecoveryReason.DestinationOccupied =>
                    ("DestinationOccupied", "Choose a new --output-path with no SQLite sidecar files."),
                SqliteSnapshotRecoveryReason.UnsupportedSourceStore =>
                    ("UnsupportedSourceStore", "Use a supported database for the selected --domain."),
                _ => throw new InvalidOperationException()
            };
            Console.Error.WriteLine(JsonSerializer.Serialize(new
            {
                SchemaVersion = 1,
                Succeeded = false,
                Code = "OperationFailed",
                Reason = reason,
                Message = message
            }));
            return 1;
        }
        finally { Console.CancelKeyPress -= handler; }
    }

    private static int ArgumentError(string message)
    {
        Console.Error.WriteLine(JsonSerializer.Serialize(new
        {
            SchemaVersion = 1,
            Succeeded = false,
            Code = "OperationFailed",
            Message = message
        }));
        return 1;
    }
}
