using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using TokenForge.Core;

try
{
    if (NativeCliHelp.TryWrite(args)) return 0;
    if(args.Length>=1 && args[0]=="storage")return NativeStorageCommand.Run(args);
    if(args.Length>=1 && args[0]=="refresh")return NativeRefreshCommand.Run(args);
    if(args.Length>=1 && args[0]=="admin")return NativeAdminCommand.Run(args);
    if(args.Length>=2 && args[0]=="research" && args[1] is "changes" or "snapshot")return NativeChangesCommand.Run(args);
    if(args.Length>=2 && args[0]=="passkey" && args[1]=="recover")return NativePasskeyCommand.Run(args);
    if(args.Length>=1 && args[0]=="login" && (args.Contains("--browser",StringComparer.Ordinal) || args.Contains("--passkey-file",StringComparer.Ordinal)))return NativeProfileLoginCommand.Run(args);
    if(args.Length>=2 && args[0]=="token" && args[1]=="get" && NativeProfileTokenCommand.TryRun(args,out var tokenExit))return tokenExit;
    if(args.Length>=2 && args[0]=="scopes" && args[1]=="explain")return NativeScopeCommand.Run(args);
    if(args.Length==1 && args[0]=="--version"){Console.WriteLine(JsonSerializer.Serialize(new{Name="TokenForge",Version=CredentialRuntime.Version,AuthenticationDependency="Implicit authentication adapters: PowerShell 7.6+; explicit Memory software-passkey token acquisition: native; browser/software-passkey profile login and persisted profile token get/cache/renewal/storage: native; scopes explain, profile create/show/forget-key/inspect-vault, logout, research report/weekly/backup/inspect-backup/restore-backup and token acquire including system-browser PKCE and local software-passkey authentication: native"}));return 0;}
    if (args.Length > 1 && args[0] == "research" && args[1] == "weekly") return NativeWeeklyCommand.Run(args);
    if (args.Length > 1 && args[0] == "research" && args[1] == "report") return NativeResearchCommand.Run(args);
    if (args.Length > 1 && args[0] == "research" && args[1] is "inspect-backup" or "restore-backup") return NativeMaintenanceSnapshotCommand.Run(args);
    if (args.Length > 1 && args[0] == "research" && args[1] == "backup")
    {
        string? snapshot = null, directory = null;
        var backupOptions = new HashSet<string>(StringComparer.Ordinal);
        for (int i = 2; i < args.Length; i++)
        {
            string option = args[i];
            if (!backupOptions.Add(option)) throw new InvalidOperationException();
            if (option == "--json") continue;
            if (option is not ("--snapshot-path" or "--backup-directory") || ++i >= args.Length ||
                args[i].StartsWith("--", StringComparison.Ordinal) || args[i].Length > 4096) throw new InvalidOperationException();
            if (option == "--snapshot-path") snapshot = args[i]; else directory = args[i];
        }
        if (string.IsNullOrEmpty(snapshot) || string.IsNullOrEmpty(directory)) throw new InvalidOperationException();
        Console.WriteLine(JsonSerializer.Serialize(MaintenanceBackup.Save(snapshot, directory)));
        return 0;
    }
    if (args[0] == "logout") return NativeProfileCommand.Run(new[]{"profile","logout"}.Concat(args.Skip(1)).ToArray());
    if (args.Length > 1 && args[0] == "token" && args[1] == "acquire") return NativeTokenCommand.Run(args);
    if (args.Length > 1 && args[0] == "profile" && args[1] is "create" or "show" or "forget-key" or "inspect-vault") return NativeProfileCommand.Run(args);
    if (args.Length > 1 && args[0] == "catalog" && args[1] is "search" or "get" or "get-many" or "get-scope-many" or "check" or "mcp") return NativePublishedCatalogCommand.Run(args);
    if (args[0] == "catalog")
    {
        if(args.Length<4 || args[2]!="--database")throw new InvalidOperationException();
        var catalogOperation=args[1];
        if(catalogOperation=="export") {
            string? catalogApp=null;var current=false;var catalogOptions=new HashSet<string>(StringComparer.Ordinal);
            for(var catalogIndex=4;catalogIndex<args.Length;catalogIndex++){
                var option=args[catalogIndex];if(!catalogOptions.Add(option))throw new InvalidOperationException();
                if(option=="--current"){current=true;continue;}
                if(option!="--app" || catalogIndex+1>=args.Length)throw new InvalidOperationException();catalogApp=args[++catalogIndex];
            }
            using var store=new ApplicationCatalogStore(args[3],true);Console.WriteLine(store.Export(catalogApp,current));return 0;
        }
        if(catalogOperation is not ("import" or "update") || args.Length!=6 || args[4]!="--input")throw new InvalidOperationException();
        var inputJson = ReadInput(args[5], 128 * 1024 * 1024);
        using(var store=new ApplicationCatalogStore(args[3])){
            if(catalogOperation=="import")Console.WriteLine(JsonSerializer.Serialize(new{SchemaVersion=1,ImportedRuns=store.Import(inputJson)}));
            else Console.WriteLine(JsonSerializer.Serialize(store.Update(inputJson)));
        }
        return 0;
    }
    if (args[0] == "flows")
    {
        if (args is ["flows", "validate", "--supported"])
        {
            Console.WriteLine(JsonSerializer.Serialize(new { SchemaVersion = 1, StreamingValidation = true }));
            return 0;
        }
        if (args.Length < 4 || args[2] != "--database") throw new InvalidOperationException();
        var operation = args[1];
        if (operation == "validate")
        {
            using var store = new FlowEvidenceStore(RequiredValue(args[3]), readOnly: true);
            object summary;
            if (args.Length == 4)
                summary = new { SchemaVersion = 1, Valid = true, RowCount = store.Validate() };
            else if (args.Length == 6 && args[4] == "--plan")
            {
                var scan = store.ValidateBinding(args[5]);
                summary = new { SchemaVersion = 1, Valid = true, scan.RowCount, scan.PlanFound };
            }
            else if (args.Length == 8 && args[4] == "--cohort" && args[6] == "--scopes")
            {
                using var scopes = new EvidenceStore(RequiredValue(args[7]), readOnly: true);
                var scan = store.ValidateCollector(scopes, args[5]);
                summary = new { SchemaVersion = 1, Valid = true, scan.RowCount, scan.Counts };
            }
            else throw new InvalidOperationException();
            Console.WriteLine(JsonSerializer.Serialize(summary));
            return 0;
        }
        if (operation == "export")
        {
            string? tenant = null; string? principal = null; string? plan = null; var latest = false;
            var flowOptionsSeen = new HashSet<string>(StringComparer.Ordinal);
            for (var flowIndex = 4; flowIndex < args.Length; flowIndex++)
            {
                var option = args[flowIndex];
                if (!flowOptionsSeen.Add(option)) throw new InvalidOperationException();
                if (option == "--latest") { latest = true; continue; }
                if (flowIndex + 1 >= args.Length) throw new InvalidOperationException();
                var value = args[++flowIndex];
                switch (option) {
                    case "--tenant": tenant = value; break;
                    case "--principal": principal = value; break;
                    case "--plan": plan = value; break;
                    default: throw new InvalidOperationException();
                }
            }
            using var store = new FlowEvidenceStore(args[3], true);
            Console.WriteLine(store.Export(tenant, principal, latest, plan)); return 0;
        }
        if (operation is not ("import" or "plan" or "attempt") || args.Length != (operation == "plan" ? 8 : 6) || args[4] != "--input" || operation == "plan" && args[6] != "--fingerprint") throw new InvalidOperationException();
        var json = ReadInput(args[5], 128 * 1024 * 1024);
        using (var store = new FlowEvidenceStore(args[3]))
        {
            if (operation == "import") Console.WriteLine(JsonSerializer.Serialize(new { SchemaVersion = 1, Imported = store.Import(json) }));
            else { if (operation == "plan") store.SavePlan(args[7], json); else store.SaveAttempt(json); Console.WriteLine("{\"SchemaVersion\":1,\"Saved\":true}"); }
        }
        return 0;
    }
    if (args[0] == "evidence")
    {
        if (args.Length < 4 || args[2] != "--database") throw new InvalidOperationException();
        string database = RequiredValue(args[3]);
        object result;
        switch (args[1])
        {
            case "validate" when args.Length == 4:
                using (var store = new EvidenceStore(database, readOnly: true))
                    result = new { SchemaVersion = 1, Valid = true, RowCount = store.Validate() };
                break;
            case "import" when args.Length == 6 || args.Length == 8 && args[6] == "--source":
            case "update" when args.Length == 6 || args.Length == 7 && args[6] == "--require-existing":
            {
                if (args[4] != "--input") throw new InvalidOperationException();
                string input = Path.GetFullPath(RequiredValue(args[5]));
                string source = args[1] == "update" ? "PrimaryCheckpoint" : args.Length == 8 ? RequiredValue(args[7]) : input;
                if (source.Length > 4096) throw new InvalidOperationException();
                string json = ReadInput(input, 64 * 1024 * 1024);
                ValidateEvidenceDocument(json, cohort: false);
                result = WriteEvidence(database, args.Length == 7,
                    store => new { SchemaVersion = 1, Imported = store.Import(json, source) });
                break;
            }
            case "export":
                var publicOnly=false;var latest=false;string? tenant=null,principal=null,resource=null,flowPlan=null,scopeClient=null;var evidenceFlags=new HashSet<string>();
                for(var i=4;i<args.Length;i++){
                    if(!evidenceFlags.Add(args[i]))throw new InvalidOperationException();
                    switch(args[i]){
                        case "--public":publicOnly=true;break;
                        case "--latest":latest=true;break;
                        case "--tenant":if(++i>=args.Length)throw new InvalidOperationException();tenant=args[i];break;
                        case "--principal":if(++i>=args.Length)throw new InvalidOperationException();principal=args[i];break;
                        case "--flow-plan":if(++i>=args.Length)throw new InvalidOperationException();flowPlan=args[i];break;
                        case "--client":if(++i>=args.Length)throw new InvalidOperationException();scopeClient=args[i];break;
                        case "--resource":if(++i>=args.Length)throw new InvalidOperationException();resource=args[i];break;
                        default:throw new InvalidOperationException();
                    }
                }
                using (var store = new EvidenceStore(database, readOnly: true))
                    Console.WriteLine(store.Export(publicOnly, latest, tenant, principal, resource, flowPlan, scopeClient));
                return 0;
            case "plan":
            case "cohort":
            {
                if (args.Length != 8 || args[4] != "--input" || args[6] != "--batch-size" ||
                    !int.TryParse(args[7], out int size) || size is < 1 or > 1000)
                    throw new InvalidOperationException();
                string json = ReadInput(RequiredValue(args[5]), 8 * 1024 * 1024);
                if (args[1] == "plan")
                {
                    var clients = JsonSerializer.Deserialize<string[]>(json) ?? throw new InvalidOperationException();
                    var ids = clients.Select(Guid.Parse).ToHashSet();
                    if (ids.Count > 100000 || ids.Contains(Guid.Empty)) throw new InvalidOperationException();
                    using var store = new EvidenceStore(database);
                    result = new { SchemaVersion = 1, PlanId = store.Plan(clients, size) };
                }
                else
                {
                    ValidateEvidenceDocument(json, cohort: true);
                    result = WriteEvidence(database, false,
                        store => new { SchemaVersion = 1, PlanId = store.Cohort(json, size) });
                }
                break;
            }
            case "cohort-export":
            case "pending":
            {
                if (args.Length != 6 || args[4] != "--plan") throw new InvalidOperationException();
                string plan = RequiredValue(args[5]);
                using var store = new EvidenceStore(database, readOnly: true);
                Console.WriteLine(args[1] == "pending" ? store.Pending(plan) : store.ExportCohort(plan));
                return 0;
            }
            case "checkpoint":
            {
                if (args.Length != 10 || args[4] != "--plan" || args[6] != "--client" || args[8] != "--outcome" ||
                    args[5].Length != 64 || !args[5].All(Uri.IsHexDigit) ||
                    !Guid.TryParse(args[7], out var client) || client == Guid.Empty ||
                    args[9] is not ("Succeeded" or "Failed" or "NoRedirect" or "Disabled" or "MissingRegistration" or
                        "OwnerMismatch" or "BrokerRequired" or "ContextMismatch" or "OpaqueToken" or "NoDelegatedScp"))
                    throw new InvalidOperationException();
                using var store = new EvidenceStore(database, requireExisting: true);
                store.Complete(args[5], args[7], args[9]);
                result = new { SchemaVersion = 1, Saved = true };
                break;
            }
            default: throw new InvalidOperationException();
        }
        Console.WriteLine(JsonSerializer.Serialize(result)); return 0;
    }
    // All other supported command/operation pairs have already dispatched natively.
    string? operationName = args.Length > 1 && !args[1].StartsWith("--", StringComparison.Ordinal) ? args[1] : null;
    if ((args[0], operationName) is not (("login" or "status" or "doctor", null) or
        ("token", "get") or ("graph", "permissions") or ("research", "export-flows")))
        throw new InvalidOperationException();
    var script = Path.Combine(AppContext.BaseDirectory, "scripts", "tokenforge.ps1");
    if (!File.Exists(script)) throw new InvalidOperationException();
    var start = new ProcessStartInfo("pwsh") { UseShellExecute = false };
    foreach (var value in new[] { "-NoLogo", "-NoProfile", "-File", script, "-Command", args[0] }) start.ArgumentList.Add(value);
    var index = 1;
    if (operationName != null)
    {
        start.ArgumentList.Add("-Operation"); start.ArgumentList.Add(operationName);
        index++;
    }
    var options = new Dictionary<string, string> { ["--snapshot-path"]="SnapshotPath", ["--backup-directory"]="BackupDirectory", ["--tenant-fingerprint"]="TenantFingerprint", ["--principal-fingerprint"]="PrincipalFingerprint", ["--flow-path"]="FlowPath", ["--metadata-path"]="MetadataPath", ["--export-path"]="ExportPath", ["--login-hint"]="LoginHint", ["--profile"]="Profile", ["--root"]="Root", ["--tenant"]="Tenant", ["--state-path"]="StatePath", ["--storage"]="Storage", ["--resource"]="Resource", ["--scope"]="Scope", ["--passkey-path"]="PasskeyPath", ["--xdr-module-path"]="XdrModulePath", ["--bootstrap-client"]="BootstrapClientId", ["--max-extra-scopes"]="MaxAdditionalScopes", ["--max-bootstrap-extra-scopes"]="MaxBootstrapAdditionalScopes", ["--api-uri"]="ApiUri", ["--graph-command"]="GraphCommand" };
    var flags = new Dictionary<string, string> { ["--summary-only"]="SummaryOnly", ["--json"]="Json", ["--browser"]="Browser", ["--interactive"]="Interactive", ["--prompt-passphrase"]="PromptPassphrase" };
    var seen = new HashSet<string>();
    while (index < args.Length)
    {
        var option = args[index++]; if (!seen.Add(option)) throw new InvalidOperationException();
        if (flags.TryGetValue(option, out var flag)) { start.ArgumentList.Add("-"+flag); continue; }
        if (!options.TryGetValue(option, out var parameter) || index == args.Length) throw new InvalidOperationException();
        var value = args[index++]; if (value.StartsWith('-') || value.Length > 4096) throw new InvalidOperationException();
        start.ArgumentList.Add("-"+parameter); start.ArgumentList.Add(value);
    }
    using var process = Process.Start(start) ?? throw new InvalidOperationException();
    await process.WaitForExitAsync(); return process.ExitCode;
}
catch (NativeCatalogArgumentException error)
{
    // Startup diagnostics must match across check and MCP. Only dispatcher's fixed verbs reach here.
    var help = args[1] is "check" or "mcp"
        ? "'tokenforge catalog check --help' or 'tokenforge catalog mcp --help'"
        : $"'tokenforge catalog {args[1]} --help'";
    Console.Error.WriteLine(JsonSerializer.Serialize(new
    {
        SchemaVersion = 1, Succeeded = false, Code = "OperationFailed",
        Message = error.Message + $" Run {help} for usage."
    }));
    return 1;
}
catch (NativeTokenException error)
{
    string message = error.Code switch
    {
        "UnsupportedAdapterOption" => "The PowerShell token adapter cannot apply native browser, resource ID, timeout or planning options.",
        "OperationCanceled" => "Profile operation canceled.",
        _ => "Native token operation failed; credential and identity details suppressed."
    };
    Console.Error.WriteLine(JsonSerializer.Serialize(new { SchemaVersion = 1, Succeeded = false, Code = error.Code, error.Reason, error.HttpStatus, error.IdentityErrorCodes, Message = message }));
    return error.Code == "OperationCanceled" ? 130 : 1;
}
catch
{
    Console.Error.WriteLine("{\"SchemaVersion\":1,\"Succeeded\":false,\"Code\":\"OperationFailed\",\"Message\":\"Operation failed; details suppressed. Check the command, private paths, and installed runtime.\"}");
    return 1;
}

static string RequiredValue(string value) =>
    string.IsNullOrWhiteSpace(value) || value.StartsWith("--", StringComparison.Ordinal)
        ? throw new InvalidOperationException() : value;

static string ReadInput(string path, int maxBytes)
{
    string fullPath = Path.GetFullPath(path);
    if ((File.GetAttributes(fullPath) & FileAttributes.ReparsePoint) != 0) throw new InvalidOperationException();
    using var file = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
    long length = file.Length;
    if (length > maxBytes) throw new InvalidOperationException();
    var bytes = new byte[checked((int)length)];
    file.ReadExactly(bytes);
    if (file.ReadByte() != -1) throw new InvalidOperationException();
    // Keep the legacy BOM detection, but decode only the bounded snapshot.
    using var reader = new StreamReader(new MemoryStream(bytes), new System.Text.UTF8Encoding(false, true));
    return reader.ReadToEnd();
}

static void ValidateEvidenceDocument(string json, bool cohort)
{
    using var document = JsonDocument.Parse(json, new JsonDocumentOptions { MaxDepth = 8 });
    var root = document.RootElement;
    if (root.GetProperty("SchemaVersion").GetInt32() != 1) throw new InvalidOperationException();
    if (cohort)
    {
        if (root.GetProperty("Format").GetString() != "TokenForgeResearchCohort" ||
            root.GetProperty("Pairs").GetArrayLength() is < 1 or > 100000)
            throw new InvalidOperationException();
    }
    else if (root.GetProperty("Observations").ValueKind != JsonValueKind.Array ||
        root.TryGetProperty("RegistrationAttempts", out var attempts) && attempts.ValueKind != JsonValueKind.Array)
        throw new InvalidOperationException();
}

// Core validates individual observations and cohort fields inside the write. On first use,
// complete that validation in a private sibling before publishing a new database.
static object WriteEvidence(string database, bool requireExisting, Func<EvidenceStore, object> write)
{
    [DllImport("libc", EntryPoint = "link", SetLastError = true)]
    static extern int Link(string source, string target);

    static bool TryPublish(string temporary, string path)
    {
        if (OperatingSystem.IsWindows())
        {
            try
            {
                File.Move(temporary, path, overwrite: false);
                return true;
            }
            catch (IOException) when (File.Exists(path)) { return false; }
        }

        // Unix link creates the destination atomically without replacing a concurrent winner.
        const int EEXIST = 17;
        if (Link(temporary, path) == 0) return true;
        if (Marshal.GetLastPInvokeError() == EEXIST) return false;
        throw new IOException("Could not publish the evidence database.");
    }

    static bool HasSidecars(string file) =>
        Path.Exists(file + "-wal") || Path.Exists(file + "-shm") || Path.Exists(file + "-journal");

    string path = Path.GetFullPath(database);
    if (!requireExisting && !File.Exists(path))
    {
        string temporary = Path.Combine(Path.GetDirectoryName(path)!, $".evidence-{Guid.NewGuid():N}.tmp");
        try
        {
            object result;
            using (var store = new EvidenceStore(temporary)) result = write(store);
            // A closed, unpooled store must have checkpointed its WAL before publication.
            if (HasSidecars(temporary) || HasSidecars(path) && !File.Exists(path))
                throw new InvalidOperationException();
            if (TryPublish(temporary, path)) return result;
            // Discard the staged result and apply our write to the winner's database.
            requireExisting = true;
        }
        finally
        {
            File.Delete(temporary);
        }
    }
    using var existing = new EvidenceStore(path, requireExisting: requireExisting);
    return write(existing);
}
