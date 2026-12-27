using System.Text.Json;
using Microsoft.Data.Sqlite;
using TokenForge.Core;
internal static class ScopeHistoryTests
{
 public static int Run()
 {
  var count=0;void Check(bool value){if(!value)throw new Exception("Scope history check failed.");count++;}
  void Reject(Action action){try{action();}catch{count++;return;}throw new Exception("Expected scope history rejection.");}
  var root=Path.Combine(Path.GetTempPath(),"TokenForge-scope-tests-"+Guid.NewGuid());if(OperatingSystem.IsMacOS()&&root.StartsWith("/var/"))root="/private"+root;
  var path=Path.Combine(root,"scopes.sqlite");var client="11111111-1111-1111-1111-111111111111";var resource="00000003-0000-0000-c000-000000000000";var tenant=new string('a',64);var principal=new string('b',64);var other=new string('c',64);
  object Observation(string date,string user,string outcome="Succeeded")=>new{ClientId=client,ResourceId=resource,TenantFingerprint=tenant,PrincipalFingerprint=user,ObservedAt=date,Outcome=outcome,ScpScopes=new[]{"User.Read"},NamespaceVerification="Matched",RequestVerification="Matched"};
  object Attempt(string date,string outcome,string? attemptTenant)=>new{AppId=client,TenantFingerprint=attemptTenant,AttemptedAt=date,Outcome=outcome,HttpStatus=(int?)null};
  string Input(object[] rows,object[] attempts)=>JsonSerializer.Serialize(new{SchemaVersion=1,Observations=rows,RegistrationAttempts=attempts});
  try{
   using var store=new EvidenceStore(path);
   var input=Input(new[]{Observation("2026-10-01T00:00:00Z",principal),Observation("2026-10-02T00:00:00Z",principal,"Failed"),Observation("2026-10-01T00:00:00Z",other)},new[]{Attempt("2026-10-01T00:00:00Z","CleanupRequired",tenant),Attempt("2026-10-02T00:00:00Z","CleanupResolved",tenant)});
   Check(store.Import(input,"fixture")==3);Check(store.Import(input,"fixture")==0);
   Reject(() => store.Export(maxBytes: 1024));
   Check(store.Validate() == 8); // Three observations, three source links, two registrations.
   using(var full=JsonDocument.Parse(store.Export())){Check(full.RootElement.GetProperty("Observations").GetArrayLength()==3);Check(full.RootElement.GetProperty("RegistrationAttempts")[1].GetProperty("Outcome").GetString()=="CleanupResolved");}
   using(var current=JsonDocument.Parse(store.Export(latest:true,tenant:tenant,principal:principal,resource:resource))){Check(current.RootElement.GetProperty("Observations").GetArrayLength()==1);Check(current.RootElement.GetProperty("Observations")[0].GetProperty("Outcome").GetString()=="Failed");Check(current.RootElement.GetProperty("RegistrationAttempts")[0].GetProperty("Outcome").GetString()=="CleanupResolved");}
   Check(JsonDocument.Parse(store.Export(latest:true,tenant:other,principal:principal)).RootElement.GetProperty("Observations").GetArrayLength()==0);
   Reject(()=>store.Export(tenant:tenant+"\n"));
   Reject(()=>store.Export(principal:principal));
   Reject(()=>store.Import(Input(new[]{Observation("2026-10-03T00:00:00Z",principal),new{AccessToken="private"}},Array.Empty<object>()),"fixture"));
   Check(JsonDocument.Parse(store.Export()).RootElement.GetProperty("Observations").GetArrayLength()==3);
   Reject(()=>store.Import("{\"SchemaVersion\":1,\"SchemaVersion\":1,\"Observations\":[],\"RegistrationAttempts\":[]}","fixture"));
   void CheckNullTenantOutcome(string expected)
   {
    using var current = JsonDocument.Parse(store.Export(latest: true));
    var attempt = current.RootElement.GetProperty("RegistrationAttempts").EnumerateArray()
     .Single(row => row.GetProperty("TenantFingerprint").ValueKind == JsonValueKind.Null);
    Check(attempt.GetProperty("AppId").GetString() == client);
    Check(attempt.GetProperty("Outcome").GetString() == expected);
   }

   store.Import(Input([], [Attempt("2026-10-03T00:00:00Z", "CleanupRequired", null)]), "fixture");
   CheckNullTenantOutcome("CleanupRequired");
   store.Import(Input([], [Attempt("2026-10-04T00:00:00Z", "Failed", null)]), "fixture");
   CheckNullTenantOutcome("CleanupRequired");
   store.Import(Input([], [Attempt("2026-10-05T00:00:00Z", "CleanupResolved", null)]), "fixture");
   CheckNullTenantOutcome("CleanupResolved");
   store.Import(Input([], [Attempt("2026-10-06T00:00:00Z", "NotCreated", null)]), "fixture");
   CheckNullTenantOutcome("NotCreated");

   void Corrupt(string sql, bool exported = true)
   {
    var copy = Path.Combine(root, Guid.NewGuid() + ".sqlite");
    using var fixture = new EvidenceStore(copy);
    fixture.Import(input, "fixture");
    var plan = fixture.Plan([client], 1);
    fixture.Complete(plan, client, "Succeeded");
    using var reader = new EvidenceStore(copy, readOnly: true);
    Check(reader.Validate() == 10);
    using var raw = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = copy, Pooling = false }.ToString());
    raw.Open();
    using var command = raw.CreateCommand();
    command.CommandText = sql;
    Check(command.ExecuteNonQuery() == 1);
    if (exported) Reject(() => reader.Export());
    Reject(() => reader.Validate());
   }
   Corrupt("UPDATE observations SET client='22222222-2222-2222-2222-222222222222' WHERE rowid=1");
   Corrupt("UPDATE observations SET payload=json_remove(payload,'$.Outcome') WHERE rowid=1");
   Corrupt("UPDATE registration_attempts SET payload=json_set(payload,'$.Outcome','Invalid') WHERE rowid=1");
   Corrupt("UPDATE registration_attempts SET id='invalid' WHERE rowid=1");
   Corrupt("UPDATE sources SET observation_id='orphan' WHERE rowid=1", false);
   Corrupt("UPDATE checkpoints SET completed='invalid'", false);
   Corrupt("UPDATE plans SET payload='[]'", false);
  }finally{Directory.Delete(root,true);}
  return count;
 }
}
