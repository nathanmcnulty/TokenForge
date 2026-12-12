"""Pack the offline catalog and test it from a clean net10.0 consumer."""
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile


TESTS = Path(__file__).resolve().parent
PROJECT = TESTS.parent / "native/TokenForge.Catalog/TokenForge.Catalog.csproj"
CATALOG = runpy.run_path(str(TESTS / "PublishedCatalogSearch.test.py"))
VERSION = "0.0.0-local"
CONSUMER = """
using System.Text.Json;
using System.Text.Json.Serialization;
using TokenForge.Core;

PublishedCatalog catalog;
try
{
    if (args.Length == 3 && args[2] == "--elements")
    {
        using var verified = ReadDocument("applications.json");
        using var nonVerified = ReadDocument("applications.non-verified.json");
        using var evidence = ReadDocument("applications.verified-evidence.json");
        catalog = new PublishedCatalog(args[1], verified.RootElement, nonVerified.RootElement, evidence.RootElement);
    }
    else
        catalog = args.Length == 3
        ? PublishedCatalog.LoadVerified(args[0], args[1], args[2])
        : PublishedCatalog.Load(args[0], args[1]);
}
catch (Exception error) when (error is FileNotFoundException or JsonException or InvalidDataException)
{
    Console.WriteLine(JsonSerializer.Serialize(new { Type = error is JsonException ? nameof(JsonException) : error.GetType().Name, error.Message }));
    return;
}
using var input = JsonDocument.Parse(Console.OpenStandardInput());
var options = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
options.Converters.Add(new JsonStringEnumConverter(JsonNamingPolicy.KebabCaseLower));
var results = new List<PublishedCatalogResult>();

foreach (var item in input.RootElement.GetProperty("searches").EnumerateArray())
{
    var query = item.GetProperty("arguments").Deserialize<PublishedCatalogQuery>(options)!;
    results.Add(catalog.Search(query));
}

foreach (var item in input.RootElement.GetProperty("details").EnumerateArray())
{
    var query = item.GetProperty("arguments").Deserialize<PublishedCatalogQuery>(options)!;
    results.Add(catalog.GetApplication(query.AppId!.Value, query.IncludeNonVerified));
}

Console.WriteLine(JsonSerializer.Serialize(results));

JsonDocument ReadDocument(string file) => JsonDocument.Parse(File.ReadAllBytes(Path.Combine(args[0], file)),
    new JsonDocumentOptions { MaxDepth = 80 });
"""


def prepare_consumer(work, config, cache, version):
    consumer = work / "consumer"
    consumer.mkdir()
    (consumer / "Consumer.csproj").write_text(f"""
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="TokenForge.Catalog" Version="{version}" />
  </ItemGroup>
</Project>
""", encoding="utf-8")
    (consumer / "Program.cs").write_text(CONSUMER, encoding="utf-8")
    subprocess.run([
        "dotnet", "restore", "--configfile", str(config), "--packages", str(cache),
    ], check=True, cwd=consumer, timeout=120)
    assets = json.loads((consumer / "obj/project.assets.json").read_bytes())
    libraries = assets["libraries"]
    assert set(libraries) == {f"TokenForge.Catalog/{version}"}, libraries
    assert libraries[f"TokenForge.Catalog/{version}"]["type"] == "package"
    subprocess.run(["dotnet", "build", "--no-restore"], check=True, cwd=consumer, timeout=120)
    return consumer


def main():
    with tempfile.TemporaryDirectory(prefix="tokenforge-catalog-package-") as directory:
        work = Path(directory)
        shutil.copyfile(TESTS.parent / "global.json", work / "global.json")
        feed = work / "feed"
        feed.mkdir()
        config = work / "NuGet.Config"
        config.write_text(
            '<configuration><packageSources><clear/><add key="local" value="feed"/>'
            '</packageSources></configuration>', encoding="utf-8",
        )
        cache = work / "packages"
        subprocess.run([
            "dotnet", "pack", str(PROJECT), "--configuration", "Release", "--output", str(feed),
            "--configfile", str(config), f"-p:PackageVersion={VERSION}",
            f"-p:RestorePackagesPath={cache}", "-p:RestoreLockedMode=true",
        ], check=True, cwd=TESTS.parent)

        consumer = prepare_consumer(work, config, cache, VERSION)

        snapshot = work / "snapshot"
        snapshot.mkdir()
        fixture = CATALOG["contract_fixture"](snapshot)
        command = [
            "dotnet", str(consumer / "bin/Debug/net10.0/Consumer.dll"), str(snapshot), fixture["revision"],
        ]

        def query(*options):
            return json.loads(subprocess.check_output([*command, *options], input=json.dumps(fixture), text=True))

        results = query()
        assert query("--elements") == results
        for actual, case in zip(results, fixture["searches"] + fixture["details"], strict=True):
            CATALOG["check_contract_result"](actual, case, fixture["revision"])

        verified = snapshot / "applications.json"
        original = verified.read_text(encoding="utf-8")
        duplicate = original.replace('"Name": "Synthetic App"', '"Name": "One", "Name": "Two"', 1)
        assert duplicate != original
        verified.write_text(duplicate, encoding="utf-8")
        assert query("--elements")["Type"] == "InvalidDataException"
        assert query()["Type"] == "JsonException"
        verified.write_text(original, encoding="utf-8")

        evidence = snapshot / "applications.verified-evidence.json"
        over_depth = json.loads(evidence.read_bytes())
        values = "synthetic"
        for _ in range(65):
            values = [values]
        next(iter(over_depth["Applications"].values()))["Extra"] = values
        evidence.write_text(json.dumps(over_depth), encoding="utf-8")
        assert query("--elements")["Type"] == "InvalidDataException"
        assert query()["Type"] == "JsonException"
        evidence.unlink()
        assert query()["Type"] == "FileNotFoundException"
        evidence.write_text("{", encoding="utf-8")
        assert query()["Type"] == "JsonException"
        with evidence.open("r+b") as stream:
            stream.truncate(128 * 1024 * 1024 + 1)
        assert query() == {
            "Type": "InvalidDataException", "Message": "Published catalog input exceeds the size limit.",
        }

    print("Local-only net10.0 NuGet consumer passed the shared synthetic catalog contract")


if __name__ == "__main__":
    main()
