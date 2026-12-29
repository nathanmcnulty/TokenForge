using System;
using System.Collections;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace TokenForge.Core;

public static class PublishedJsonConverter
{
    // Drain concurrently with stdout. Never pass native messages or paths back to PowerShell.
    public static async Task<string?> ReadCheckReasonAsync(Stream stderr, CancellationToken cancellation)
    {
        byte[] buffer = new byte[4097];
        int count = await stderr.ReadAtLeastAsync(buffer, buffer.Length, false, cancellation).ConfigureAwait(false);
        if (count == buffer.Length)
        {
            await stderr.CopyToAsync(Stream.Null, cancellation).ConfigureAwait(false);
            return null;
        }
        if (count == 0) return null;
        try
        {
            using var doc = JsonDocument.Parse(buffer.AsMemory(0, count),
                new JsonDocumentOptions { MaxDepth = 1, AllowDuplicateProperties = false });
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object || root.GetPropertyCount() != 5 ||
                !root.TryGetProperty("SchemaVersion", out var version) || version.GetRawText() != "1" ||
                !root.TryGetProperty("Succeeded", out var ok) || ok.ValueKind != JsonValueKind.False ||
                !root.TryGetProperty("Code", out var code) || code.ValueKind != JsonValueKind.String || !code.ValueEquals("OperationFailed") ||
                !root.TryGetProperty("Message", out var message) || message.ValueKind != JsonValueKind.String ||
                !root.TryGetProperty("Reason", out var reason) || reason.ValueKind != JsonValueKind.String)
                return null;
            if (reason.ValueEquals("MissingCatalogInput")) return "MissingCatalogInput";
            if (reason.ValueEquals("InvalidCatalogInput")) return "InvalidCatalogInput";
        }
        catch (JsonException) { }
        return null;
    }

    // The caller supplies PowerShell's OrderedHashtable without adding a PowerShell assembly dependency.
    public static T Read<T>(string json, int maxDepth = 64) where T : IDictionary, new()
    {
        using var document = JsonDocument.Parse(json, new JsonDocumentOptions
        {
            MaxDepth = maxDepth,
            AllowDuplicateProperties = false
        });
        if (document.RootElement.ValueKind != JsonValueKind.Object)
            throw new JsonException("Invalid catalog result.");

        return ReadObject<T>(document.RootElement);
    }

    private static T ReadObject<T>(JsonElement value) where T : IDictionary, new()
    {
        var fields = new T();
        foreach (var property in value.EnumerateObject())
            fields.Add(property.Name, ReadValue<T>(property.Value));
        return fields;
    }

    private static object?[] ReadArray<T>(JsonElement value) where T : IDictionary, new()
    {
        var items = new object?[value.GetArrayLength()];
        int index = 0;
        foreach (var item in value.EnumerateArray())
            items[index++] = ReadValue<T>(item);
        return items;
    }

    private static object? ReadValue<T>(JsonElement value) where T : IDictionary, new() => value.ValueKind switch
    {
        JsonValueKind.Object => ReadObject<T>(value),
        JsonValueKind.Array => ReadArray<T>(value),
        JsonValueKind.Number => ReadNumber(value),
        JsonValueKind.String => value.GetString(),
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        _ => null
    };

    private static object ReadNumber(JsonElement value)
    {
        if (value.TryGetInt64(out long integer))
            return integer;

        string token = value.GetRawText();
        if (token.AsSpan().IndexOfAny('.', 'e', 'E') >= 0)
            return value.GetDouble();

        // Match ConvertFrom-Json's large-integer limit, including the sign.
        if (token.Length > 380)
            throw new JsonException();
        return BigInteger.Parse(token, CultureInfo.InvariantCulture);
    }
}
