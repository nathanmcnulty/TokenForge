using System;
using System.Collections;
using System.Globalization;
using System.Numerics;
using System.Text.Json;

namespace TokenForge.Core;

public static class PublishedJsonConverter
{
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
