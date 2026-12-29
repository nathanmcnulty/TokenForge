using System.Text.Json;
using System.Text.Unicode;

namespace TokenForge.Core;

public sealed partial class PublishedCatalog
{
    // Index top-level values and row boundaries so validation can follow dependencies regardless of
    // property order. All slices refer to the same bounded, digest-verified input.
    private sealed class PrivateAuditReader
    {
        private const int MaxDepth = 64; // JsonDocument default, measured from the audit root.
        private readonly Dictionary<string, ReadOnlyMemory<byte>> fields = new(StringComparer.Ordinal);

        // Limit each row index to 512 KiB. Larger arrays use the ordinary reader below.
        private const int MaxIndexedRows = 65_536;
        private readonly Dictionary<string, List<Range>> rowRanges = new(StringComparer.Ordinal);

        public PrivateAuditReader(ReadOnlyMemory<byte> bytes)
        {
            if (bytes.Span.StartsWith("\uFEFF"u8))
                bytes = bytes[3..];

            // Scan the complete document before interpreting any fields. This keeps the
            // original depth limit and rejects duplicates even in unused extensions.
            var reader = new Utf8JsonReader(bytes.Span, new JsonReaderOptions { MaxDepth = MaxDepth });
            var names = new HashSet<string>?[MaxDepth + 1];
            reader.Read();
            if (reader.TokenType != JsonTokenType.StartObject)
            {
                // Preserve JSON errors for malformed non-object inputs.
                ValidateValue(ref reader, names);
                reader.Read();
                throw new InvalidOperationException("Expected a private scope audit object.");
            }

            while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
            {
                string name = reader.GetString()!;
                reader.Read();
                int start = (int)reader.TokenStartIndex;
                if (reader.TokenType == JsonTokenType.StartArray && name is "clients" or "pairs")
                {
                    // Capture boundaries during the mandatory duplicate/depth scan so
                    // Rows can parse each value without traversing it again to find its end.
                    List<Range>? rows = [];
                    while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
                    {
                        int rowStart = (int)reader.TokenStartIndex - start;
                        ValidateValue(ref reader, names);
                        if (rows?.Count == MaxIndexedRows)
                            rows = null;
                        rows?.Add(rowStart..((int)reader.BytesConsumed - start));
                    }
                    if (rows != null)
                        rowRanges[name] = rows;
                }
                else
                    ValidateValue(ref reader, names);
                if (!fields.TryAdd(name, bytes[start..(int)reader.BytesConsumed]))
                    throw new JsonException("Duplicate private scope audit property.");
            }
            // Only whitespace may follow the root, even if reader options change.
            if (reader.Read())
                throw new JsonException("Unexpected content after the private scope audit.");
        }

        private static void ValidateValue(ref Utf8JsonReader reader, HashSet<string>?[] names)
        {
            if (reader.TokenType is not (JsonTokenType.StartArray or JsonTokenType.StartObject))
            {
                if (reader.TokenType == JsonTokenType.String)
                    ValidateString(ref reader);
                return;
            }

            // Reuse a set for sibling objects, keeping only names in the current path.
            int startDepth = reader.CurrentDepth;
            while (reader.Read())
            {
                if (reader.TokenType == JsonTokenType.String)
                    ValidateString(ref reader);
                else if (reader.TokenType == JsonTokenType.PropertyName)
                {
                    var seen = names[reader.CurrentDepth] ??= new(StringComparer.Ordinal);
                    if (!seen.Add(reader.GetString()!))
                        throw new JsonException("Duplicate private scope audit property.");
                }
                else if (reader.TokenType == JsonTokenType.EndObject)
                {
                    int depth = reader.CurrentDepth + 1;
                    // Avoid repeatedly clearing an unusually large set for small siblings.
                    if (names[depth] is { Count: > 256 })
                        names[depth] = null;
                    else
                        names[depth]?.Clear();
                }
                if (reader.CurrentDepth == startDepth)
                    break;
            }
        }

        // Read() checks JSON syntax but can leave opaque strings undecoded.
        // GetString() validates surrogate pairs only when unescaping is needed.
        private static void ValidateString(ref Utf8JsonReader reader)
        {
            if (!Utf8.IsValid(reader.ValueSpan))
                throw new InvalidOperationException("Invalid UTF-8 in private scope audit string.");
            if (reader.ValueIsEscaped)
                _ = reader.GetString();
        }

        public JsonDocument Read(string name) => JsonDocument.Parse(fields[name]);

        public string? Text(string name)
        {
            if (!fields.ContainsKey(name))
                return null;
            using var value = Read(name);
            return value.RootElement.GetString();
        }

        // Each element is valid only until the next iteration. Clone retained evidence
        // before disposing the row and returning its JSON metadata to the pool.
        public IEnumerable<JsonElement> Rows(string name)
        {
            var remaining = fields[name];
            if (rowRanges.TryGetValue(name, out var rows))
            {
                foreach (var range in rows)
                {
                    using var row = JsonDocument.Parse(remaining[range]);
                    yield return row.RootElement;
                }
                yield break;
            }

            var reader = new Utf8JsonReader(remaining.Span);
            reader.Read();
            if (reader.TokenType != JsonTokenType.StartArray)
                throw new InvalidOperationException("Expected a private scope audit array.");

            while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
            {
                int start = (int)reader.TokenStartIndex;
                reader.Skip();
                int end = (int)reader.BytesConsumed;
                var state = reader.CurrentState;
                using var row = JsonDocument.Parse(remaining[start..end]);
                yield return row.RootElement;
                remaining = remaining[end..];
                reader = new Utf8JsonReader(remaining.Span, true, state);
            }
        }
    }
}
