using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace MarshalAI;

/// <summary>
/// Writes arguments so that they reach the server as given, and reads replies
/// strictly. System.Text.Json alone would replace an unpaired surrogate, write the
/// double 1.0 as an integer and accept duplicate keys.
/// </summary>
internal static class Json
{
    public const int MaxDepth = 64;
    public const int MaxBytes = 1 << 20;

    private static readonly UTF8Encoding StrictUtf8 = new(false, throwOnInvalidBytes: true);

    /// <summary>One value as UTF-8 JSON.</summary>
    /// <exception cref="ArgumentException">The value would not arrive unchanged.</exception>
    public static byte[] Write(JsonNode? node)
    {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream))
        {
            Write(writer, node, 0);
        }

        return stream.ToArray();
    }

    private static void Write(Utf8JsonWriter writer, JsonNode? node, int depth)
    {
        if (depth > MaxDepth)
        {
            throw new ArgumentException("JSON is nested too deeply");
        }

        switch (node)
        {
            case null:
                writer.WriteNullValue();
                break;
            case JsonObject map:
                writer.WriteStartObject();
                foreach (var (key, value) in map)
                {
                    writer.WritePropertyName(Checked(key));
                    Write(writer, value, depth + 1);
                }

                writer.WriteEndObject();
                break;
            case JsonArray list:
                writer.WriteStartArray();
                foreach (var item in list)
                {
                    Write(writer, item, depth + 1);
                }

                writer.WriteEndArray();
                break;
            case JsonValue value:
                WriteValue(writer, value);
                break;
        }
    }

    private static void WriteValue(Utf8JsonWriter writer, JsonValue value)
    {
        if (value.TryGetValue(out JsonElement element))
        {
            // Parsed from text: numbers keep the text they were written with.
            if (element.ValueKind == JsonValueKind.String)
            {
                writer.WriteStringValue(Checked(Decoded(element)));
                return;
            }

            if (element.ValueKind is JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False)
            {
                writer.WriteRawValue(element.GetRawText());
                return;
            }
        }
        else if (value.TryGetValue(out string? text))
        {
            writer.WriteStringValue(Checked(text));
            return;
        }
        else if (value.TryGetValue(out char letter))
        {
            writer.WriteStringValue(Checked(letter.ToString()));
            return;
        }
        else if (value.TryGetValue(out double number))
        {
            WriteFloat(writer, number.ToString("R", CultureInfo.InvariantCulture), double.IsFinite(number));
            return;
        }
        else if (value.TryGetValue(out float small))
        {
            WriteFloat(writer, small.ToString("R", CultureInfo.InvariantCulture), float.IsFinite(small));
            return;
        }
        else if (value.TryGetValue(out decimal exact))
        {
            var written = exact.ToString(CultureInfo.InvariantCulture);
            // The server reads a number with a point as a double.
            if (written.Contains('.') &&
                decimal.Parse(((double)exact).ToString("R", CultureInfo.InvariantCulture),
                    NumberStyles.Float, CultureInfo.InvariantCulture) != exact)
            {
                throw new ArgumentException("the server would round this decimal; send it as a string");
            }

            writer.WriteRawValue(written);
            return;
        }

        if (value.GetValueKind() is JsonValueKind.Object or JsonValueKind.Array)
        {
            throw new ArgumentException("use JsonObject and JsonArray for nested values");
        }

        value.WriteTo(writer);
    }

    private static void WriteFloat(Utf8JsonWriter writer, string text, bool finite)
    {
        if (!finite)
        {
            throw new ArgumentException("JSON has no NaN or Infinity");
        }

        // 1.0 stays a floating point number on the other side.
        writer.WriteRawValue(text.Contains('.') || text.Contains('E') ? text : text + ".0");
    }

    /// <summary>The text itself, if UTF-8 can carry it unchanged.</summary>
    public static string Checked(string text)
    {
        try
        {
            StrictUtf8.GetByteCount(text);
        }
        catch (EncoderFallbackException)
        {
            throw new ArgumentException("string holds an unpaired surrogate");
        }

        return text;
    }

    private static string Decoded(JsonElement element)
    {
        try
        {
            return element.GetString()!;
        }
        catch (InvalidOperationException)
        {
            throw new ArgumentException("string holds an unpaired surrogate or invalid UTF-8");
        }
    }

    /// <summary>A reply that is exactly one JSON object with no duplicate keys.</summary>
    /// <exception cref="JsonException">It is anything else.</exception>
    public static JsonDocument ParseObject(byte[] bytes)
    {
        if (bytes.Length > MaxBytes)
        {
            throw new JsonException("reply is larger than 1 MiB");
        }

        var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = MaxDepth });
        try
        {
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                throw new JsonException("reply is not an object");
            }

            Validate(document.RootElement);
            return document;
        }
        catch (Exception e)
        {
            document.Dispose();
            throw e as JsonException ?? new JsonException("reply holds an invalid string");
        }
    }

    // JsonDocument accepts duplicate keys and decodes strings only when asked.
    private static void Validate(JsonElement element)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.Object:
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (var property in element.EnumerateObject())
                {
                    if (!seen.Add(property.Name))
                    {
                        throw new JsonException("duplicate key");
                    }

                    Validate(property.Value);
                }

                break;
            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    Validate(item);
                }

                break;
            case JsonValueKind.String:
                element.GetString();
                break;
        }
    }
}
