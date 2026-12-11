using System.Text.Json;
using System.Text.Json.Serialization;

namespace Pila.CredentialSdk.DidComm.Credential.Common.Util;

/// <summary>
/// Go util.TimeWrapper: a time that is written back exactly as it was read. A constructed one is written as
/// RFC 3339 with nanoseconds trimmed.
/// </summary>
[JsonConverter(typeof(TimeWrapperConverter))]
public sealed class TimeWrapper
{
    private readonly string? _source;

    public DateTimeOffset Time { get; }

    public TimeWrapper(DateTimeOffset time) => Time = time;

    private TimeWrapper(DateTimeOffset time, string source) : this(time) => _source = source;

    /// <summary>RFC 3339, or the same without a zone, read as UTC. Throws <see cref="FormatException"/>.</summary>
    public static TimeWrapper Parse(string value) =>
        new(Rfc3339.TryParse(value, out var time) ? time : Rfc3339.Parse(value + "Z"), value);

    public string FormatToString() => _source ?? Rfc3339.Format(Time);

    public override string ToString() => FormatToString();
}

internal sealed class TimeWrapperConverter : JsonConverter<TimeWrapper>
{
    public override TimeWrapper? Read(ref Utf8JsonReader reader, Type type, JsonSerializerOptions options)
    {
        if (reader.TokenType != JsonTokenType.String) throw new JsonException("a time must be a string");
        try { return TimeWrapper.Parse(reader.GetString()!); }
        catch (FormatException e) { throw new JsonException(e.Message, e); }
    }

    public override void Write(Utf8JsonWriter writer, TimeWrapper value, JsonSerializerOptions options) =>
        writer.WriteStringValue(value.FormatToString());
}
