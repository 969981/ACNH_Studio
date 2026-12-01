using System.Text.Json;
using System.Text.Json.Serialization;

namespace Acnh.ItemInstances;

public sealed record ByteChange(byte Offset, byte Before, byte After);
public sealed record PreviewResult(string Context, ItemRecord Before, ItemRecord After,
    string BeforeHex, string AfterHex, uint AllowedMask, uint ChangedMask,
    IReadOnlyList<ByteChange> Changes, bool RuntimeVerified, bool WriteAllowed);

/// <summary>Strict transport adapter matching the Rust offline preview protocol.</summary>
public static class InstancePreview
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower
    };

    private static void Exact(JsonElement obj, params string[] names)
    {
        if (obj.ValueKind != JsonValueKind.Object) throw new JsonException("Expected object");
        var allowed = new HashSet<string>(names, StringComparer.Ordinal);
        foreach (var p in obj.EnumerateObject())
            if (!allowed.Remove(p.Name)) throw new JsonException("Unknown or duplicate property: " + p.Name);
        if (allowed.Count != 0) throw new JsonException("Missing required property");
    }

    private static string String(JsonElement obj, string name) =>
        obj.GetProperty(name).GetString() ?? throw new JsonException("Expected string");

    private static ItemRecord ParseHex(string s)
    {
        if (s.Length != 16 || !s.All(char.IsAsciiHexDigit)) throw new CodecException(CodecError.Length);
        return ItemRecord.Decode(Convert.FromHexString(s));
    }

    public static PreviewResult Execute(this InstanceCatalog catalog, JsonElement request)
    {
        Exact(request, "record_hex", "context", "operation");
        var before = ParseHex(String(request, "record_hex"));
        var context = String(request, "context");
        var op = request.GetProperty("operation");
        var kind = String(op, "kind");
        if (context is not ("inventory" or "field_flower")) throw new CodecException(CodecError.Gate);
        ItemRecord after;
        uint mask;
        ushort U16(string key) => op.GetProperty(key).GetUInt16();
        uint U32(string key) => op.GetProperty(key).GetUInt32();
        int I32(string key) => op.GetProperty(key).GetInt32();
        switch (context, kind)
        {
            case ("inventory", "quantity"):
                Exact(op, "kind", "value");
                after = catalog.WithQuantity(before, U16("value"), true); mask = 0xff; break;
            case ("inventory", "set_counter"):
                Exact(op, "kind", "value");
                after = catalog.WithCounter(before, U16("value"), true); mask = ItemRecord.UseMask; break;
            case ("inventory", "add_counter"):
                Exact(op, "kind", "delta");
                after = catalog.AddCounter(before, U32("delta"), true); mask = ItemRecord.UseMask; break;
            case ("inventory", "clear_counter"):
                Exact(op, "kind");
                after = catalog.ClearCounter(before, true); mask = ItemRecord.UseMask; break;
            case ("inventory", "set_body"):
                Exact(op, "kind", "index");
                after = catalog.WithBody(before, op.GetProperty("index").GetByte(), true); mask = 7; break;
            case ("inventory", "remake_combined"):
                Exact(op, "kind", "body", "mode", "value", "special");
                var intermediate = catalog.WithBody(before, op.GetProperty("body").GetByte(), true);
                after = catalog.WithRemake(intermediate, I32("mode"), I32("value"), true, op.GetProperty("special").GetBoolean());
                mask = ItemRecord.RemakeMask | 7; break;
            case ("inventory", "remake"):
                Exact(op, "kind", "mode", "value", "special");
                after = catalog.WithRemake(before, I32("mode"), I32("value"), true, op.GetProperty("special").GetBoolean());
                mask = ItemRecord.RemakeMask; break;
            case ("field_flower", "flower_genes"):
                Exact(op, "kind", "genes");
                var genes = op.GetProperty("genes").EnumerateArray().Select(x => x.GetByte()).ToArray();
                after = catalog.WithFlowerGenes(before, genes, true); mask = ItemRecord.GeneMask; break;
            case ("field_flower", "increment_flower_counter"):
                Exact(op, "kind");
                after = catalog.IncrementFlowerCounter(before, true); mask = ItemRecord.FlowerCounterMask; break;
            case ("field_flower", "set_flower_slot"):
                Exact(op, "kind", "slot");
                after = catalog.SetFlowerSlot(before, op.GetProperty("slot").GetByte(), true); mask = ItemRecord.FlowerSlotMask; break;
            case ("field_flower", "clear_flower_score"):
                Exact(op, "kind");
                after = catalog.ClearFlowerScore(before, true); mask = ItemRecord.FlowerCounterMask | ItemRecord.FlowerSlotMask; break;
            default: throw new CodecException(CodecError.Gate);
        }
        var a = before.Encode();
        var b = after.Encode();
        uint changed = before.FreeParam ^ after.FreeParam;
        if (!a.AsSpan(0, 4).SequenceEqual(b.AsSpan(0, 4)) || (changed & ~mask) != 0)
            throw new InvalidDataException("Edit modified protected bits");
        var changes = new List<ByteChange>();
        for (byte i = 0; i < 8; i++)
            if (a[i] != b[i]) changes.Add(new(i, a[i], b[i]));
        return new(context, before, after, Convert.ToHexString(a).ToLowerInvariant(), Convert.ToHexString(b).ToLowerInvariant(),
            mask, changed, changes, false, false);
    }
}
