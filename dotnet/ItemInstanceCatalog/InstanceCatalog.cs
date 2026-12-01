using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.Json;

namespace Acnh.ItemInstances;

public sealed record InstanceProfile(ushort ItemId, string QuantityModel, ushort? StackLimit,
    bool CounterEligible, int? EffectiveLimit, int? RemakeCountB, int? RemakeAbility, string? NativeParameterType, int? RemakeCountA)
{
    public ushort? OrdinaryStackLimit =>
        QuantityModel == "ordinary_count_low_byte_conditional" && StackLimit is 3 or 5 or 10 or 30 or 50 or 99
        ? StackLimit : null;
    public bool RemakeCandidate => RemakeCountB >= 1 && NativeParameterType is "Ftr" or "Tool" or "Smartphone" or "SettingLadder";
}

/// <summary>Immutable, read-only snapshot of a verified candidate; never performs game I/O.</summary>
public sealed class InstanceCatalog
{
    private readonly Dictionary<ushort, InstanceProfile> inventory = new();
    private readonly HashSet<ushort> flowers = new();
    private readonly Dictionary<(string, long), List<ushort>> denominations = new();
    private static CodecException Unsupported() => new(CodecError.Unsupported);
    private static void Gate(bool context) { if (!context) throw new CodecException(CodecError.Gate); }
    public int InventoryCount => inventory.Count;
    public int FieldCount => flowers.Count;

    private static string Hash(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream));
    }
    public static InstanceCatalog Open(string dbPath, string manifestPath)
    {
        using var manifest = JsonDocument.Parse(File.ReadAllText(manifestPath));
        var root = manifest.RootElement;
        if (!root.TryGetProperty("item_instance_scope_gate", out var scope) || scope.ValueKind != JsonValueKind.True)
            throw new InvalidDataException("Instance scope not accepted");
        var expected = root.GetProperty("sqlite_sha256").GetString();
        var fullPath = Path.GetFullPath(dbPath);
        if (!Hash(fullPath).Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Database SHA256 mismatch");
        var builder = new SqliteConnectionStringBuilder { DataSource = fullPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false };
        using var db = new SqliteConnection(builder.ToString());
        db.Open();
        using (var cmd = db.CreateCommand()) { cmd.CommandText = "PRAGMA query_only=ON"; cmd.ExecuteNonQuery(); }
        var catalog = new InstanceCatalog();
        using (var cmd = db.CreateCommand())
        {
            cmd.CommandText = "SELECT item_id,quantity_model,stack_limit,counter_eligible,effective_limit,remake_count_b,remake_ability,native_parameter_type,nominal_unit,nominal_amount,remake_count_a FROM item_instance_profile ORDER BY item_id";
            using var row = cmd.ExecuteReader();
            while (row.Read())
            {
                int? Int(int i) => row.IsDBNull(i) ? null : row.GetInt32(i);
                string? Str(int i) => row.IsDBNull(i) ? null : row.GetString(i);
                var id = checked((ushort)row.GetInt32(0));
                var p = new InstanceProfile(id, row.GetString(1), row.IsDBNull(2) ? null : checked((ushort)row.GetInt32(2)),
                    row.GetBoolean(3), Int(4), Int(5), Int(6), Str(7), Int(10));
                catalog.inventory.Add(id, p);
                if (Str(8) is string unit && !row.IsDBNull(9))
                {
                    var key = (unit, row.GetInt64(9));
                    if (!catalog.denominations.TryGetValue(key, out var ids))
                        catalog.denominations.Add(key, ids = new List<ushort>());
                    ids.Add(id);
                }
            }
        }
        using (var cmd = db.CreateCommand())
        {
            cmd.CommandText = "SELECT plant_id FROM field_flower_instance_profile";
            using var row = cmd.ExecuteReader();
            while (row.Read())
                if (!catalog.flowers.Add(checked((ushort)row.GetInt32(0))))
                    throw new InvalidDataException("Duplicate field plant ID");
        }
        db.Close();
        if (!Hash(fullPath).Equals(expected, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Database changed while loading");
        return catalog;
    }
    public InstanceProfile Profile(ushort id) =>
        id != ItemRecord.EmptyId && inventory.TryGetValue(id, out var p) ? p : throw Unsupported();
    private ushort Stack(ItemRecord r) => Profile(r.ItemId).OrdinaryStackLimit ?? throw Unsupported();
    public ushort Quantity(ItemRecord r, bool context) => r.Quantity(Stack(r), context);
    public ItemRecord WithQuantity(ItemRecord r, ushort value, bool context) => r.WithQuantity(value, Stack(r), context);
    private InstanceProfile CounterProfile(ItemRecord r)
    {
        var p = Profile(r.ItemId);
        return p.CounterEligible ? p : throw Unsupported();
    }
    public ushort Counter(ItemRecord r, bool context) { _ = CounterProfile(r); return r.UseCount(context); }
    public ItemRecord WithCounter(ItemRecord r, ushort value, bool context) { _ = Counter(r, context); return r.WithUseCount(value, context); }
    public ItemRecord AddCounter(ItemRecord r, uint delta, bool context) { _ = Counter(r, context); return r.AddUseCount(delta, context); }
    public ItemRecord ClearCounter(ItemRecord r, bool context) { _ = Counter(r, context); return r.ClearUseCount(context); }
    public int Remaining(ItemRecord r, bool context) => r.Remaining(CounterProfile(r).EffectiveLimit ?? throw Unsupported(), context);
    private InstanceProfile RemakeProfile(ItemRecord r, bool context)
    {
        Gate(context);
        var p = Profile(r.ItemId);
        return p.RemakeCandidate ? p : throw Unsupported();
    }
    public (byte Body, byte Mode, byte Value, byte Unknown) Remake(ItemRecord r, bool context)
    { _ = RemakeProfile(r, context); return r.Remake(context); }
    public ItemRecord WithRemake(ItemRecord r, int mode, int value, bool context, bool special)
    {
        var p = RemakeProfile(r, context);
        return r.WithRemake(mode, value, p.RemakeCountB ?? throw Unsupported(), p.RemakeAbility ?? throw Unsupported(), context, special);
    }
    public ItemRecord WithBody(ItemRecord r, byte index, bool context)
    {
        Gate(context);
        var p = Profile(r.ItemId);
        if (p.NativeParameterType is not ("Ftr" or "Tool" or "Smartphone" or "SettingLadder") ||
            p.RemakeCountA is not int count || count < 1 || count > 8) throw Unsupported();
        if (index >= count) throw new CodecException(CodecError.Range);
        return r with { FreeParam = (r.FreeParam & ~7u) | index };
    }
    public ushort Denomination(string unit, long amount)
    {
        if (amount <= 0 || unit is not ("bell" or "turnip")) throw new CodecException(CodecError.Range);
        if (!denominations.TryGetValue((unit, amount), out var ids) || ids.Count != 1 || ids[0] == ItemRecord.EmptyId)
            throw Unsupported();
        return ids[0];
    }
    private void Field(ItemRecord r, bool context)
    { Gate(context); if (r.ItemId == ItemRecord.EmptyId || !flowers.Contains(r.ItemId)) throw Unsupported(); }
    public FlowerFields Flower(ItemRecord r, bool context) { Field(r, context); return r.Flower(context); }
    public ItemRecord WithFlowerGenes(ItemRecord r, ReadOnlySpan<byte> genes, bool context)
    { Field(r, context); return r.WithFlowerGenes(genes, context); }
    public ItemRecord IncrementFlowerCounter(ItemRecord r, bool context) { Field(r, context); return r.IncrementFlowerCounter(context); }
    public ItemRecord SetFlowerSlot(ItemRecord r, byte slot, bool context) { Field(r, context); return r.SetFlowerSlot(slot, context); }
    public ItemRecord ClearFlowerScore(ItemRecord r, bool context) { Field(r, context); return r.ClearFlowerScore(context); }
}
