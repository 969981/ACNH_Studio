using System;
using System.Buffers.Binary;

namespace Acnh.ItemInstances;

public enum CodecError { Length, Gate, Range, Unsupported }
public sealed class CodecException(CodecError error) : Exception(error.ToString())
{
    public CodecError Error { get; } = error;
}

/// <summary>Offline eight-byte ACNH 3.0.3 record; static gates are not runtime proof.</summary>
public readonly record struct ItemRecord(ushort ItemId, byte Flag2, byte Flag3, uint FreeParam)
{
    public const ushort EmptyId = 0xfffe;
    public const uint UseMask = 0x03ff0000, RemakeMask = 0x1ff8, GeneMask = 0xff,
        FlowerCounterMask = 0x1f00, FlowerSlotMask = 0x7fe000,
        FlowerStatusMask = 0x800000, FlowerGoldMask = 0x1000000;
    private static void Gate(bool eligible) { if (!eligible) throw new CodecException(CodecError.Gate); }
    public static ItemRecord Decode(ReadOnlySpan<byte> data)
    {
        if (data.Length != 8) throw new CodecException(CodecError.Length);
        return new(BinaryPrimitives.ReadUInt16LittleEndian(data), data[2], data[3],
            BinaryPrimitives.ReadUInt32LittleEndian(data[4..]));
    }
    public byte[] Encode()
    {
        var data = new byte[8];
        BinaryPrimitives.WriteUInt16LittleEndian(data, ItemId);
        data[2] = Flag2; data[3] = Flag3;
        BinaryPrimitives.WriteUInt32LittleEndian(data.AsSpan(4), FreeParam);
        return data;
    }
    private ItemRecord WithMask(uint mask, uint value) => this with { FreeParam = (FreeParam & ~mask) | (value & mask) };
    public ushort Quantity(ushort limit, bool eligible)
    {
        Gate(eligible);
        if (ItemId == EmptyId || limit is not (3 or 5 or 10 or 30 or 50 or 99))
            throw new CodecException(CodecError.Unsupported);
        var n = (ushort)((FreeParam & 255) + 1);
        if (n > limit) throw new CodecException(CodecError.Range);
        return n;
    }
    public ItemRecord WithQuantity(ushort value, ushort limit, bool eligible)
    {
        _ = Quantity(limit, eligible);
        if (value == 0 || value > limit) throw new CodecException(CodecError.Range);
        return WithMask(255, (uint)value - 1);
    }
    public ushort UseCount(bool eligible) { Gate(eligible); return (ushort)((FreeParam & UseMask) >> 16); }
    public ItemRecord WithUseCount(ushort value, bool eligible)
    {
        Gate(eligible);
        if (value > 1023) throw new CodecException(CodecError.Range);
        return WithMask(UseMask, (uint)value << 16);
    }
    public ItemRecord ClearUseCount(bool eligible) => WithUseCount(0, eligible);
    public ItemRecord AddUseCount(uint delta, bool eligible)
    {
        uint count = UseCount(eligible);
        if (delta > int.MaxValue - 1023u) throw new CodecException(CodecError.Range);
        return WithUseCount((ushort)Math.Min(count + delta, 999u), eligible);
    }
    public int Remaining(int limit, bool eligible)
    {
        if (limit <= 0) throw new CodecException(CodecError.Unsupported);
        return limit - UseCount(eligible);
    }
    public static (byte Body, byte Mode, byte Value, byte Unknown) DecodeRemake(ushort word) =>
        ((byte)(word & 7), (byte)((word >> 3) & 3), (byte)((word >> 5) & 255), (byte)((word >> 13) & 7));
    public static ushort EncodeRemake(ushort word, int mode, int value, int count, int cap, bool eligible, bool special)
    {
        Gate(eligible);
        if (count is < 1 or > 8 || cap is < 0 or > 2) throw new CodecException(CodecError.Range);
        switch (mode)
        {
            case 0 when !special && value >= 0 && value < count: break;
            case 1 when !special && cap == 2 && value is >= 0 and <= 255: break;
            case 2 when cap is 1 or 2:
                if (special) { if (value is < 0 or > 8) throw new CodecException(CodecError.Range); value += 100; }
                else if (value is < 0 or > 99) throw new CodecException(CodecError.Range);
                break;
            default: throw new CodecException(CodecError.Unsupported);
        }
        return (ushort)((word & 0xe007) | (mode << 3) | (value << 5));
    }
    public (byte Body, byte Mode, byte Value, byte Unknown) Remake(bool eligible)
    { Gate(eligible); return DecodeRemake((ushort)FreeParam); }
    public ItemRecord WithRemake(int mode, int value, int count, int cap, bool eligible, bool special) =>
        WithMask(0xffff, EncodeRemake((ushort)FreeParam, mode, value, count, cap, eligible, special));
    public static byte[] DecodeGenes(byte value)
    {
        byte[] map = [0, 1, 1, 2];
        return [map[value & 3], map[(value >> 2) & 3], map[(value >> 4) & 3], map[(value >> 6) & 3]];
    }
    public static byte EncodeGenes(ReadOnlySpan<byte> genes)
    {
        if (genes.Length != 4) throw new CodecException(CodecError.Length);
        int output = 0;
        for (int i = 0; i < 4; i++)
            output |= (genes[i] switch { 0 => 0, 1 => 1, 2 => 3, _ => throw new CodecException(CodecError.Range) }) << (2 * i);
        return (byte)output;
    }
    public FlowerFields Flower(bool fieldGate)
    {
        Gate(fieldGate);
        return new((byte)(FreeParam & 255), (byte)((FreeParam >> 8) & 31), (ushort)((FreeParam >> 13) & 1023),
            (FreeParam & FlowerStatusMask) != 0, (FreeParam & FlowerGoldMask) != 0, FreeParam & 0xfe000000);
    }
    public ItemRecord WithFlowerGenes(ReadOnlySpan<byte> genes, bool fieldGate)
    { Gate(fieldGate); return WithMask(GeneMask, EncodeGenes(genes)); }
    public ItemRecord IncrementFlowerCounter(bool fieldGate)
    {
        var n = Flower(fieldGate).Counter;
        return WithMask(FlowerCounterMask, (uint)(n < 20 ? n + 1 : n) << 8);
    }
    public ItemRecord SetFlowerSlot(byte slot, bool fieldGate)
    {
        var f = Flower(fieldGate);
        if (slot >= 10) throw new CodecException(CodecError.Range);
        return WithMask(FlowerSlotMask, (uint)(f.Slots | (1 << slot)) << 13);
    }
    public ItemRecord ClearFlowerScore(bool fieldGate)
    { Gate(fieldGate); return WithMask(FlowerCounterMask | FlowerSlotMask, 0); }
}
public readonly record struct FlowerFields(byte GeneByte, byte Counter, ushort Slots, bool Status, bool Gold, uint Unknown);
