using Acnh.ItemInstances;
using System.Text.Json;
using System.Security.Cryptography;

static void Check(bool condition, string message)
{
    if (!condition) throw new InvalidDataException(message);
}
static void Reject(Action action, CodecError error)
{
    try { action(); } catch (CodecException e) when (e.Error == error) { return; }
    throw new InvalidDataException($"Expected {error}");
}
static ItemRecord Rec(uint word) => new(2100, 165, 90, word);
var sample = Rec(0x01234567);
Check(sample.Encode().SequenceEqual(new byte[]{0x34,0x08,0xa5,0x5a,0x67,0x45,0x23,0x01}), "layout");
Check(ItemRecord.Decode(sample.Encode()) == sample, "record round trip");
Reject(() => ItemRecord.Decode(new byte[7]), CodecError.Length);
Reject(() => sample.WithUseCount(0,false), CodecError.Gate);
Reject(() => sample.WithUseCount(1024,true), CodecError.Range);
Reject(() => sample.AddUseCount(uint.MaxValue,true), CodecError.Range);
Reject(() => sample.SetFlowerSlot(10,true), CodecError.Range);
Reject(() => sample.WithFlowerGenes(new byte[]{0,0,0,3},true), CodecError.Range);
Reject(() => new ItemRecord(ItemRecord.EmptyId,0,0,0).Quantity(10,true), CodecError.Unsupported);
Check(Rec(0xfc05abcd).ClearUseCount(true).FreeParam == 0xfc00abcd,"clear mask");
Check(Rec(0x00050000).Remaining(100,true)==95,"remaining");
for(int b=0;b<256;b++)
{
    var g=ItemRecord.DecodeGenes((byte)b);
    Check(ItemRecord.DecodeGenes(ItemRecord.EncodeGenes(g)).SequenceEqual(g),"gene round trip");
}
if(args.Length!=1) throw new ArgumentException("Specify pinned vectors.ndjson");
const string expectedSha="507d1bdbcec5f6fcd3a89df0c3aa2ef882d62990a80037f3012438c7811b5e6d";
using(var stream=File.OpenRead(args[0]))
    Check(Convert.ToHexString(SHA256.HashData(stream)).Equals(expectedSha,StringComparison.OrdinalIgnoreCase),"vector digest mismatch");
int count=0;
foreach(var line in File.ReadLines(args[0]))
{
    using var doc=JsonDocument.Parse(line);
    var v=doc.RootElement;
    uint U(string k)=>v.GetProperty(k).GetUInt32();
    int I(string k)=>v.GetProperty(k).GetInt32();
    bool B(string k)=>v.GetProperty(k).GetBoolean();
    var expected=v.GetProperty("expected");
    bool ok;
    switch(v.GetProperty("op").GetString())
    {
        case "remake":
            ushort? result=null;
            try { result=ItemRecord.EncodeRemake((ushort)U("word"),I("mode"),I("value"),I("count"),I("cap"),B("eligible"),B("special")); }
            catch(CodecException) { }
            ok=expected.ValueKind==JsonValueKind.Null ? result is null : result==expected.GetUInt16();
            break;
        case "counter":
            ok=Rec(U("word")).AddUseCount(U("delta"),true).FreeParam==expected.GetUInt32();break;
        case "quantity":
            ok=Rec(U("word")).WithQuantity((ushort)U("value"),(ushort)U("limit"),true).FreeParam==expected.GetUInt32();break;
        case "genes":
            ok=ItemRecord.DecodeGenes((byte)U("byte")).SequenceEqual(expected.EnumerateArray().Select(x=>x.GetByte()));break;
        case "flower":
            ok=Rec(U("word")).IncrementFlowerCounter(true).SetFlowerSlot((byte)U("slot"),true).FreeParam==expected.GetUInt32();break;
        default: throw new InvalidDataException("unknown op");
    }
    Check(ok,$"Parity mismatch #{count}: {line}");
    count++;
}
Check(count==329806,$"Unexpected vector count {count}");
Console.WriteLine($"C# pinned Python parity: {count} cases; SHA256 {expectedSha}");
