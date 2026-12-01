using Acnh.ItemInstances;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text.Json;

static void Check(bool ok,string message) { if (!ok) throw new InvalidDataException(message); }
static bool Allowed(Action f) { try { f(); return true; } catch (CodecException) { return false; } }
static ItemRecord Rec(ushort id,uint word=0) => new(id,0xa5,0x5a,word);
if (args.Length==3 && args[2]=="--benchmark")
{
    var watch=System.Diagnostics.Stopwatch.StartNew();
    var catalog=InstanceCatalog.Open(args[0],args[1]);
    double openMs=watch.Elapsed.TotalMilliseconds;
    const int iterations=10000;
    var r=Rec(2100,0x80050000);
    uint checksum=0;
    for(int i=0;i<100;i++) checksum^=catalog.WithCounter(r,(ushort)(i%1000),true).FreeParam;
    watch.Restart();
    for(int i=0;i<iterations;i++) checksum^=catalog.WithCounter(r,(ushort)(i%1000),true).FreeParam;
    double dispatchNs=watch.Elapsed.TotalNanoseconds/iterations;
    watch.Restart();
    for(int i=0;i<iterations;i++) checksum^=r.WithUseCount((ushort)(i%1000),true).FreeParam;
    double codecNs=watch.Elapsed.TotalNanoseconds/iterations;
    Console.WriteLine(FormattableString.Invariant($"Instance benchmark C#: open_ms={openMs:F3}, dispatch_ns={dispatchNs:F3}, codec_ns={codecNs:F3}, iterations={iterations}, checksum={checksum}"));
    return;
}
if (args.Length==3 && args[2]=="--preview-batch")
{
    var catalog=InstanceCatalog.Open(args[0],args[1]);
    string? line;
    while((line=Console.ReadLine())!=null)
    {
        try
        {
            using var doc=JsonDocument.Parse(line);
            var result=catalog.Execute(doc.RootElement);
            Console.WriteLine(JsonSerializer.Serialize(new {ok=true,result},InstancePreview.JsonOptions));
        }
        catch(Exception e) when (e is CodecException or JsonException or InvalidOperationException or FormatException or KeyNotFoundException or OverflowException)
        {
            Console.WriteLine(JsonSerializer.Serialize(new {ok=false,error=e.Message}));
        }
    }
    return;
}
if (args.Length!=2) throw new ArgumentException("Provide candidate database and manifest");
var c=InstanceCatalog.Open(args[0],args[1]);
Check(c.InventoryCount==11178,"inventory count");
Check(c.FieldCount==184,"field count");
using var db=new SqliteConnection(new SqliteConnectionStringBuilder{DataSource=args[0],Mode=SqliteOpenMode.ReadOnly}.ToString());
db.Open();
int n=0,stacks=0,counters=0,remakes=0,flowers=0,denominations=0;
using(var cmd=db.CreateCommand())
{
    cmd.CommandText="SELECT item_id,quantity_model,stack_limit,counter_eligible,effective_limit,remake_count_b,remake_ability,native_parameter_type FROM item_instance_profile ORDER BY item_id";
    using var row=cmd.ExecuteReader();
    while(row.Read())
    {
        var id=checked((ushort)row.GetInt32(0));
        if(id==ItemRecord.EmptyId){Check(!Allowed(()=>c.Profile(id)),"empty");continue;}
        var r=Rec(id);
        var stack=row.GetString(1)=="ordinary_count_low_byte_conditional" && !row.IsDBNull(2) && row.GetInt32(2) is 3 or 5 or 10 or 30 or 50 or 99;
        var counter=row.GetBoolean(3);
        var remake=!row.IsDBNull(5)&&row.GetInt32(5)>=1&&!row.IsDBNull(7)&&row.GetString(7) is "Ftr" or "Tool" or "Smartphone" or "SettingLadder";
        Check(Allowed(()=>c.Quantity(r,true))==stack,$"quantity {id}");
        Check(Allowed(()=>c.Counter(r,true))==counter,$"counter {id}");
        Check(Allowed(()=>c.Remake(r,true))==remake,$"remake {id}");
        Check(!Allowed(()=>c.Quantity(r,false))&&!Allowed(()=>c.Counter(r,false))&&!Allowed(()=>c.Remake(r,false)),$"context {id}");
        if(stack)
        {
            stacks++; var limit=(ushort)row.GetInt32(2);
            var z=c.WithQuantity(Rec(id,0xfc00aa00),limit,true);
            Check(z==Rec(id,0xfc00aa00u+(uint)limit-1),$"quantity mask {id}");
            Check(!Allowed(()=>c.WithQuantity(r,(ushort)(limit+1),true)),$"quantity range {id}");
        }
        if(counter)
        {
            counters++;
            Check(c.AddCounter(Rec(id,0x80050000),2,true)==Rec(id,0x80070000),$"counter mask {id}");
            Check(!Allowed(()=>c.WithCounter(r,1024,true)),$"counter range {id}");
        }
        if(remake) remakes++;
        n++;
    }
}
using(var cmd=db.CreateCommand())
{
    cmd.CommandText="SELECT plant_id FROM field_flower_instance_profile ORDER BY plant_id";
    using var row=cmd.ExecuteReader();
    while(row.Read())
    {
        var id=(ushort)row.GetInt32(0); var r=Rec(id,0xfe00003f);
        Check(c.SetFlowerSlot(r,9,true)==Rec(id,0xfe40003f),$"field slot {id}");
        Check(!Allowed(()=>c.Flower(r,false))&&!Allowed(()=>c.SetFlowerSlot(r,10,true)),$"field gates {id}");
        flowers++;
    }
}
using(var cmd=db.CreateCommand())
{
    cmd.CommandText="SELECT nominal_unit, nominal_amount, MIN(item_id), COUNT(*) FROM item_instance_profile WHERE nominal_unit IN ('bell','turnip') AND nominal_amount>0 GROUP BY nominal_unit,nominal_amount";
    using var row=cmd.ExecuteReader();
    while(row.Read())
    {
        var unit=row.GetString(0);var amount=row.GetInt64(1);var id=(ushort)row.GetInt32(2);
        if(row.GetInt32(3)==1 && id!=ItemRecord.EmptyId) Check(c.Denomination(unit,amount)==id,"denomination");
        else Check(!Allowed(()=>c.Denomination(unit,amount)),"ambiguous denomination");
        denominations++;
    }
}
Check(n==11178&&stacks==252&&counters==82&&flowers==184,"dispatch totals");
Check(c.Remaining(Rec(2100,5<<16),true)==95,"remaining");
Check(!Allowed(()=>c.Profile(60279))&&!Allowed(()=>c.Flower(Rec(2100),true)),"namespace separation");
var temp=Path.GetTempFileName();
try
{
    File.WriteAllText(temp,JsonSerializer.Serialize(new {item_instance_scope_gate=true,sqlite_sha256=new string('0',64)}));
    bool rejected=false;try{_ = InstanceCatalog.Open(args[0],temp);}catch(InvalidDataException){rejected=true;}
    Check(rejected,"wrong digest accepted");
    File.WriteAllText(temp,JsonSerializer.Serialize(new {item_instance_scope_gate=false,sqlite_sha256="ignored"}));
    rejected=false;try{_ = InstanceCatalog.Open(args[0],temp);}catch(InvalidDataException){rejected=true;}
    Check(rejected,"wrong scope accepted");
}
finally {File.Delete(temp);}
Console.WriteLine($"C# real dispatch: {n} inventory IDs, {counters} counter, {stacks} stack, {remakes} remake, {flowers} field, {denominations} denomination groups");
