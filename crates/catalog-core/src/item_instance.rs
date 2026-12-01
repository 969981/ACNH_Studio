//! Offline ACNH 3.0.3 record primitives. Static catalog gates are not runtime proof.
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodecError { Length, Gate, Range, Unsupported }
impl fmt::Display for CodecError {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result { write!(f,"{:?}",self) }
}
impl std::error::Error for CodecError {}
pub type CodecResult<T> = std::result::Result<T,CodecError>;
pub const EMPTY_ID:u16=0xfffe;
pub const USE_MASK:u32=0x03ff0000;
pub const REMAKE_MASK:u32=0x00001ff8;
pub const GENE_MASK:u32=0xff;
pub const FLOWER_COUNTER_MASK:u32=0x1f00;
pub const FLOWER_SLOT_MASK:u32=0x7fe000;
pub const FLOWER_STATUS_MASK:u32=0x800000;
pub const FLOWER_GOLD_MASK:u32=0x1000000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemRecord { pub item_id:u16, pub flag2:u8, pub flag3:u8, pub free_param:u32 }
fn gate(eligible:bool)->CodecResult<()> { if eligible {Ok(())} else {Err(CodecError::Gate)} }

impl ItemRecord {
    pub fn decode(data:&[u8])->CodecResult<Self>{
        let b:[u8;8]=data.try_into().map_err(|_|CodecError::Length)?;
        Ok(Self{item_id:u16::from_le_bytes([b[0],b[1]]),flag2:b[2],flag3:b[3],free_param:u32::from_le_bytes([b[4],b[5],b[6],b[7]])})
    }
    pub fn encode(self)->[u8;8]{
        let mut b=[0;8];b[..2].copy_from_slice(&self.item_id.to_le_bytes());b[2]=self.flag2;b[3]=self.flag3;b[4..].copy_from_slice(&self.free_param.to_le_bytes());b
    }
    fn with_mask(self,mask:u32,value:u32)->Self{Self{free_param:(self.free_param&!mask)|(value&mask),..self}}
    pub fn quantity(self,limit:u16,eligible:bool)->CodecResult<u16>{
        gate(eligible)?;
        if self.item_id==EMPTY_ID||![3,5,10,30,50,99].contains(&limit){return Err(CodecError::Unsupported)}
        let n=(self.free_param&255) as u16+1;
        if n>limit {Err(CodecError::Range)} else {Ok(n)}
    }
    pub fn with_quantity(self,value:u16,limit:u16,eligible:bool)->CodecResult<Self>{
        self.quantity(limit,eligible)?;
        if value==0||value>limit{return Err(CodecError::Range)}
        Ok(self.with_mask(255,u32::from(value)-1))
    }
    pub fn use_count(self,eligible:bool)->CodecResult<u16>{
        gate(eligible)?;Ok(((self.free_param&USE_MASK)>>16) as u16)
    }
    pub fn with_use_count(self,value:u16,eligible:bool)->CodecResult<Self>{
        gate(eligible)?;if value>1023{return Err(CodecError::Range)}
        Ok(self.with_mask(USE_MASK,u32::from(value)<<16))
    }
    pub fn clear_use_count(self,eligible:bool)->CodecResult<Self>{self.with_use_count(0,eligible)}
    pub fn add_use_count(self,delta:u32,eligible:bool)->CodecResult<Self>{
        let count=u32::from(self.use_count(eligible)?);
        if delta>i32::MAX as u32-1023{return Err(CodecError::Range)}
        self.with_use_count((count+delta).min(999) as u16,eligible)
    }
    pub fn remaining(self,limit:i32,eligible:bool)->CodecResult<i32>{
        if limit<=0{return Err(CodecError::Unsupported)}
        Ok(limit-i32::from(self.use_count(eligible)?))
    }
    pub fn remake(self,eligible:bool)->CodecResult<(u8,u8,u8,u8)>{
        gate(eligible)?;Ok(decode_remake(self.free_param as u16))
    }
    pub fn with_remake(self,mode:i32,value:i32,count:i32,cap:i32,eligible:bool,special:bool)->CodecResult<Self>{
        let w=encode_remake(self.free_param as u16,mode,value,count,cap,eligible,special)?;
        Ok(self.with_mask(0xffff,u32::from(w)))
    }
    pub fn flower(self,field_gate:bool)->CodecResult<FlowerFields>{
        gate(field_gate)?;
        Ok(FlowerFields{gene_byte:(self.free_param&255) as u8,counter:((self.free_param>>8)&31) as u8,slots:((self.free_param>>13)&1023) as u16,status:self.free_param&FLOWER_STATUS_MASK!=0,gold:self.free_param&FLOWER_GOLD_MASK!=0,unknown:self.free_param&0xfe000000})
    }
    pub fn with_flower_genes(self,genes:[u8;4],field_gate:bool)->CodecResult<Self>{
        gate(field_gate)?;Ok(self.with_mask(GENE_MASK,u32::from(encode_genes(genes)?)))
    }
    pub fn increment_flower_counter(self,field_gate:bool)->CodecResult<Self>{
        let n=self.flower(field_gate)?.counter;
        Ok(self.with_mask(FLOWER_COUNTER_MASK,u32::from(if n<20{n+1}else{n})<<8))
    }
    pub fn set_flower_slot(self,slot:u8,field_gate:bool)->CodecResult<Self>{
        let f=self.flower(field_gate)?;if slot>=10{return Err(CodecError::Range)}
        Ok(self.with_mask(FLOWER_SLOT_MASK,u32::from(f.slots|(1u16<<slot))<<13))
    }
    pub fn clear_flower_score(self,field_gate:bool)->CodecResult<Self>{
        gate(field_gate)?;Ok(self.with_mask(FLOWER_COUNTER_MASK|FLOWER_SLOT_MASK,0))
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub struct FlowerFields{pub gene_byte:u8,pub counter:u8,pub slots:u16,pub status:bool,pub gold:bool,pub unknown:u32}
pub fn decode_genes(byte:u8)->[u8;4]{std::array::from_fn(|i|[0,1,1,2][usize::from((byte>>(2*i))&3)])}
pub fn encode_genes(genes:[u8;4])->CodecResult<u8>{
    let mut out=0;for (i,g) in genes.into_iter().enumerate(){
        let b=match g{0=>0,1=>1,2=>3,_=>return Err(CodecError::Range)};out|=b<<(2*i);
    }Ok(out)
}
pub fn decode_remake(word:u16)->(u8,u8,u8,u8){
    ((word&7) as u8,((word>>3)&3) as u8,((word>>5)&255) as u8,((word>>13)&7) as u8)
}
pub fn encode_remake(word:u16,mode:i32,mut value:i32,count:i32,cap:i32,eligible:bool,special:bool)->CodecResult<u16>{
    gate(eligible)?;
    if !(1..=8).contains(&count)||!(0..=2).contains(&cap){return Err(CodecError::Range)}
    match mode{
        0 if !special && (0..count).contains(&value)=>{},
        1 if !special && cap==2 && (0..=255).contains(&value)=>{},
        2 if cap==1||cap==2=>{
            if special{if !(0..=8).contains(&value){return Err(CodecError::Range)}value+=100}
            else if !(0..=99).contains(&value){return Err(CodecError::Range)}
        },
        _=>return Err(CodecError::Unsupported)
    }
    Ok((word&0xe007)|((mode as u16)<<3)|((value as u16)<<5))
}

#[cfg(test)]
mod tests{
    use super::*;
    fn rec(word:u32)->ItemRecord{ItemRecord{item_id:2100,flag2:0xa5,flag3:0x5a,free_param:word}}
    #[test]fn record_layout(){
        let r=rec(0x01234567);assert_eq!(r.encode(),[0x34,0x08,0xa5,0x5a,0x67,0x45,0x23,0x01]);
        assert_eq!(ItemRecord::decode(&r.encode()),Ok(r));assert!(ItemRecord::decode(&[0;7]).is_err());
    }
    #[test]fn exhaustive_counter(){
        for half in 0..=65535u32{
            let r=rec((half<<16)|0xabcd);
            assert_eq!(r.use_count(true).unwrap(),(half&1023) as u16);
            for d in [0,1,2,10,999]{
                let z=r.add_use_count(d,true).unwrap();assert_eq!(z.free_param,(((half&0xfc00)|((half&1023)+d).min(999))<<16)|0xabcd);
            }
            assert_eq!(r.clear_use_count(true).unwrap().free_param,((half&0xfc00)<<16)|0xabcd);
        }
    }
    #[test]fn gates(){
        let r=rec(0x12340000);
        assert!(r.with_quantity(1,5,false).is_err());assert!(r.with_use_count(0,false).is_err());
        assert!(r.with_remake(0,0,1,0,false,false).is_err());assert!(r.with_flower_genes([0;4],false).is_err());
        assert!(r.with_use_count(1024,true).is_err());assert!(r.add_use_count(i32::MAX as u32,true).is_err());
        assert!(r.with_remake(2,9,8,2,true,true).is_err());assert!(r.set_flower_slot(10,true).is_err());
    }
    #[test]fn all_genes(){
        for b in 0..=255u8{let g=decode_genes(b);assert_eq!(decode_genes(encode_genes(g).unwrap()),g)}
    }
}
