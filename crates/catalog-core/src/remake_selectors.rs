//! Static replay of normal-path native remake selectors. Read-only diagnostic.
//! 01AE3210 / 01AE3A80 / 01AFEE38; not a setter or runtime permission.
use crate::{Result,item_instance::ItemRecord};
use serde::{Serialize,Deserialize};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all="snake_case")]
pub enum SpecialDesignState { Disabled, Enabled, Unknown }

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct SelectorDiagnostic {
    pub body_raw:u8,
    pub mode_raw:u8,
    pub value_raw:u8,
    pub body_resolved:u8,
    pub mode_resolved:u8,
    pub value_resolved:Option<u8>,
    pub common_pattern_index:Option<u8>,
    pub special_state:SpecialDesignState,
    pub runtime_verified:bool,
    pub write_allowed:bool,
}
/// Requires caller-supplied, already-resolved counts and a normal parameter pointer.
/// Unknown special state is not assumed to be enabled or disabled.
pub fn diagnose_selectors(r:ItemRecord,body_count:u8,fabric_count:u8,ability:u8,state:SpecialDesignState)->Result<SelectorDiagnostic>{
    if body_count>8 || fabric_count>8 || ability>2{return Err("invalid selector profile".into());}
    let b=(r.free_param&7) as u8;
    let m=((r.free_param>>3)&3) as u8;
    let v=((r.free_param>>5)&255) as u8;
    let body=if b<body_count{b}else{0};
    let mode=if fabric_count==0 || m==3{0}else{m};
    let value=if fabric_count==0{Some(0)}else{match mode{
        0=>Some(if v<fabric_count.max(1){v}else{0}),
        1=>Some(v),
        2 if v<100=>Some(v),
        2 if v>=108=>Some(0),
        2=>match state{SpecialDesignState::Enabled=>Some(v),SpecialDesignState::Disabled=>Some(0),SpecialDesignState::Unknown=>None},
        _=>unreachable!(),
    }};
    let common=if fabric_count!=0 && mode==1 && ability==2{value.filter(|x|*x<220)}else{None};
    Ok(SelectorDiagnostic{body_raw:b,mode_raw:m,value_raw:v,body_resolved:body,mode_resolved:mode,value_resolved:value,common_pattern_index:common,special_state:state,runtime_verified:false,write_allowed:false})
}
#[cfg(test)]
mod tests{
    use super::*;
    fn r(b:u8,m:u8,v:u8)->ItemRecord{ItemRecord{item_id:79,flag2:0xa5,flag3:0x5a,free_param:u32::from(b)|(u32::from(m)<<3)|(u32::from(v)<<5)}}
    #[test]fn native_boundary_fixtures(){
        use SpecialDesignState::*;
        assert_eq!(diagnose_selectors(r(7,3,9),3,4,2,Unknown).unwrap().value_resolved,Some(0));
        assert_eq!(diagnose_selectors(r(7,3,2),3,4,2,Unknown).unwrap().body_resolved,0);
        assert_eq!(diagnose_selectors(r(0,1,219),3,4,2,Unknown).unwrap().common_pattern_index,Some(219));
        assert_eq!(diagnose_selectors(r(0,1,220),3,4,2,Unknown).unwrap().common_pattern_index,None);
        assert_eq!(diagnose_selectors(r(0,1,219),3,4,1,Unknown).unwrap().common_pattern_index,None);
        assert_eq!(diagnose_selectors(r(0,1,219),3,0,2,Unknown).unwrap().value_resolved,Some(0));
        for v in 100..108{
            assert_eq!(diagnose_selectors(r(0,2,v),3,4,2,Enabled).unwrap().value_resolved,Some(v));
            assert_eq!(diagnose_selectors(r(0,2,v),3,4,2,Disabled).unwrap().value_resolved,Some(0));
            assert_eq!(diagnose_selectors(r(0,2,v),3,4,2,Unknown).unwrap().value_resolved,None);
        }
        assert_eq!(diagnose_selectors(r(0,2,99),3,4,2,Unknown).unwrap().value_resolved,Some(99));
        assert_eq!(diagnose_selectors(r(0,2,108),3,4,2,Enabled).unwrap().value_resolved,Some(0));
        assert!(diagnose_selectors(r(0,0,0),9,4,2,Unknown).is_err());
    }
    #[test]fn exhaustive_word_invariants(){
        for word in 0..=65535u32{
            let r=ItemRecord{item_id:79,flag2:0xa5,flag3:0x5a,free_param:word};
            for state in [SpecialDesignState::Disabled,SpecialDesignState::Enabled,SpecialDesignState::Unknown]{
                let d=diagnose_selectors(r,3,4,2,state).unwrap();
                assert!(d.body_resolved<3 && d.mode_resolved<3);
                if let Some(v)=d.common_pattern_index{assert!(v<220 && d.mode_resolved==1);}
                assert!(!d.runtime_verified&&!d.write_allowed);
            }
        }
    }
}
