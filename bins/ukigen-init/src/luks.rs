//! LUKS unlock orchestration (stage 2 fills this in).

use crate::blkinfo::BlkInfo;
use crate::mapping::LuksMapping;

pub fn handle_block_device(blk: &BlkInfo) -> Result<(), String> {
    Err(format!("{}: LUKS unlock is not implemented yet in ukigen-init", blk.path))
}

pub fn probe_header_on_device(_m: &LuksMapping) -> Option<BlkInfo> {
    None
}
