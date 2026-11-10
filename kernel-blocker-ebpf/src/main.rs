#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};

// IPv4 source addresses are stored as u32 keys.
// Capacity: 1024 blocked IPv4 addresses.
#[map]
static BLOCKED_IPS: HashMap<u32, u8> = HashMap::pinned(1024, 0);

#[xdp]
pub fn kernel_blocker(ctx: XdpContext) -> u32 {
    match try_kernel_blocker(&ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

fn try_kernel_blocker(ctx: &XdpContext) -> Result<u32, u32> {
    let data = ctx.data() as *const u8;
    let data_end = ctx.data_end();

    // Ethernet header must be at least 14 bytes.
    if ctx.data() + 14 > data_end {
        return Err(1);
    }

    unsafe {
        // Ethernet EtherType: bytes 12 and 13.
        let ether_type = u16::from_be_bytes([*data.add(12), *data.add(13)]);

        // Only process IPv4 packets.
        if ether_type != 0x0800 {
            return Ok(xdp_action::XDP_PASS);
        }

        // IPv4 header starts immediately after Ethernet header.
        let ip = data.add(14);

        if ctx.data() + 34 > data_end {
            return Err(2);
        }

        let version_ihl = *ip;

        // Verify IPv4 version.
        if version_ihl >> 4 != 4 {
            return Ok(xdp_action::XDP_PASS);
        }

        let ihl = ((version_ihl & 0x0f) as usize) * 4;

        // IPv4 minimum header length is 20 bytes.
        if ihl < 20 {
            return Ok(xdp_action::XDP_PASS);
        }

        // Verify the complete IPv4 header is present.
        if ctx.data() + 14 + ihl > data_end {
            return Err(3);
        }

        // IPv4 source address: offset 12 from IPv4 header.
        let src_ip = u32::from_ne_bytes([*ip.add(12), *ip.add(13), *ip.add(14), *ip.add(15)]);

        // A matching map key means this source IP is blocked.
        if BLOCKED_IPS.get_ptr(&src_ip).is_some() {
            return Ok(xdp_action::XDP_DROP);
        }
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
