use crate::error::Result;

#[cfg(feature = "live-capture")]
pub fn list_interfaces() -> Result<()> {
    use pcap::Device;

    let devices = Device::list()?;

    if devices.is_empty() {
        println!("No capture interfaces found.");
        return Ok(());
    }

    for device in devices {
        println!("{}", device.name);

        if let Some(description) = device.desc {
            println!("  description: {description}");
        }

        for address in device.addresses {
            println!("  address: {}", address.addr);
        }
    }

    Ok(())
}

#[cfg(not(feature = "live-capture"))]
pub fn list_interfaces() -> Result<()> {
    Err(crate::error::NetSpectreError::InvalidConfig(
        "live capture support is disabled; rebuild with --features live-capture and install the Npcap SDK/libpcap development files".to_string(),
    ))
}
