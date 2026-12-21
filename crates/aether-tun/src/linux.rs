use super::{TunConfig, TunDevice, TunError};
use std::ffi::CString;
use std::fs::OpenOptions;
use std::os::unix::io::AsRawFd;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const IFF_TUN: libc::c_short = 0x0001;
const IFF_NO_PI: libc::c_short = 0x1000;

#[repr(C)]
struct IfReq {
    name: [libc::c_char; 16],
    flags: libc::c_short,
    pad: [u8; 22],
}

pub fn create(config: &TunConfig) -> Result<TunDevice, TunError> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(|err| TunError::Open(err.to_string()))?;

    let mut req = IfReq {
        name: [0; 16],
        flags: IFF_TUN | IFF_NO_PI,
        pad: [0; 22],
    };
    let bytes = config.name.as_bytes();
    if bytes.len() >= 16 {
        return Err(TunError::Open("interface name is too long".into()));
    }
    for (idx, byte) in bytes.iter().enumerate() {
        req.name[idx] = *byte as libc::c_char;
    }

    let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &req) };
    if rc < 0 {
        return Err(TunError::Open(std::io::Error::last_os_error().to_string()));
    }

    configure_ipv4(&config.name, &config.ipv4, config.mtu)?;
    Ok(TunDevice {
        name: config.name.clone(),
        file,
    })
}

fn configure_ipv4(name: &str, cidr: &str, mtu: u16) -> Result<(), TunError> {
    let (addr, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| TunError::Configure("TUN ipv4 must be address/prefix".into()))?;
    let prefix: u32 = prefix
        .parse()
        .map_err(|_| TunError::Configure("invalid prefix".into()))?;
    if prefix > 32 {
        return Err(TunError::Configure("invalid prefix".into()));
    }
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let mask_text = std::net::Ipv4Addr::from(mask).to_string();

    set_addr(name, libc::SIOCSIFADDR, addr)?;
    set_addr(name, libc::SIOCSIFNETMASK, &mask_text)?;
    set_mtu(name, mtu)?;
    set_up(name)?;
    Ok(())
}

fn ifreq_named(name: &str) -> Result<libc::ifreq, TunError> {
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    let cname = CString::new(name).map_err(|_| TunError::Configure("bad interface name".into()))?;
    let bytes = cname.as_bytes();
    if bytes.len() >= req.ifr_name.len() {
        return Err(TunError::Configure("interface name is too long".into()));
    }
    for (idx, byte) in bytes.iter().enumerate() {
        req.ifr_name[idx] = *byte as libc::c_char;
    }
    Ok(req)
}

fn set_addr(name: &str, cmd: libc::c_ulong, addr: &str) -> Result<(), TunError> {
    let ip: std::net::Ipv4Addr = addr
        .parse()
        .map_err(|_| TunError::Configure(format!("invalid address {addr}")))?;
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(TunError::Configure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    let mut req = ifreq_named(name)?;
    let sockaddr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from(ip).to_be(),
        },
        sin_zero: [0; 8],
    };
    unsafe {
        std::ptr::write(
            &mut req.ifr_ifru as *mut _ as *mut libc::sockaddr_in,
            sockaddr,
        );
    }
    let rc = unsafe { libc::ioctl(sock, cmd as _, &req) };
    unsafe { libc::close(sock) };
    if rc < 0 {
        return Err(TunError::Configure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(())
}

fn set_mtu(name: &str, mtu: u16) -> Result<(), TunError> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(TunError::Configure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    let mut req = ifreq_named(name)?;
    req.ifr_ifru.ifru_mtu = mtu as libc::c_int;
    let rc = unsafe { libc::ioctl(sock, libc::SIOCSIFMTU, &req) };
    unsafe { libc::close(sock) };
    if rc < 0 {
        return Err(TunError::Configure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(())
}

fn set_up(name: &str) -> Result<(), TunError> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(TunError::Configure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    let mut req = ifreq_named(name)?;
    let get = unsafe { libc::ioctl(sock, libc::SIOCGIFFLAGS, &mut req) };
    if get < 0 {
        unsafe { libc::close(sock) };
        return Err(TunError::Configure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    unsafe {
        req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    }
    let rc = unsafe { libc::ioctl(sock, libc::SIOCSIFFLAGS, &req) };
    unsafe { libc::close(sock) };
    if rc < 0 {
        return Err(TunError::Configure(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(())
}
