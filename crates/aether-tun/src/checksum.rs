pub fn ipv4_header_checksum(header: &[u8]) -> u16 {
    finish(sum_words(header))
}

pub fn transport_checksum(src: [u8; 4], dst: [u8; 4], protocol: u8, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum = add_bytes(sum, &src);
    sum = add_bytes(sum, &dst);
    sum += protocol as u32;
    sum += payload.len() as u32;
    sum = add_bytes(sum, payload);
    finish(sum)
}

fn sum_words(data: &[u8]) -> u32 {
    add_bytes(0, data)
}

fn add_bytes(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    sum
}

fn finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
