use core::convert::TryInto;

pub const P0: u64 = 0xa076_1d64_78bd_642f;
pub const P1: u64 = 0xe703_7ed1_a0b4_28db;
pub const P2: u64 = 0x8ebc_6af0_9c88_c6e3;
pub const P3: u64 = 0x5899_65cc_7537_4cc3;
const P4: u64 = 0x1d8e_4e27_c47d_124f;
const P5: u64 = 0xeb44_acca_b455_d165;

#[inline]
fn wymum(a: u64, b: u64) -> u64 {
    let r = u128::from(a) * u128::from(b);
    ((r >> 64) ^ r) as u64
}

#[inline]
pub fn read64(data: &[u8]) -> u64 {
    u64::from_le_bytes(data[..8].try_into().unwrap())
}

#[inline]
pub fn read32(data: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes(data[..4].try_into().unwrap()))
}

#[inline]
fn read16(data: &[u8]) -> u64 {
    u64::from(u16::from_le_bytes(data[..2].try_into().unwrap()))
}

#[inline]
fn read64_swapped(data: &[u8]) -> u64 {
    read64(data).rotate_left(32)
}

#[inline]
pub fn read_rest(data: &[u8]) -> u64 {
    match data.len() {
        1 => u64::from(data[0]),
        2 => read16(data),
        3 => (read16(data) << 8) | u64::from(data[2]),
        4 => read32(data),
        5 => (read32(data) << 8) | u64::from(data[4]),
        6 => (read32(data) << 16) | read16(&data[4..]),
        7 => (read32(data) << 24) | (read16(&data[4..]) << 8) | u64::from(data[6]),
        8 => read64_swapped(data),
        _ => panic!(),
    }
}

/// Generate a hash for the input data and seed
pub fn wyhash(bytes: &[u8], seed: u64) -> u64 {
    let seed = wyhash_core(bytes, seed);
    wyhash_finish(bytes.len() as u64, seed)
}

#[inline]
pub(crate) fn mix_with_p0(seed: u64) -> u64 {
    seed ^ P0
}

#[inline]
pub(crate) fn wyhash_core(bytes: &[u8], mut seed: u64) -> u64 {
    for chunk in bytes.chunks_exact(32) {
        seed = wymum(
            seed ^ P0,
            wymum(read64(chunk) ^ P1, read64(&chunk[8..]) ^ P2)
                ^ wymum(read64(&chunk[16..]) ^ P3, read64(&chunk[24..]) ^ P4),
        );
    }
    seed = mix_with_p0(seed);

    let rem = &bytes[(bytes.len() & !31)..];
    if !rem.is_empty() {
        let (acc, lhs, prime, tail) = if rem.len() <= 8 {
            (0, seed, P1, rem)
        } else if rem.len() <= 16 {
            let (head, tail) = rem.split_at(8);
            (0, read64_swapped(head) ^ seed, P2, tail)
        } else if rem.len() <= 24 {
            let (head, tail) = rem.split_at(16);
            let acc = wymum(read64_swapped(head) ^ seed, read64_swapped(&head[8..]) ^ P2);
            (acc, seed, P3, tail)
        } else {
            let (head, tail) = rem.split_at(24);
            let acc = wymum(read64_swapped(head) ^ seed, read64_swapped(&head[8..]) ^ P2);
            (acc, read64_swapped(&head[16..]) ^ seed, P4, tail)
        };
        seed = acc ^ wymum(lhs, read_rest(tail) ^ prime);
    }
    seed
}

#[inline]
pub(crate) fn wyhash_finish(length: u64, seed: u64) -> u64 {
    wymum(seed, length ^ P5)
}

/// Pseudo-Random Number Generator (PRNG)
///
/// Note that the input seed is updated
pub fn wyrng(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(P0);
    wymum(*seed ^ P1, *seed)
}

#[cfg(test)]
mod tests {
    use super::{read64, read_rest, wyhash};
    use crate::v1::WyHash;
    use core::hash::Hasher;

    #[test]
    fn read_rest_byte_sorting() {
        assert_eq!(0x01, read_rest(&[1]));
        assert_eq!(0x0201, read_rest(&[1, 2]));
        assert_eq!(0x02_0103, read_rest(&[1, 2, 3]));
        assert_eq!(0x0403_0201, read_rest(&[1, 2, 3, 4]));
        assert_eq!(0x04_0302_0105, read_rest(&[1, 2, 3, 4, 5]));
        assert_eq!(0x0403_0201_0605, read_rest(&[1, 2, 3, 4, 5, 6]));
        assert_eq!(0x04_0302_0106_0507, read_rest(&[1, 2, 3, 4, 5, 6, 7]));
        assert_eq!(0x0403_0201_0807_0605, read_rest(&[1, 2, 3, 4, 5, 6, 7, 8]));
    }

    #[test]
    fn read64_byte_sorting() {
        assert_eq!(0x0807_0605_0403_0201, read64(&[1, 2, 3, 4, 5, 6, 7, 8]));
    }

    #[test]
    fn wyhash_tail_classes_and_hasher_parity() {
        let mut data = [0_u8; 256];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = i as u8;
        }
        let expected: &[(usize, u64)] = &[
            (0, 0xf961_f936_e29c_9345),
            (1, 0x83fc_be65_1268_30a3),
            (2, 0xcaed_38c4_bfba_7448),
            (3, 0xb0f9_4152_0b1a_d95d),
            (4, 0x22fc_0d05_b565_5593),
            (5, 0xaf96_3b6c_a51a_b9dd),
            (6, 0x8ae9_d75b_a5a8_41b8),
            (7, 0xfd1d_46ec_d66b_6c3b),
            (8, 0x276e_8d03_15af_0b78),
            (9, 0x8712_dbf1_d543_727b),
            (12, 0xd3dd_fd45_2018_9f1c),
            (16, 0x9510_7695_67e2_b9f5),
            (17, 0xe4c8_addf_5e52_d332),
            (20, 0x43b5_b515_c3fb_98be),
            (24, 0xbcbe_2c37_7a03_4906),
            (25, 0x89fb_f3a6_0852_bc2d),
            (28, 0x5055_a2d6_fe35_03e3),
            (31, 0x855f_219b_5e0f_78bf),
            (32, 0x39e6_24e6_0cf0_44f5),
            (33, 0x954b_9516_6026_5062),
            (48, 0x82f9_7b92_95a4_669d),
            (63, 0x20f7_c7d1_8e52_a7ad),
            (64, 0x56d5_ee41_b0b0_4b2c),
            (65, 0x3ac5_ed75_2a1e_2b1b),
        ];
        for &(len, want) in expected {
            assert_eq!(want, wyhash(&data[..len], len as u64), "len={}", len);
        }
        for len in 0..=data.len() {
            let slice = &data[..len];
            let seed = len as u64;
            let mut hasher = WyHash::with_seed(seed);
            hasher.write(slice);
            assert_eq!(wyhash(slice, seed), hasher.finish());
        }
    }
}
