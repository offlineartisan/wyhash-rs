use crate::v1::functions::{read32, read64, P0, P1};

#[cfg(feature = "mum32bit")]
#[inline]
fn wyrotate(x: u64) -> u64 {
    (x >> 32) | (x << 32)
}

#[cfg(feature = "mum32bit")]
#[inline]
fn wymum(a: u64, b: u64) -> u64 {
    let hh = (a >> 32) * (b >> 32);
    let hl = (a >> 32) * (b & 0xFFFF_FFFF);
    let lh = (a & 0xFFFF_FFFF) * (b >> 32);
    let ll = (a & 0xFFFF_FFFF) * (b & 0xFFFF_FFFF);
    let a = wyrotate(hl) ^ hh;
    let b = wyrotate(lh) ^ ll;
    a ^ b
}

#[cfg(not(feature = "mum32bit"))]
#[inline]
fn wymum(a: u64, b: u64) -> u64 {
    let r = u128::from(a) * u128::from(b);
    ((r >> 64) ^ r) as u64
}

#[inline]
fn read_up_to_24(bytes: &[u8]) -> u64 {
    u64::from(bytes[0]) << 16
        | u64::from(bytes[bytes.len() >> 1]) << 8
        | u64::from(bytes[bytes.len() - 1])
}

/// Generate a hash for the input data and seed
pub fn wyhash(bytes: &[u8], seed: u64, secret: [u64; 4]) -> u64 {
    let seed = seed ^ secret[0];
    let (a, b, seed) = wyhash_core(bytes, seed, secret);
    wyhash_finish(a, b, seed, bytes.len() as u64, secret[1])
}

#[inline]
pub fn wyhash_core(bytes: &[u8], seed: u64, secret: [u64; 4]) -> (u64, u64, u64) {
    let (mut a, mut b) = (0, 0);
    let mut seed = seed;
    let length = bytes.len();
    if length <= 16 {
        if length >= 8 {
            if length == 16 {
                a = (read32(bytes) << 32) | read32(&bytes[8..]);
                b = (read32(&bytes[12..]) << 32) | read32(&bytes[4..]);
            } else {
                a = read64(bytes).rotate_left(32);
                b = read64(&bytes[(length - 8)..]);
            }
        } else if length >= 4 {
            let lo = read32(bytes);
            let hi = read32(&bytes[(length - 4)..]);
            a = (lo << 32) | lo;
            b = (hi << 32) | hi;
        } else if length > 0 {
            a = read_up_to_24(bytes);
        }
    } else {
        let mut rest = bytes;
        if length > 48 {
            let mut see1 = seed;
            let mut see2 = seed;
            let mut chunks = bytes[..(length - 1)].chunks_exact(48);
            for chunk in &mut chunks {
                seed = wymum(read64(chunk) ^ secret[1], read64(&chunk[8..]) ^ seed);
                see1 = wymum(
                    read64(&chunk[16..]) ^ secret[2],
                    read64(&chunk[24..]) ^ see1,
                );
                see2 = wymum(
                    read64(&chunk[32..]) ^ secret[3],
                    read64(&chunk[40..]) ^ see2,
                );
            }
            seed ^= see1 ^ see2;
            let rem_len = chunks.remainder().len() + 1;
            rest = &bytes[(length - rem_len)..];
        }

        if rest.len() > 16 {
            seed = wymum(read64(rest) ^ secret[1], read64(&rest[8..]) ^ seed);
            rest = &rest[16..];
            if rest.len() > 16 {
                seed = wymum(read64(rest) ^ secret[1], read64(&rest[8..]) ^ seed);
            }
        }

        let tail = &bytes[(length - 16)..];
        a = read64(tail);
        b = read64(&tail[8..]);
    }
    (a, b, seed)
}

#[inline]
pub fn wyhash_finish(a: u64, b: u64, seed: u64, length: u64, secret1: u64) -> u64 {
    wymum(secret1 ^ length, wymum(a ^ secret1, b ^ seed))
}

/// Generate new secret for wyhash
pub fn make_secret(seed: u64) -> [u64; 4] {
    let c = [
        15_u8, 23, 27, 29, 30, 39, 43, 45, 46, 51, 53, 54, 57, 58, 60, 71, 75, 77, 78, 83, 85, 86,
        89, 90, 92, 99, 101, 102, 105, 106, 108, 113, 114, 116, 120, 135, 139, 141, 142, 147, 149,
        150, 153, 154, 156, 163, 165, 166, 169, 170, 172, 177, 178, 180, 184, 195, 197, 198, 201,
        202, 204, 209, 210, 212, 216, 225, 226, 228, 232, 240,
    ];
    let mut secret = [0_u64; 4];
    let mut seed = seed;
    for i in 0..secret.len() {
        loop {
            secret[i] = 0;
            for j in (0..64).step_by(8) {
                secret[i] |= u64::from(c[(wyrng(&mut seed) as usize) % c.len()]) << j;
            }
            if secret[i] % 2 == 0 {
                continue;
            }
            let incorrect_number_of_ones_found = (0..i)
                .step_by(1)
                .find(|j| (secret[*j] ^ secret[i]).count_ones() != 32);
            if incorrect_number_of_ones_found.is_none() {
                break;
            }
        }
    }
    secret
}

/// Pseudo-Random Number Generator (PRNG)
///
/// Note that the input seed is updated
pub fn wyrng(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(P0);
    wymum(*seed, *seed ^ P1)
}

#[cfg(test)]
mod tests {
    use super::{make_secret, wyhash};
    use crate::final3::WyHash;
    use core::hash::Hasher;

    #[test]
    fn generates_secret_with_32_ones() {
        let secret = make_secret(0);
        for s in &secret {
            assert_eq!(32, s.count_ones());
        }
    }

    #[test]
    fn wyhash_boundary_vectors_and_hasher_parity() {
        let secret = make_secret(0);
        let mut data = [0_u8; 256];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = i as u8;
        }
        #[cfg(not(feature = "mum32bit"))]
        let expected: &[(usize, u64)] = &[
            (0, 0xc8d3_1a51_4467_bf1f),
            (1, 0x4379_6531_2239_86ac),
            (3, 0x2614_9574_d5fa_c1fe),
            (4, 0x117f_989c_8ccd_cc86),
            (7, 0xc08e_b406_ce3f_44c9),
            (8, 0x9327_a0af_99ff_726e),
            (12, 0xcc3f_daa9_e92b_696b),
            (15, 0x5d9b_fca7_5455_a42a),
            (16, 0x9de6_f983_c17b_d85c),
            (17, 0x4a14_aca1_0f3d_ac34),
            (32, 0x85d1_e627_e1b6_9248),
            (33, 0x9a26_4562_5a7d_9d16),
            (48, 0xf610_d1c0_07b8_c3ce),
            (49, 0x8197_28a6_0822_62cc),
            (64, 0xdbd6_6dc4_0a29_4b42),
            (65, 0x2ad4_f142_757c_07e5),
            (81, 0x8055_fa30_a1d7_cb00),
            (96, 0x4027_24bf_1a47_bf97),
            (97, 0xb5ba_0343_6cb7_968f),
            (128, 0x0a00_1c06_f002_6500),
        ];
        #[cfg(feature = "mum32bit")]
        let expected: &[(usize, u64)] = &[
            (0, 0x92a6_3b3f_cef2_dc69),
            (1, 0x8930_81aa_1a47_f875),
            (3, 0x6f17_274d_2a1f_bb9b),
            (4, 0xebc0_b8da_0351_8f7c),
            (7, 0x6601_215b_a91e_277e),
            (8, 0x91d0_4211_e7f2_2bab),
            (12, 0x43d0_d698_52c5_4b39),
            (15, 0xdcee_0acd_8225_98b1),
            (16, 0x126e_f82d_034e_1fcf),
            (17, 0x70d4_8dd4_ae5b_ecda),
            (32, 0x9182_2220_583f_4710),
            (33, 0x9457_ef19_3748_e8a5),
            (48, 0x24ad_3d11_1e6a_5322),
            (49, 0xdcfd_d553_a1c0_77b8),
            (64, 0xda9e_9ca3_3f8f_8297),
            (65, 0x942b_993f_ed4f_88dd),
            (81, 0x496c_74f5_d311_5b16),
            (96, 0x879b_6004_7989_fe5e),
            (97, 0x1517_8191_6dd8_b229),
            (128, 0x2f14_328f_d055_31c6),
        ];
        for &(len, want) in expected {
            assert_eq!(
                want,
                wyhash(&data[..len], len as u64, secret),
                "len={}",
                len
            );
        }
        for len in 0..=data.len() {
            let slice = &data[..len];
            let seed = len as u64;
            let mut hasher = WyHash::new(seed, secret);
            hasher.write(slice);
            assert_eq!(wyhash(slice, seed, secret), hasher.finish());
        }
    }
}
