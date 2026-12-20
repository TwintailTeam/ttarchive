mod common;

use ttarchive::crypto::sevenz_aes::{self, CbcEncrypt};

fn hex(text: &str) -> Vec<u8> { (0..text.len()).step_by(2).map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap()).collect() }

#[test]
fn cbc_encryption_matches_the_published_vectors_for_every_key_size() {
    // NIST SP 800-38A, F.2.1, F.2.3 and F.2.5.
    let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let plain = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");

    let cases = [
        ("2b7e151628aed2a6abf7158809cf4f3c", "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"),
    ];

    for (key, expected) in cases {
        let (key, expected) = (hex(key), hex(expected));
        assert_eq!(sevenz_aes::cbc_encrypt(&plain, &key, iv).unwrap(), expected, "{} bit key, in one call", key.len() * 8);

        // The chain has to carry across calls however the data is cut.
        for cut in [16, 32, 48] {
            let mut cipher = CbcEncrypt::new(&key, iv).unwrap();
            let mut data = plain.clone();
            let (head, tail) = data.split_at_mut(cut);
            cipher.apply(head);
            cipher.apply(tail);
            assert_eq!(data, expected, "{} bit key, cut at {cut}", key.len() * 8);
        }
    }

    assert!(CbcEncrypt::new(&[0u8; 15], iv).is_none(), "a key of no AES size was accepted");
}

#[test]
fn what_cbc_encryption_writes_cbc_decryption_reads_at_every_length() {
    let key = common::pseudo_random(32, 11);
    let iv: [u8; 16] = common::pseudo_random(16, 12).try_into().unwrap();

    for len in [0usize, 1, 15, 16, 17, 127, 128, 129, 4096, 70_001] {
        let plain = common::pseudo_random(len, len as u32 + 1);
        let sealed = sevenz_aes::cbc_encrypt(&plain, &key, iv).unwrap();
        assert_eq!(sealed.len(), len.div_ceil(16).max(1) * 16, "{len}");

        let opened = sevenz_aes::cbc_decrypt(&sealed, &key, iv).unwrap();
        assert_eq!(&opened[..len], &plain[..], "{len}");
        assert!(opened[len..].iter().all(|&byte| byte == 0), "{len}: the padding is not zeros");
    }
}
