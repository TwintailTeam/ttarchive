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
fn kept_keys_are_the_keys_a_fresh_derivation_gives_however_many_salts_go_by() {
    use ttarchive::crypto::Password;
    use ttarchive::crypto::sevenz_aes::{Keys, Properties, derive_key};

    let password = Password::from("correct horse");
    let keys = Keys::new(password.clone());

    // More salts than are kept, each asked for twice, the second time after
    // the rest have had their turn and the first may have been let go.
    let all: Vec<Properties> = (0..40u8).map(|index| Properties { cycles: 3 + index % 4, salt: vec![index, 0xAA, index / 3], iv: [0; 16] }).collect();
    for round in 0..2 {
        for properties in &all {
            assert_eq!(keys.key(properties), derive_key(&password, &properties.salt, properties.cycles), "round {round}, salt {:?}", properties.salt);
        }
    }

    let (same_salt, other_rounds) = (Properties { cycles: 5, salt: vec![9; 8], iv: [1; 16] }, Properties { cycles: 6, salt: vec![9; 8], iv: [1; 16] });
    assert_ne!(keys.key(&same_salt), keys.key(&other_rounds), "the round count is part of what names a key");
    assert_eq!(keys.key(&same_salt), keys.key(&Properties { iv: [7; 16], ..same_salt.clone() }), "the IV is not");
}

#[test]
fn an_archive_of_many_encrypted_folders_derives_its_key_once() {
    use std::time::{Duration, Instant};
    use ttarchive::crypto::Password;
    use ttarchive::sevenz::writer::{Item, Options, Packing, SevenZWriter};

    let dir = common::TempDir::new("7z-key-once");
    let archive = dir.join("many.7z");
    let folders = 48;

    let started = Instant::now();
    let derived = sevenz_aes::derive_key(&Password::from("pw"), &[1, 2, 3, 4, 5, 6, 7, 8], 19);
    let once = started.elapsed();
    assert_ne!(derived, [0u8; 32]);

    let started = Instant::now();
    let options = Options { packing: Packing::Copy, block_size: Some(0), password: Some(Password::from("pw")), encrypt_header: true, ..Options::default() };
    let mut writer = SevenZWriter::new(std::fs::File::create(&archive).unwrap(), options).unwrap();
    for index in 0..folders {
        writer.add_file(&Item { name: format!("f{index:02}.txt"), mtime: None, mtime_nanos: 0, attributes: Some(0x20) }, format!("file {index}").as_bytes()).unwrap();
    }
    writer.finish().unwrap();
    let writing = started.elapsed();

    let started = Instant::now();
    let summary = ttarchive::Archive::new(&archive).set_password("pw").set_threads(Some(1)).extract_to(dir.join("out")).unwrap();
    let reading = started.elapsed();
    assert_eq!(summary.files, folders as u64);
    assert_eq!(std::fs::read(dir.join("out/f07.txt")).unwrap(), b"file 7");

    // One derivation each for writing and for reading, where there used to
    // be one for every folder and one more for the header.
    let allowance = once * 12 + Duration::from_millis(500);
    assert!(writing < allowance && reading < allowance, "one derivation takes {once:?}; writing {folders} folders took {writing:?} and reading them {reading:?}");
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
