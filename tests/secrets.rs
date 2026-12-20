use std::mem::ManuallyDrop;

use ttarchive::crypto::{Secret, Wipe};

#[test]
fn a_secret_is_zeroed_where_it_lay_when_it_is_dropped() {
    // The value is dropped in place and its storage, which this test still
    // owns, is then read. Only plain arrays are looked at this way: a vector
    // gives its storage back when dropped, and that may not be read.
    let mut bytes = ManuallyDrop::new(Secret::new([0xa5u8; 64]));
    let mut words = ManuallyDrop::new(Secret::new([0xdead_beefu32; 8]));
    let mut wide = ManuallyDrop::new(Secret::new([u64::MAX; 5]));
    assert!(bytes.iter().all(|&b| b == 0xa5) && words.iter().all(|&w| w == 0xdead_beef) && wide.iter().all(|&w| w == u64::MAX));

    // SAFETY: each value is dropped exactly once and never used as a value
    // again. It was an array of integers, for which any bytes left behind
    // are still valid to read, and the storage outlives the reads below.
    unsafe {
        ManuallyDrop::drop(&mut bytes);
        ManuallyDrop::drop(&mut words);
        ManuallyDrop::drop(&mut wide);

        assert_eq!(std::ptr::read_volatile((&raw const bytes).cast::<[u8; 64]>()), [0u8; 64]);
        assert_eq!(std::ptr::read_volatile((&raw const words).cast::<[u32; 8]>()), [0u32; 8]);
        assert_eq!(std::ptr::read_volatile((&raw const wide).cast::<[u64; 5]>()), [0u64; 5]);
    }
}

#[test]
fn wiping_a_vector_reaches_the_room_it_no_longer_uses() {
    let mut vector = vec![0x5au8; 200];
    vector.truncate(10);
    assert!(vector.capacity() >= 200);

    vector.wipe();
    assert_eq!(vector, [0u8; 10], "the bytes in use are zeroed and stay in use");

    // SAFETY: all 200 bytes were written when the vector was made and again
    // by the wipe, and they are still the vector's own allocation.
    let whole = unsafe { std::slice::from_raw_parts(vector.as_ptr(), 200) };
    assert!(whole.iter().all(|&b| b == 0), "what the vector held before it was shortened is still there");
}

#[test]
fn a_secret_reads_like_what_it_holds_and_does_not_print_it() {
    let mut key = Secret::new(vec![1u8, 2, 3]);
    key.push(4);
    assert_eq!(key.len(), 4);
    assert_eq!(&key[..], &[1, 2, 3, 4]);
    assert_eq!(format!("{key:?}"), "Secret(redacted)");

    let copy = key.clone();
    drop(key);
    assert_eq!(&copy[..], &[1, 2, 3, 4], "a clone is its own copy and outlives the original");
}
