//! Runs every case in `cases/`: the attack must succeed on `vulnerable.rs` and fail
//! on `fixed.rs`. See `README.md`.
#![cfg(test)]
// The contracts are compiled as written for the scanner, not for this crate.
#![allow(dead_code)]

mod support;

macro_rules! cases {
    ($($name:ident)*) => {
        $(
            mod $name {
                mod vulnerable {
                    include!(concat!("../cases/", stringify!($name), "/vulnerable.rs"));
                    pub mod attack {
                        include!(concat!("../cases/", stringify!($name), "/attack.rs"));
                    }
                }
                mod fixed {
                    include!(concat!("../cases/", stringify!($name), "/fixed.rs"));
                    pub mod attack {
                        include!(concat!("../cases/", stringify!($name), "/attack.rs"));
                    }
                }

                #[test]
                fn attack_succeeds_on_vulnerable() {
                    assert!(vulnerable::attack::attack(), "the attack did no harm");
                }

                #[test]
                fn attack_fails_on_fixed() {
                    assert!(!fixed::attack::attack(), "the fix does not stop the attack");
                }
            }
        )*

        const CASES: &[&str] = &[$(stringify!($name)),*];
    };
}

include!("cases.rs");

/// A case directory that is not in `cases.rs` would be scored but never proven.
#[test]
fn every_case_is_tested() {
    let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/cases");
    let mut found: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    found.sort();
    let mut listed = CASES.to_vec();
    listed.sort_unstable();
    assert_eq!(found, listed);
}
