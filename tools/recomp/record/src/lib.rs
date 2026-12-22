//! A QEMU TCG plugin: `-plugin libsgi_record.so,routines=FILE,out=FILE`.
//! Each line of `routines` is a hex address and the routine's bytes in hex.

mod record;
#[cfg(not(test))]
mod plugin;
