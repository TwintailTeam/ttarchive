# ttarchive

<!-- TOC -->
* [ttarchive](#ttarchive)
  * [Format support](#format-support)
  * [Compression methods](#compression-methods)
  * [Encryption](#encryption)
  * [Platforms](#platforms)
  * [Installing](#installing)
  * [Usage](#usage)
  * [Testing](#testing)
  * [Contributing](#contributing)
<!-- TOC -->

## Format support

| Format               | Read      | Write         | Notes                                                                                                 |
|----------------------|-----------|---------------|-------------------------------------------------------------------------------------------------------|
| `.zip`               | Supported | Supported     | ZIP64, 8 writable methods, encryption, split volumes (`.z01`, `.z02`, ...)                            |
| `.7z`                | Supported | Supported     | Solid blocks, 7 writable methods, filters, encryption including file names, split volumes (`.7z.001`) |
| `.tar`               | Supported | Supported     | v7, ustar, pax and GNU are read, pax is written; sparse files, hard links                             |
| `.tar.gz` / `.tgz`   | Supported | Supported     |                                                                                                       |
| `.tar.bz2` / `.tbz2` | Supported | Supported     |                                                                                                       |
| `.tar.xz` / `.txz`   | Supported | Supported     |                                                                                                       |
| `.tar.zst` / `.tzst` | Supported | Supported     |                                                                                                       |
| `.tar.lz4` / `.tlz4` | Supported | Supported     |                                                                                                       |
| `.tar.lzma`          | Supported | Supported     |                                                                                                       |
| `.tar.lz` / `.tlz`   | Supported | Supported     | lzip                                                                                                  |
| `.tar.Z`             | Supported | Not supported | Unix compress                                                                                         |

A single compressed file such as `notes.txt.gz` opens as an archive holding that one file. Formats are detected by content when reading and by file name when writing.

## Compression methods

| Method                    | ZIP            | 7z             |
|---------------------------|----------------|----------------|
| Store                     | Read and write | Read and write |
| Deflate                   | Read and write | Read and write |
| Deflate64                 | Read and write | Read and write |
| bzip2                     | Read and write | Read and write |
| PPMd                      | Read and write | Read and write |
| LZMA                      | Read and write | Read and write |
| LZMA2                     | -              | Read and write |
| xz                        | Read and write | -              |
| Zstandard                 | Read and write | Not supported  |
| Shrink / Reduce / Implode | Read           | -              |

Filters, 7z only:

| Filter                               | 7z             |
|--------------------------------------|----------------|
| Delta                                | Read and write |
| BCJ x86                              | Read and write |
| BCJ ARM / ARM Thumb / ARM64          | Read and write |
| BCJ PowerPC / IA-64 / SPARC / RISC-V | Read and write |
| BCJ2                                 | Read           |
| Swap2 / Swap4                        | Read           |

ZIP writes Deflate and 7z writes LZMA2 unless told otherwise. ZIP entries that do not shrink are stored. Most programs that open a ZIP only know Deflate, so pick another method when you know what will read it. LZ4 has no method number in either format, so it is only available for tarballs.

## Encryption

| Scheme                   | ZIP            | 7z             |
|--------------------------|----------------|----------------|
| AES-256                  | Read and write | Read and write |
| AES-192 / AES-128        | Read and write | -              |
| ZipCrypto                | Read and write | -              |
| PKWARE strong encryption | Not supported  | -              |

ZipCrypto is broken and exists only for old readers that accept nothing else.

## Platforms

| Platform | x86_64    | arm64         |
|----------|-----------|---------------|
| Linux    | Supported | Supported     |
| macOS    | Untested  | Untested      |
| Windows  | Supported | Not supported |

## Installing

```toml
[dependencies]
ttarchive = { git = "https://github.com/TwintailTeam/ttarchive", branch = "main" }
```

## Usage

Creating and extracting:

```rust
use ttarchive::Archive;

Archive::new("photos.tar.zst").create_from(["holiday"])?;
Archive::new("photos.tar.zst").extract_to("out")?;
```

Listing:

```rust
use ttarchive::Archive;

for entry in Archive::new("photos.zip").entries()? {
    println!("{} ({} bytes)", entry.name, entry.size);
}
```

Method, level, password and volumes:

```rust
use ttarchive::{Archive, Level, Method};

Archive::new("backup.7z").set_level(Level::Best).set_password("hunter2").create_from(["documents"])?;
Archive::new("backup.zip").set_method(Method::Zstd).create_from(["documents"])?;
Archive::new("split.zip").set_volume_size(100 << 20).create_from(["documents"])?;
```

Filtering before compressing, 7z only. Branch filters such as `X86` help with programs, `Delta` with fixed-size records such as raw audio:

```rust
use ttarchive::{Archive, Filter};

Archive::new("game.7z").set_filter(Filter::X86).create_from(["game"])?;
```

Extracting part of an archive:

```rust
use ttarchive::{Archive, Overwrite};

let summary = Archive::new("game.zip")
    .set_selection(["game/data"])
    .set_strip_root(true)
    .set_overwrite(Overwrite::Never)
    .extract_to("/games/data")?;
println!("{} files, {} bytes", summary.files, summary.bytes);
```

Progress and cancelling, which works by setting the flag to true from any thread:

```rust
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use ttarchive::Archive;

let cancel = Arc::new(AtomicBool::new(false));

Archive::new("game.7z")
    .with_cancel(cancel.clone())
    .on_progress(|update| println!("{}/{}", update.processed_bytes, update.total_bytes))
    .extract_to("/games/genshin")?;
```

Archives you do not trust. Entries that would write outside the destination already stop the extraction, this skips them and extracts the rest:

```rust
use ttarchive::{Archive, UnsafeEntries};

Archive::new("download.zip")
    .set_unsafe_entries(UnsafeEntries::Skip)
    .set_memory_limit(Some(256 << 20))
    .extract_to("out")?;
```

Command line example:

```sh
cargo run --release --example ttar -- create photos.tar.zst holiday
cargo run --release --example ttar -- extract photos.tar.zst out
cargo run --release --example ttar -- create game.7z game --filter x86
cargo run --release --example ttar -- --help
```

## Testing

```sh
cargo test --release
cargo test --release -- --ignored
COMPLIANCE_ONLY=1 ./tests/benchmarks/formats.sh
./tests/benchmarks/formats.sh
```

The ignored tests write several GB. `formats.sh` checks every format and method against the system tools, then benchmarks them unless `COMPLIANCE_ONLY=1` is set.

Tests that compare against `tar`, `7z`, `zip`, `xz`, `zstd`, `lz4` and other tools are skipped when those are not installed.

## Contributing

Feel free to open issues and pull requests for fixes and related issues, they will be addressed in order of priority that maintainers choose!
