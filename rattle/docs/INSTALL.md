# Installing a prebuilt compiler

*This page is Open Rattle's, not upstream's (#1371).*

**No release has been published yet.** Everything below is ready for the first one, which is the owner's decision. Until then, build the compiler from source as [the README](../README.md#building-from-source) says, and `install.sh` refuses to run (its release key is still empty).

## One command

On x86-64 Linux with AVX2:

```sh
curl --proto '=https' --tlsv1.2 -sSf https://raw.githubusercontent.com/openrattleorg/rattle/main/tools/install/install.sh | sh
```

[`tools/install/install.sh`](../../tools/install/install.sh) picks the package for this machine, downloads `SHA256SUMS` and its signature from the latest release, checks the signature against the release key written in the script, checks the package's SHA-256 against `SHA256SUMS`, and unpacks it into `~/.rattle/rattle-x86_64-linux`. It then links `rattle` and `cargo-rattle` into `~/.local/bin`, and says so if that folder is not on `PATH`. If a check fails it stops before it changes anything. `--version v0.1.0` takes another release, `--home DIR` and `--bin-dir DIR` other folders, and `--help` lists the rest.

It needs only a POSIX shell, `curl` (or `wget`), `tar`, `gzip`, `sha256sum` (or `shasum`), and `ssh-keygen` from OpenSSH 8.1 or later, which checks the signature. To use the compiler you also need Python 3.11 or later for `cargo-rattle`. Rust, Bazel and a C compiler are not needed.

This is a real run, on x86-64 Linux, of a package made by `package.sh` and signed with a key made for the test, installed from a folder (`--base-url file://…`) because no release exists yet:

```console
$ sh install.sh --base-url file:///root/work-ordev3/dist
rattle install: downloading SHA256SUMS from file:///root/work-ordev3/dist
rattle install: SHA256SUMS is signed by the release key
rattle install: downloading rattle-x86_64-linux.tar.gz
rattle install: rattle-x86_64-linux.tar.gz matches SHA256SUMS
rattle install: installed v0.0.0-test in /root/work-ordev3/home/.rattle/rattle-x86_64-linux
rattle install: rattle and cargo-rattle are on PATH, in /root/work-ordev3/home/.local/bin
rattle install: next: cargo-rattle new hello && cd hello && cargo-rattle run   (rattle/docs/INSTALL.md)
$ cargo-rattle new hello && cd hello && cargo-rattle run
     Created binary (application) `hello` package
   Compiling hello v0.1.0 (/root/work-ordev3/home/hello)
    Finished `dev` profile target(s) in 0.02s
note: nothing was proved, so the program comes with no guarantee.
     Running `target/debug/hello`
Hello, Rattle! Twice 21 is 42.
```

`cargo-rattle` is the same script as [`stack/cargo-rattle`](../../stack/cargo-rattle/README.md); with Cargo installed, `cargo rattle` works too. To call the compiler yourself, give it the package's `std/`:

```sh
std=~/.rattle/rattle-x86_64-linux/std
rattle build --unproved --crate-name hello --output hello \
    --library-crates core,os,access,heap,global,alloc,std \
    $(for c in core os access heap global alloc std; do echo $c=$std/$c.rti; done) \
    hello=main.rt,core,std
```

## Platforms

| Platform | Package |
|---|---|
| x86-64 Linux, with AVX2 | `rattle-x86_64-linux.tar.gz` |
| macOS on Apple silicon | none yet: the compiler does not run there until #290 (see #998 and #1290). `install.sh` says so and stops. Use a Linux VM meanwhile ([building on macOS](../../antt/docs/building-on-macos.md)). |
| Anything else | none. `install.sh` says so and stops. |

A port that ships a package adds one line to the platform table in `install.sh` and a build to `release.yml`.

## What the package holds

`rattle-x86_64-linux/` holds what [`stack/rattle.sh`](../../stack/rattle.sh) and `cargo-rattle` call a compiler package:

- `rattle`, the compiler that [`bootstrap.yml`](../../.github/workflows/bootstrap.yml) built from the tag's sources, with no seed;
- `std/`, the code of the standard library's seven crates (`core`, `os`, `access`, `heap`, `global`, `alloc`, `std`), built without proofs as [Building without proofs](../README.md#building-without-proofs) does;
- `cargo-rattle`;
- `VERSION` (the tag, the commit, and the compiler's SHA-256), `LICENSE`, `NOTICE`, and under `licenses/` every license and notice file of `rattle/` and `antt/`, at its path.

[`tools/install/package.sh`](../../tools/install/package.sh) makes it, and the same inputs give the same bytes (checked by running it twice: the SHA-256 was the same).

## What the checks show, and what they don't

- **The signature** shows that `SHA256SUMS` was signed with the release key, which only `release.yml` holds. The sum then ties the package to it. Both together show that the package is the one the release workflow made. They don't show that the compiler is correct.
- **The compiler is unverified.** It links AnTT and musl and was built without checking proofs ([the README](../README.md#bootstrapping)), and nobody has rechecked its backend's proofs for a release with AnTT alone ([the recheck](../bootstrap/recheck/README.md)).
- **`std/` is built without proofs**, so a program built with `--unproved`, as above, has no theorem. A proved build still goes through Bazel in a checkout ([Getting started](../README.md#getting-started)), with this compiler at `rattle/build/rattle`.
- **An older release** is signed by the same key, so someone who controls the download can serve an older version in place of the latest. `--version` names the one you want, and `~/.rattle/rattle-x86_64-linux/VERSION` says which one you have.

## Making a release

[`release.yml`](../../.github/workflows/release.yml) is started by hand on a tag `v*` of a commit of `main` (`gh workflow run release.yml --ref v0.1.0`; in this repository only `main` starts runs on a push). It takes the compiler that `bootstrap.yml` built from exactly the tag's sources (from the cache, so run `bootstrap.yml` on the tag first, `gh workflow run bootstrap.yml --ref v0.1.0`, if the commit has none), makes the package, signs `SHA256SUMS`, installs the result with the tag's own `install.sh`, builds and runs hello world with it, and uploads the package, `SHA256SUMS` and `SHA256SUMS.sig` to a **draft** release. Publishing the draft is the owner's decision.

The owner sets up the key once:

1. `ssh-keygen -t ed25519 -C openrattle-release -f release` makes `release` (private) and `release.pub`.
2. A pull request sets `RELEASE_KEY` in `tools/install/install.sh` to the contents of `release.pub`.
3. The private half, `release`, goes in the secret `RELEASE_SIGNING_KEY` of the GitHub environment `release`, which can be limited to tags `v*` and to the owner's approval. No other place holds it.

`release.yml` refuses to sign when the secret is missing, or when its public half is not `RELEASE_KEY`.

## How this is tested

[`install.yml`](../../.github/workflows/install.yml) runs [`tools/install/test_install.py`](../../tools/install/test_install.py) on clean Linux and macOS runners. It installs a stand-in release signed with a key made for the test, and plants faults that must each stop the script with nothing installed: a package changed after signing, a `SHA256SUMS` changed after signing, a signature by another key or in another namespace, a missing signature, a missing or doubled line, a link or a path outside the package, and an unknown platform. On a clean Linux runner it also makes the real package with `package.sh`, installs it with `install.sh`, and builds and runs hello world with what it installed ([`tools/install/hello.sh`](../../tools/install/hello.sh)).
