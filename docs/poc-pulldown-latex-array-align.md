# Panic (index out of bounds) in `mathml::array_align` on malformed `alignat`/`array` input

- Crate: `pulldown-latex` **0.8.0**
- Location: `src/mathml.rs:1106:35`
- Kind: reachable `panic!` → denial of service (CWE-617)
- Found by: coverage-guided fuzzing over the public `Parser` + `push_mathml` API

## Summary

`push_mathml` panics with

```
index out of bounds: the len is 3 but the index is 3
```

at `src/mathml.rs:1106` for certain inputs. The input is an ordinary UTF-8 string;
no `unsafe`, no unusual feature flags, no `catch_unwind` needed to observe it.

## Affected version

`pulldown-latex = "0.8.0"` (the only version this was tested against).

## Reproducer

`Cargo.toml`:

```toml
[package]
name = "poc"
version = "0.1.0"
edition = "2021"

[dependencies]
pulldown-latex = "0.8.0"
```

`src/main.rs`:

```rust
fn main() {
    let text = std::fs::read_to_string(std::env::args().nth(1).unwrap()).unwrap();
    let storage = pulldown_latex::Storage::new();
    let mut out = String::new();
    let _ = pulldown_latex::push_mathml(
        &mut out,
        pulldown_latex::Parser::new(&text, &storage),
        pulldown_latex::RenderConfig::default(),
    );
    println!("rendered {} bytes", out.len());
}
```

Input file (`cargo run --release -- input.txt`) — 281 bytes of valid UTF-8:

```
\kern1em+(\hspace{2pt}\text{ab}\begin{array}{c|c})\kern1em(\not==\frac{1}{2}_}\kern1em=\text{ab}&\end{cases}\\_x&\end{cases}\end{cases}\begin{cases}\begin{array}{c|c}\end{array}\text{ab}_\not=\begin{cases}\not=x\mathbf{x}xx\begin{array}{c|c}x\begin{cases}\end{array})(\hspace{2pt}\hspace{2pt}\hspace{2pt}\hspace{2pt}\end{array}\begin{array}{c|c}\begin{array}{c|c}\right)^\begin{array}{c|c}\hline\sum_{i=0}^{n}
```

Observed:

```
thread 'main' panicked at src/mathml.rs:1106:35:
index out of bounds: the len is 3 but the index is 3
```

Exit code `101`. Reproduces 3/3 across separate processes.

## Root cause

`array_align` advances `cols_index` past the end of `cols`, then indexes it directly:

```rust
fn array_align<W: Write>(writer: &mut W, cols: &[ArrayColumn], cols_index: &mut usize) -> io::Result<()> {
    writer.write_all(b"</mtd><mtd")?;
    cols[*cols_index..]                       // (1) may already be empty
        .iter()
        .map_while(|col| match col {
            ArrayColumn::Separator(line) => Some(line),
            _ => None,
        })
        .try_for_each(|line| {
            *cols_index += 1;                 // (2) advances past the end
            writer.write_all(...)
        })?;

    let to_append: &[u8] = match (cols[*cols_index], cols.get(*cols_index + 1)) {  // (3) panics
        ...
    };
```

When the remaining slice consists only of `ArrayColumn::Separator` entries, step (2)
increments `cols_index` until it equals `cols.len()`, and step (3) indexes out of bounds.
`cols_index` is entirely parser-internal — no caller-supplied index reaches this point.

## Impact

Denial of service. `push_mathml` is a public entry point that takes arbitrary input, and
the README advertises an online demo that renders user-supplied LaTeX. A host that
forwards untrusted LaTeX to this crate can be crashed by a ~280-byte input
(one panic per request; with `panic = "abort"` the process dies).

No memory unsafety is involved — the crate is `#![forbid(unsafe_code)]` — so this is
availability-only, CVSS ~5.3 (`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L`).

## Suggested fix

Bound-check before indexing, or stop after the separator loop if it consumed the rest:

```rust
let Some(&current) = cols.get(*cols_index) else {
    return Ok(());
};
let to_append: &[u8] = match (current, cols.get(*cols_index + 1)) { ... };
```

## Notes

- **Not checked against upstream HEAD** (network unavailable in the finding environment).
  If this is already fixed on `main`, please ignore — the report is filed against 0.8.0.
- Trigger construction required fuzzing: several hand-written malformed `alignat*`/`array`
  inputs do **not** crash, so the state that reaches `array_align` with a trailing-only
  separator list is not reachable by trivial inputs.
- Minimized with a byte-deletion reducer against the binding binary; every byte of the
  55-byte input is load-bearing.
