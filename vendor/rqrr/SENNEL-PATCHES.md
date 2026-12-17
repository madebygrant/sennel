# Sennel's patches to rqrr 0.11.0

This is rqrr 0.11.0 from crates.io (upstream commit `a62fda575254a1de532c8eaf5785c3d74f4eeb1a`),
used through `[patch.crates-io]` in the root `Cargo.toml` and in `fuzz/Cargo.toml`. Every change is
marked `SENNEL PATCH` in the source. `.cargo_vcs_info.json`, `Cargo.toml.orig`, `Cargo.lock` and
`.cargo-ok` from the published package were left out.

## The alignment-pattern search is bounded

`src/identify/grid.rs`, `find_alignment_pattern`.

The search spirals out from an estimated point while `step_size² < size_estimate × 100`. Three
capstones that are not a QR code can give an estimate far larger than the image: a 222×222 fuzz
input gave 19,897,797. On top of that, a probe that landed on an already claimed region hit
`continue` before moving, so it probed the same pixel for the rest of that side of the spiral. That
input made 1.8 billion probes and took 12 to 30 seconds to decode, which is what a crafted screenshot
pasted into Sennel would also do.

The probe now always moves on, and the spiral stops once it is wider than twice the seed's distance
to the farthest image edge, past which it can only visit pixels outside the image. A real alignment
pattern lies a few modules from the estimate, so neither change affects a code that decodes.
