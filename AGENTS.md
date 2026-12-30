# Working on burrow

Rules for anyone changing this repository, people and coding agents
alike.

## Code

- **Comparisons use `<` and `<=` only**, never `>` or `>=`: swap the
  operands (`max < n`, not `n > max`). In shell, `-lt` and `-le`, not
  `-gt` and `-ge`. This holds for Zig, Python and shell alike.
- **Number casts go through `src/cast.zig`**
  (`const cast = @import("cast").cast;`): `cast(f32, offset)`, not
  `@as(f32, @floatFromInt(offset))`, to any integer or float type.
  `@bitCast`, `@truncate` and pointer casts stay as they are.
- **Configuration files are ZON or JSON, interchangeably.** Both formats
  fill the same structs, and the file's extension picks the parser
  (`.json` is JSON, anything else ZON; `config.formatOf`). A new config
  file or key must load from either, with a test in each. No TOML.
- **HTTP behaviour follows the RFCs.** Check a change against the text of
  RFC 9110 (semantics), 9111 (caching), 9112 (HTTP/1.1) and 9113
  (HTTP/2), and cite the section in a comment where it decides something.

## Checks

- `zig build test`: the unit tests.
- `tools/check-*.sh`: end-to-end checks against a built burrow
  (`zig build` first). Run each with `BURROW_IO=uring` and with
  `BURROW_IO=threaded`: the two backends fail differently.
  `tools/check-all.sh uring` (or `threaded`) runs them all; it also needs
  `zig build plugins`. GitHub runs the unit tests and both backends on
  every push, and the unit tests on macOS too
  (`.github/workflows/checks.yml`).
- A check proves something only with its control: each section shows the
  check failing when the behaviour it tests is switched off.

## Git

- Push over HTTPS, to https://github.com/traeak/burrow (the ssh remote
  needs an agent that is not always there).
