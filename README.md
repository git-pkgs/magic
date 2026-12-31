# magic

Pure Go content detection for files and bounded file prefixes. The package
reports a physical format, MIME type, text encoding, and whether a prefix needs
more bytes. It has no CGO, native runtime, filesystem, or third-party module
dependency.

## Install

```bash
go get github.com/git-pkgs/magic
```

## Use

`Detect` treats its byte slice as the complete file:

```go
result := magic.Detect(data)

switch result.Kind {
case magic.KindText:
	fmt.Println(result.Format, result.MIME, result.Encoding)
case magic.KindBinary:
	fmt.Println(result.Format, result.MIME)
case magic.KindUnknown:
	fmt.Println(result.Reason)
}
```

Call `DetectPrefix` when the bytes came from a bounded read:

```go
result := magic.DetectPrefix(prefix)
if result.Reason == magic.ReasonNeedMore {
	// More bytes could change the result.
}
```

A complete binary signature can finish detection from a prefix. Text remains
provisional because later bytes can contain a NUL, an invalid encoding, or a
binary signature. `NeedBytes` is reserved for a known minimum total length and
is zero in the first release.

Both functions are safe for concurrent use. They retain no input and use no
mutable package state.

For text that uses formatting controls, supply an explicit allowlist:

```go
result := magic.DetectWithOptions(prefix, magic.Options{
	Prefix:       true,
	TextControls: "\b\v\x1a",
})
```

This permits backspace, vertical tab, and the DOS end marker in addition to the
default controls. The same policy applies to UTF-8 and decoded UTF-16 or UTF-32.
NUL remains binary even if listed, and binary format signatures take precedence.

To validate text while reading a file, write chunks to a `TextValidator`:

```go
var validator magic.TextValidator
if _, err := io.Copy(&validator, reader); err != nil {
    return err
}
result := validator.Result(magic.Options{})
```

The validator uses fixed memory, retains no input buffers, and handles Unicode code
points and BOMs split across writes. `Result` returns a snapshot without ending
the stream. Pass `Prefix: true` if reading stopped at a byte limit; incomplete
trailing code points are then accepted. `TextControls` applies the same policy
as `DetectWithOptions`, and can be chosen when requesting the result.

`TextValidator` reports `Kind`, `Encoding`, and `Reason`. Format and MIME
detection remain available through `Detect` and `DetectPrefix`, including for
binary formats with text-like signatures. Each validator belongs to one stream;
assign `magic.TextValidator{}` to reuse it for another file.

## Results

`Kind` is `text`, `binary`, or `unknown`. `Format` and `MIME` describe the
physical content. `Encoding` identifies UTF-8, UTF-16LE, UTF-16BE, UTF-32LE, or
UTF-32BE and never appears as a MIME charset parameter. A BOM preserves encoding
metadata even if the content is malformed or contains disallowed controls;
check `Kind` before treating it as text. Compare `Format` and
`Encoding` against the exported `Format*` and `Encoding*` constants rather
than string literals.

The format registry contains:

- ZIP, TAR, native PHAR, ar, gzip, bzip2, xz, zstd, PDF, CFBF, PNG, JPEG, and GIF
- Alpine ADB, the APK v3 format for packages, indexes and installed databases
- ELF, Mach-O (thin and universal), PE/COFF, WebAssembly, and Java class files
- plain text, Git LFS pointers, JSON, HTML, XML, and SVG

Detection uses bytes only. ZIP-based package types such as JAR, wheel, and
NuGet remain `zip`, and compressed payloads are not opened. A `CA FE BA BE`
prefix is reported as Mach-O only when the following architecture count is
plausible. Java class detection checks the major version and a nonzero constant
pool count in the ten-byte header. PE requires the `PE\0\0` signature to be
reachable within the first 512 bytes. ADB matches `ADBc` with a known
compression algorithm, `ADB.` once the first block header and its zero
`adb_compat_ver` byte are present, and `ADBd` once the start of the deflate
stream holds a control character or malformed UTF-8, so a README that opens
with `ADB.` or `ADBd` stays text. It reports `application/octet-stream`
whatever schema it holds and is not decompressed.
A TAR archive whose first entry name starts with an ADB header remains `tar`, so
a prefix shorter than 512 bytes reports ADB with `ReasonNeedMore` until bytes
at the TAR magic offset rule a TAR header out. APK v2 packages remain `gzip`
while Android packages remain `zip`. A caller can combine the result with
filename or domain rules when it needs a semantic type.

Text accepts valid UTF-8 and BOM-marked UTF-16 or UTF-32. Tab, line feed, form feed,
carriage return, and escape are the permitted C0 controls. Other C0 controls
classify the input as binary. Invalid UTF-8 without a NUL is unknown with
`ReasonInvalidText`; callers that need Latin-1 can apply their own fallback.
For the same reason a prefix classified binary by its controls reports
`ReasonNeedMore` unless it has no BOM and contains a NUL.

A prefix ending inside a Unicode code point retains its encoding and reports
`ReasonNeedMore`. Complete input must contain complete code points. Invalid
interior sequences remain invalid in both modes.

JSON detection validates the complete input, including arrays and scalar
top-level values. Surrounding JSON whitespace is accepted. A bounded prefix
that contains valid or incomplete JSON syntax reports JSON with
`ReasonNeedMore` because later bytes can complete or invalidate the value.

HTML, XML, and SVG signatures supply format metadata before the shared text
rules run. The metadata remains present if malformed or control-bearing input
is classified as unknown or binary.

Git LFS pointers report `FormatLFSPointer` with kind `text`, MIME `text/plain`,
and UTF-8 encoding. Detection checks the required fields, key order, and the
1024-byte size limit, including unknown extension keys. Valid partial pointers
report the same format with `ReasonNeedMore`; malformed pointers fall back to
ordinary text classification.

## Performance

The detector performs no allocations for the supplied fixtures. On an Apple
M1 Pro with Go 1.26.6, a 4 KiB text input takes about 1.5 microseconds, the
mixed 4 KiB fixture corpus averages about 2.1 microseconds per call, and a
1 MiB text input takes about 0.35 milliseconds. Importing and calling the
package adds about 20 KiB to a stripped minimal binary.

Run the package benchmarks on the target machine:

```bash
go test -run '^$' -bench . -benchmem
```

Fixed signatures inspect at most 512 bytes, while native PHAR detection
searches for the end of the PHP stub and validates the manifest and stored
payload bounds. JSON parsing and text validation are linear in the supplied
byte count. JSON parsing uses auxiliary memory proportional to nesting depth;
text validation uses fixed auxiliary memory.

## Provenance

The signature matcher is adapted from Go 1.26.5's
`net/http.DetectContentType` and the WHATWG MIME Sniffing Standard. The
registry is intentionally limited to the formats listed above. [NOTICE](NOTICE)
contains the source and license details.

## License

[MIT](LICENSE).
