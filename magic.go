// Package magic identifies the physical format and text encoding of file
// content.
package magic

import "bytes"

// Kind is the broad content class.
type Kind string

const (
	// KindUnknown means the bytes could not be classified as text or binary.
	KindUnknown Kind = "unknown"
	// KindText means the bytes satisfy the package's text rules.
	KindText Kind = "text"
	// KindBinary means the bytes have a binary signature or binary content.
	KindBinary Kind = "binary"
)

// Reason explains why a classification is provisional or unknown.
type Reason string

const (
	// ReasonNone means the classification is final for the supplied input.
	ReasonNone Reason = ""
	// ReasonNeedMore means more bytes could change a prefix classification.
	ReasonNeedMore Reason = "need-more"
	// ReasonInvalidText means the bytes are neither accepted text nor
	// recognised binary content.
	ReasonInvalidText Reason = "invalid-text"
)

// Result describes the physical format and text properties of content.
//
// MIME never includes a charset parameter. Encoding uses lowercase registered
// names. A BOM identifies Encoding even when its content is invalid.
type Result struct {
	Kind      Kind
	MIME      string
	Format    string
	Encoding  string
	Reason    Reason
	NeedBytes int
}

// Format values reported in Result.Format.
const (
	FormatLFSPointer = "git-lfs-pointer"
	FormatText       = "text"
	FormatHTML       = "html"
	FormatXML        = "xml"
	FormatSVG        = "svg"
	FormatJSON       = "json"
	FormatZIP        = "zip"
	FormatTAR        = "tar"
	FormatPHAR       = "phar"
	FormatGZIP       = "gzip"
	FormatBZIP2      = "bzip2"
	FormatXZ         = "xz"
	FormatZstd       = "zstd"
	FormatPDF        = "pdf"
	FormatCFBF       = "cfbf"
	FormatPNG        = "png"
	FormatJPEG       = "jpeg"
	FormatGIF        = "gif"
	FormatELF        = "elf"
	FormatMachO      = "mach-o"
	FormatJavaClass  = "java-class"
	FormatPE         = "pe"
	FormatWASM       = "wasm"
	FormatAR         = "ar"
	FormatADB        = "adb"
)

const (
	mimeText      = "text/plain"
	mimeHTML      = "text/html"
	mimeXML       = "text/xml"
	mimeSVG       = "image/svg+xml"
	mimeJSON      = "application/json"
	mimeZIP       = "application/zip"
	mimeTAR       = "application/x-tar"
	mimePHAR      = "application/x-phar"
	mimeGZIP      = "application/gzip"
	mimeBZIP2     = "application/x-bzip2"
	mimeXZ        = "application/x-xz"
	mimePDF       = "application/pdf"
	mimeCFBF      = "application/x-ole-storage"
	mimePNG       = "image/png"
	mimeJPEG      = "image/jpeg"
	mimeGIF       = "image/gif"
	mimeZstd      = "application/zstd"
	mimeELF       = "application/x-elf"
	mimeMachO     = "application/x-mach-binary"
	mimeJavaClass = "application/java-vm"
	mimePE        = "application/vnd.microsoft.portable-executable"
	mimeWASM      = "application/wasm"
	mimeAR        = "application/x-archive"
	mimeADB       = "application/octet-stream"
)

// Encoding values reported in Result.Encoding.
const (
	EncodingUTF8    = "utf-8"
	EncodingUTF16LE = "utf-16le"
	EncodingUTF16BE = "utf-16be"
	EncodingUTF32LE = "utf-32le"
	EncodingUTF32BE = "utf-32be"
)

type Options struct {
	Prefix bool
	// TextControls permits additional C0 bytes in text. NUL is always rejected.
	TextControls string
}

// Detect classifies data as the complete content of a file.
func Detect(data []byte) Result {
	return DetectWithOptions(data, Options{})
}

// DetectPrefix classifies an intentionally bounded file prefix.
//
// ReasonNeedMore reports that later bytes could change the answer. NeedBytes
// is reserved for a known minimum total length and is zero in this release.
func DetectPrefix(prefix []byte) Result {
	return DetectWithOptions(prefix, Options{Prefix: true})
}

// DetectWithOptions applies the same control policy to UTF-8 and decoded Unicode.
// Binary format signatures take precedence over text options.
func DetectWithOptions(data []byte, options Options) Result {
	if options.Prefix && len(data) == 0 {
		return Result{Kind: KindUnknown, Reason: ReasonNeedMore}
	}
	return detect(data, options)
}

func detect(data []byte, options Options) Result {
	format, mime, binaryNeedsMore := binaryFormatState(data)
	if format != "" {
		result := Result{
			Kind:   KindBinary,
			MIME:   mime,
			Format: format,
		}
		if options.Prefix && binaryNeedsMore {
			result.Reason = ReasonNeedMore
		}
		return result
	}

	format, mime = textFormat(data)
	if format == "" && isJSON(data, options.Prefix) {
		format = FormatJSON
		mime = mimeJSON
	}
	result := classifyText(data, options)
	if format != "" {
		result.Format = format
		result.MIME = mime
	} else if result.Kind == KindText {
		result.Format = FormatText
		result.MIME = mimeText
		if result.Encoding == EncodingUTF8 && isLFSPointer(data, options.Prefix) {
			result.Format = FormatLFSPointer
		}
	}

	if options.Prefix && (binaryNeedsMore || prefixResultCanChange(result, data)) {
		result.Reason = ReasonNeedMore
	}

	return result
}

func prefixResultCanChange(result Result, data []byte) bool {
	if result.Kind == KindBinary && len(data) >= sniffLength {
		// A NUL in input without a BOM keeps it binary whatever follows. Other
		// controls, or a BOM, leave room for later bytes to make it invalid text.
		return result.Encoding != "" || bytes.IndexByte(data, 0) < 0
	}
	return true
}
