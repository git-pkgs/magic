// Parts of the signature matching in this file were adapted from
// Go's src/net/http/sniff.go.
//
// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license reproduced in
// NOTICE.

package magic

import "encoding/binary"

const (
	// sniffLength is the furthest byte inspected by a fixed-offset signature.
	// Native PHAR detection separately locates and validates its manifest.
	sniffLength     = 512
	tarMagicOffset  = 257
	tarMagicEnd     = 263
	tarChecksumFrom = 148
	tarChecksumTo   = 156
	xmlCloseLength  = 2
	octalBase       = 8

	// peHeaderOffsetAt is the location of the uint32le e_lfanew field in the
	// DOS header, which holds the offset of the "PE\0\0" signature.
	peHeaderOffsetAt = 0x3c
	peSignatureLen   = 4

	// machOFatArchLimit separates a Mach-O universal binary from a Java
	// class file, which share the CA FE BA BE prefix. Bytes 4-7 are the
	// big-endian architecture count in a fat header and (minor||major)
	// version in a class file; the class-file major version has been at
	// least 45 since JDK 1.0.2 while no fat binary approaches that many
	// architectures.
	machOFatHeaderLen = 8
	machOFatArchLimit = 40
	classHeaderLen    = 10
	classMinMajor     = 45

	// An ADBc magic is followed by a compression algorithm byte and a level
	// byte. adbMaxAlgorithm is the highest algorithm apk-tools defines: none,
	// deflate or zstd.
	adbMagicLen      = 4
	adbCompressedLen = 6
	adbMaxAlgorithm  = 2

	// An uncompressed ADB file is the ADB. magic, a four-byte schema, then
	// blocks. apk-tools requires the first block to be an ADB block, whose
	// type_size word has type 0 in its top two bits (byte 11), and whose
	// payload starts with a zero adb_compat_ver byte (byte 12). Text never
	// contains that NUL.
	adbBlockTypeAt = 11
	adbCompatVerAt = 12
	adbPlainLen    = 13

	// ADBd is followed by a raw deflate stream. adbDeflateProbeLen is how many
	// of its bytes are checked for something text cannot contain.
	adbDeflateProbeLen = 32
)

var htmlSignatures = [...]string{
	"<!DOCTYPE HTML",
	"<HTML",
	"<HEAD",
	"<SCRIPT",
	"<IFRAME",
	"<H1",
	"<DIV",
	"<FONT",
	"<TABLE",
	"<A",
	"<STYLE",
	"<TITLE",
	"<B",
	"<BODY",
	"<BR",
	"<P",
}

func binaryFormat(data []byte) (format, mime string) {
	format, mime, _ = binaryFormatState(data)
	return format, mime
}

func binaryFormatState(data []byte) (format, mime string, needMore bool) {
	switch {
	case hasPrefix(data, "PK\x03\x04"),
		hasPrefix(data, "PK\x05\x06"),
		hasPrefix(data, "PK\x07\x08"):
		return FormatZIP, mimeZIP, false
	case hasPrefix(data, "\x1f\x8b\x08"):
		return FormatGZIP, mimeGZIP, false
	case len(data) >= 4 &&
		hasPrefix(data, "BZh") &&
		data[3] >= '1' && data[3] <= '9':
		return FormatBZIP2, mimeBZIP2, false
	case hasPrefix(data, "\xfd7zXZ\x00"):
		return FormatXZ, mimeXZ, false
	case hasPrefix(data, "%PDF-"):
		return FormatPDF, mimePDF, false
	case hasPrefix(data, "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
		return FormatCFBF, mimeCFBF, false
	case hasPrefix(data, "\x89PNG\r\n\x1a\n"):
		return FormatPNG, mimePNG, false
	case hasPrefix(data, "\xff\xd8\xff"):
		return FormatJPEG, mimeJPEG, false
	case hasPrefix(data, "GIF87a"), hasPrefix(data, "GIF89a"):
		return FormatGIF, mimeGIF, false
	case hasPrefix(data, "\x28\xb5\x2f\xfd"):
		return FormatZstd, mimeZstd, false
	case hasPrefix(data, "\x7fELF"):
		return FormatELF, mimeELF, false
	case hasPrefix(data, "\xcf\xfa\xed\xfe"),
		hasPrefix(data, "\xce\xfa\xed\xfe"),
		hasPrefix(data, "\xfe\xed\xfa\xcf"),
		hasPrefix(data, "\xfe\xed\xfa\xce"):
		return FormatMachO, mimeMachO, false
	case machOFatHeader(data):
		return FormatMachO, mimeMachO, false
	case javaClassHeader(data):
		return FormatJavaClass, mimeJavaClass, false
	case hasPrefix(data, "\x00asm"):
		return FormatWASM, mimeWASM, false
	case hasPrefix(data, "!<arch>\n"):
		return FormatAR, mimeAR, false
	case peHeader(data):
		return FormatPE, mimePE, false
	case validTARHeader(data):
		return FormatTAR, mimeTAR, false
	case adbHeader(data):
		// A TAR whose first entry name starts with an ADB header stays TAR,
		// so ADB is provisional while a TAR header could still complete.
		return FormatADB, mimeADB, tarHeaderPossible(data)
	default:
		switch nativePHAR(data) {
		case pharValid:
			return FormatPHAR, mimePHAR, false
		case pharIncomplete:
			return "", "", true
		default:
			return "", "", false
		}
	}
}

// adbHeader matches the outer headers apk-tools' adb_decompress accepts. The
// ADB. and ADBd magics are also how prose can start, so they count only once
// the bytes after them show a file.
func adbHeader(data []byte) bool {
	if len(data) < adbMagicLen || !hasPrefix(data, "ADB") {
		return false
	}
	switch data[adbMagicLen-1] {
	case '.':
		return len(data) >= adbPlainLen &&
			data[adbBlockTypeAt]&0xc0 == 0 &&
			data[adbCompatVerAt] == 0
	case 'd':
		return adbDeflateStream(data[adbMagicLen:])
	case 'c':
		return len(data) >= adbCompressedLen && data[adbMagicLen] <= adbMaxAlgorithm
	default:
		return false
	}
}

// adbDeflateStream reports whether the start of the deflate stream holds a
// control character or malformed UTF-8, which a random stream does within a
// few bytes and prose does not. A code point cut at the probe's end is allowed.
func adbDeflateStream(stream []byte) bool {
	if len(stream) == 0 {
		return false
	}
	var validator TextValidator
	_, _ = validator.Write(stream[:min(len(stream), adbDeflateProbeLen)])
	return validator.Result(Options{Prefix: true}).Kind != KindText
}

func javaClassHeader(data []byte) bool {
	if len(data) < classHeaderLen || !hasPrefix(data, "\xca\xfe\xba\xbe") {
		return false
	}
	return binary.BigEndian.Uint16(data[6:8]) >= classMinMajor &&
		binary.BigEndian.Uint16(data[8:classHeaderLen]) > 0
}

func machOFatHeader(data []byte) bool {
	if len(data) < machOFatHeaderLen {
		return false
	}
	// Fat headers are always big-endian on disk per mach-o/fat.h; FAT_CIGAM
	// is a memory-order constant, not an alternative on-disk signature.
	if !hasPrefix(data, "\xca\xfe\xba\xbe") &&
		!hasPrefix(data, "\xca\xfe\xba\xbf") {
		return false
	}
	nfat := binary.BigEndian.Uint32(data[4:machOFatHeaderLen])
	return nfat > 0 && nfat < machOFatArchLimit
}

func peHeader(data []byte) bool {
	if !hasPrefix(data, "MZ") || len(data) < peHeaderOffsetAt+4 {
		return false
	}
	offset := binary.LittleEndian.Uint32(data[peHeaderOffsetAt:])
	// Bound to sniffLength so prefixResultCanChange stays correct. PE files
	// with a DOS stub larger than the sniff window are not recognised.
	if offset < peHeaderOffsetAt+4 || offset > sniffLength-peSignatureLen ||
		int(offset)+peSignatureLen > len(data) {
		return false
	}
	return hasPrefix(data[offset:], "PE\x00\x00")
}

func textFormat(data []byte) (format, mime string) {
	if len(data) > sniffLength {
		data = data[:sniffLength]
	}

	first := skipWhitespace(data, 0)
	if isSVG(data, first) {
		return FormatSVG, mimeSVG
	}
	if hasPrefix(data[first:], "<?xml") {
		return FormatXML, mimeXML
	}
	if isHTML(data, first) {
		return FormatHTML, mimeHTML
	}
	return "", ""
}

func isSVG(data []byte, first int) bool {
	offset := first
	if hasPrefix(data[offset:], "<?xml") {
		end := indexPair(data, offset+len("<?xml"), '?', '>')
		if end < 0 {
			return false
		}
		offset = skipWhitespace(data, end+xmlCloseLength)
	}

	const signature = "<svg"
	return hasPrefix(data[offset:], signature) &&
		len(data[offset:]) > len(signature) &&
		isTagTerminator(data[offset+len(signature)])
}

func isHTML(data []byte, first int) bool {
	data = data[first:]
	if hasPrefix(data, "<!--") {
		return true
	}

	for _, signature := range htmlSignatures {
		if asciiInsensitiveTagPrefix(data, signature) {
			return true
		}
	}
	return false
}

func asciiInsensitiveTagPrefix(data []byte, signature string) bool {
	if len(data) <= len(signature) {
		return false
	}
	for index := range len(signature) {
		value := data[index]
		expected := signature[index]
		if expected >= 'A' && expected <= 'Z' && value >= 'a' && value <= 'z' {
			value -= 'a' - 'A'
		}
		if value != expected {
			return false
		}
	}
	return isTagTerminator(data[len(signature)])
}

// tarHeaderPossible reports whether more bytes could make a prefix a valid
// TAR header: it is shorter than a header and has no byte ruling out the magic.
func tarHeaderPossible(data []byte) bool {
	if len(data) >= sniffLength {
		return false
	}
	for index := tarMagicOffset; index < min(len(data), tarMagicEnd); index++ {
		value := data[index]
		if (index < tarMagicEnd-1 && value != "ustar"[index-tarMagicOffset]) ||
			(index == tarMagicEnd-1 && value != 0 && value != ' ') {
			return false
		}
	}
	return true
}

func validTARHeader(data []byte) bool {
	if len(data) < sniffLength {
		return false
	}
	header := data[:sniffLength]
	if !hasPrefix(header[tarMagicOffset:tarMagicEnd], "ustar\x00") &&
		!hasPrefix(header[tarMagicOffset:tarMagicEnd], "ustar ") {
		return false
	}

	stored, ok := parseOctal(header[tarChecksumFrom:tarChecksumTo])
	if !ok {
		return false
	}

	unsignedSum := 0
	signedSum := 0
	for index, value := range header {
		if index >= tarChecksumFrom && index < tarChecksumTo {
			unsignedSum += ' '
			signedSum += ' '
			continue
		}
		unsignedSum += int(value)
		signedSum += int(int8(value))
	}
	return unsignedSum == stored || signedSum == stored
}

func parseOctal(field []byte) (int, bool) {
	value := 0
	offset := 0
	for offset < len(field) && field[offset] == ' ' {
		offset++
	}

	firstDigit := offset
	for offset < len(field) && field[offset] >= '0' && field[offset] <= '7' {
		value = value*octalBase + int(field[offset]-'0')
		offset++
	}
	if offset == firstDigit {
		return 0, false
	}

	for ; offset < len(field); offset++ {
		if field[offset] != 0 && field[offset] != ' ' {
			return 0, false
		}
	}
	return value, true
}

func hasPrefix(data []byte, prefix string) bool {
	if len(data) < len(prefix) {
		return false
	}
	for index := range len(prefix) {
		if data[index] != prefix[index] {
			return false
		}
	}
	return true
}

func skipWhitespace(data []byte, offset int) int {
	for offset < len(data) && isWhitespace(data[offset]) {
		offset++
	}
	return offset
}

func isWhitespace(value byte) bool {
	switch value {
	case '\t', '\n', '\f', '\r', ' ':
		return true
	default:
		return false
	}
}

func isTagTerminator(value byte) bool {
	return value == ' ' || value == '>'
}

func indexPair(data []byte, start int, first, second byte) int {
	for index := start; index+1 < len(data); index++ {
		if data[index] == first && data[index+1] == second {
			return index
		}
	}
	return -1
}
