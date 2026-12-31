package magic

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"unicode/utf8"
)

func FuzzDetect(f *testing.F) {
	seeds := [][]byte{
		nil,
		[]byte("hello\n"),
		[]byte(lfsTestPointer),
		[]byte("\xef\xbb\xbfhello"),
		[]byte("\xff\xfeh\x00i\x00"),
		[]byte("\xfe\xff\x00h\x00i"),
		[]byte("\xff\xfe\x00\x00A\x00\x00\x00"),
		[]byte("\x00\x00\xfe\xff\x00\x00\x00"),
		[]byte("\xff\xfe\x01"),
		[]byte("\xff\xfe\x01\x00"),
		[]byte{'a', 0, 'b'},
		[]byte("hello\x01"),
		[]byte{0xff},
		[]byte("PK\x03\x04"),
		[]byte("\x1f\x8b\x08"),
		[]byte("BZh9"),
		[]byte("\xfd7zXZ\x00"),
		[]byte("%PDF-"),
		[]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"),
		[]byte("\x89PNG\r\n\x1a\n"),
		[]byte("\xff\xd8\xff"),
		[]byte("GIF89a"),
		[]byte(adbIndex),
		[]byte(adbDeflatePackage),
		[]byte("ADBc\x02\x03"),
		[]byte("ADBc\x03\x03"),
		makeNamedTAR(f, "ADB.md", tar.FormatUSTAR),
		[]byte("<html>"),
		[]byte("<?xml version=\"1.0\"?>"),
		[]byte("<svg>"),
		[]byte(`{"schemaVersion":2}`),
		[]byte(`[1,"two",false,null]`),
		[]byte(`"value"`),
		[]byte(`1e+2`),
		[]byte(`{"truncated"`),
		[]byte(`1e+`),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Add(makeTAR(f))
	f.Add(makeNativePHAR(pharTestStub, "", nil, pharTestEntry{name: "file", content: []byte("data")}))
	f.Add(makeJSONTARCollision(f))

	f.Fuzz(func(t *testing.T, data []byte) {
		first := Detect(data)
		second := Detect(data)
		if first != second {
			t.Fatalf("Detect is not deterministic: %#v then %#v", first, second)
		}
		assertResultInvariants(t, first, false, len(data))
		binary, _ := binaryFormat(data)
		container := hasJSONContainerPrefix(data)
		expectJSON := binary == "" && container && json.Valid(data) && utf8.Valid(data)
		if got := first.Format == FormatJSON; got != expectJSON {
			t.Fatalf("Detect JSON match = %v, want %v for %x", got, expectJSON, data)
		}

		prefix := DetectPrefix(data)
		if len(data) > 0 {
			expectedPrefix := first
			if container && parseJSON(data) == jsonIncomplete {
				expectedPrefix.Format = FormatJSON
				expectedPrefix.MIME = mimeJSON
			}
			if first.Format == FormatText && isLFSPointer(data, true) {
				expectedPrefix.Format = FormatLFSPointer
			}
			if prefix.Reason == ReasonNeedMore {
				expectedPrefix.Reason = ReasonNeedMore
			}
			incompleteUnicode := first.Kind == KindUnknown && first.Reason == ReasonInvalidText &&
				prefix.Reason == ReasonNeedMore &&
				(prefix.Kind == KindText || prefix.Kind == KindBinary)
			if prefix != expectedPrefix && !incompleteUnicode {
				t.Fatalf("DetectPrefix = %#v, incompatible with Detect = %#v", prefix, first)
			}
		}

		if binary != "" {
			// A signature that more bytes could still override stays
			// provisional for a prefix, with the same format.
			expected := first
			if _, _, needMore := binaryFormatState(data); needMore {
				expected.Reason = ReasonNeedMore
			}
			if prefix != expected {
				t.Fatalf("binary signature changed for prefix: %#v, complete: %#v", prefix, first)
			}
		}
	})
}

func makeJSONTARCollision(t testing.TB) []byte {
	t.Helper()

	data := bytes.Repeat([]byte{'a'}, sniffLength)
	data[0] = '"'
	data[len(data)-1] = '"'
	copy(data[tarMagicOffset:tarMagicEnd], "ustar ")

	checksum := 0
	for index, value := range data {
		if index >= tarChecksumFrom && index < tarChecksumTo {
			checksum += ' '
		} else {
			checksum += int(value)
		}
	}
	copy(data[tarChecksumFrom:tarChecksumTo], fmt.Sprintf("%06o  ", checksum))

	if !json.Valid(data) {
		t.Fatal("JSON/TAR fixture is not valid JSON")
	}
	if format, _ := binaryFormat(data); format != FormatTAR {
		t.Fatalf("JSON/TAR fixture format = %q, want %q", format, FormatTAR)
	}
	return data
}

func FuzzDetectPrefix(f *testing.F) {
	seeds := [][]byte{
		nil,
		[]byte("hello"),
		[]byte(lfsTestPointer),
		[]byte(lfsTestVersion + "oid sha256:4d7a"),
		[]byte("\xef\xbb"),
		[]byte("\xff\xfeh"),
		[]byte("PK\x03"),
		[]byte("\x89PNG\r\n"),
		[]byte("\x89PNG\r\n\x1a\n"),
		[]byte("ADB"),
		[]byte("ADBc\x01"),
		[]byte(adbDeflatePackage),
		makeNamedTAR(f, "ADBdriver/README", tar.FormatUSTAR)[:sniffLength-1],
		[]byte("<svg>"),
		[]byte(`{"schemaVersion":2}`),
		[]byte(`{"truncated"`),
		[]byte(`1e+`),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		first := DetectPrefix(data)
		second := DetectPrefix(data)
		if first != second {
			t.Fatalf("DetectPrefix is not deterministic: %#v then %#v", first, second)
		}
		assertResultInvariants(t, first, true, len(data))
		if len(data) == 0 {
			assertResult(t, first, Result{Kind: KindUnknown, Reason: ReasonNeedMore})
		}
		if first.Reason != ReasonNeedMore {
			for _, suffix := range []string{"\xff", "\x00\xdc", "\x00"} {
				complete := append(bytes.Clone(data), suffix...)
				if got := Detect(complete); got != first {
					t.Fatalf("final DetectPrefix = %#v, but Detect after %q = %#v", first, suffix, got)
				}
			}
		}
	})
}

func assertResultInvariants(t testing.TB, result Result, prefix bool, inputLength int) {
	t.Helper()

	if result.NeedBytes < 0 {
		t.Fatalf("negative NeedBytes: %#v", result)
	}
	switch result.Kind {
	case KindUnknown, KindText, KindBinary:
	default:
		t.Fatalf("invalid kind: %#v", result)
	}
	switch result.Reason {
	case ReasonNone, ReasonNeedMore, ReasonInvalidText:
	default:
		t.Fatalf("invalid reason: %#v", result)
	}
	if !prefix && result.Reason == ReasonNeedMore {
		t.Fatalf("complete input needs more bytes: %#v", result)
	}
	if prefix && inputLength > 0 && result.Reason == ReasonInvalidText {
		t.Fatalf("prefix returned invalid-text: %#v", result)
	}
	if result.Reason == ReasonInvalidText && result.Kind != KindUnknown {
		t.Fatalf("invalid-text with non-unknown kind: %#v", result)
	}
	if result.Reason == ReasonNeedMore && !prefix {
		t.Fatalf("need-more for complete input: %#v", result)
	}
	switch result.Encoding {
	case "", EncodingUTF8, EncodingUTF16LE, EncodingUTF16BE, EncodingUTF32LE, EncodingUTF32BE:
	default:
		t.Fatalf("invalid encoding: %#v", result)
	}
	if result.Kind == KindText && (result.Format == "" || result.MIME == "") {
		t.Fatalf("text result lacks metadata: %#v", result)
	}
	if (result.Format == "") != (result.MIME == "") {
		t.Fatalf("format and MIME disagree: %#v", result)
	}
}
