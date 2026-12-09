package agent

import (
	"bytes"
	"io"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// DecodeNativeBytes converts Windows native command output (often GBK/GB18030 on Chinese WinPE)
// into valid UTF-8. Already valid UTF-8 is returned unchanged.
func DecodeNativeBytes(b []byte) string {
	if len(b) == 0 || utf8.Valid(b) {
		return string(b)
	}
	decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b)
	if err != nil {
		return string(b)
	}
	return string(decoded)
}

// UTF8ConvertingWriter wraps an io.Writer and converts non-UTF-8 (GBK/GB18030) lines
// into UTF-8 while passing already-valid UTF-8 through untouched.
type UTF8ConvertingWriter struct {
	dst io.Writer
	buf bytes.Buffer
}

func NewUTF8ConvertingWriter(dst io.Writer) *UTF8ConvertingWriter {
	return &UTF8ConvertingWriter{dst: dst}
}

func (w *UTF8ConvertingWriter) Write(p []byte) (int, error) {
	total := len(p)
	w.buf.Write(p)

	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := make([]byte, idx+1)
		copy(line, data[:idx+1])
		w.buf.Next(idx + 1)

		out := convertChunkToUTF8(line)
		if _, err := w.dst.Write(out); err != nil {
			return 0, err
		}
	}

	// Flush promptly for interactive prompts without trailing newline when valid UTF-8 or large buffer.
	if w.buf.Len() > 0 && (utf8.Valid(w.buf.Bytes()) || w.buf.Len() >= 4096) {
		if err := w.Flush(); err != nil {
			return 0, err
		}
	}
	return total, nil
}

func (w *UTF8ConvertingWriter) Flush() error {
	if w.buf.Len() == 0 {
		return nil
	}
	remaining := make([]byte, w.buf.Len())
	copy(remaining, w.buf.Bytes())
	w.buf.Reset()
	_, err := w.dst.Write(convertChunkToUTF8(remaining))
	return err
}

func convertChunkToUTF8(b []byte) []byte {
	if len(b) == 0 || utf8.Valid(b) {
		return b
	}
	decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(b)
	if err != nil {
		return b
	}
	return decoded
}
