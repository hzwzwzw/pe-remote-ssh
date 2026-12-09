package agent

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type scpArgs struct {
	sink      bool // -t (receive files uploaded by client)
	source    bool // -f (send files downloaded by client)
	recursive bool // -r
	preserve  bool // -p
	directory bool // -d (target must be directory)
	target    string
}

// IsLegacySCPCommand returns true if the SSH exec command is a legacy SCP invocation (scp -t / scp -f).
func IsLegacySCPCommand(cmd string) bool {
	args := splitShellWords(strings.TrimSpace(cmd))
	if len(args) < 2 {
		return false
	}
	base := strings.ToLower(filepath.Base(args[0]))
	if base != "scp" && base != "scp.exe" {
		return false
	}
	for _, a := range args[1:] {
		if strings.HasPrefix(a, "-") && (strings.Contains(a, "t") || strings.Contains(a, "f")) {
			return true
		}
	}
	return false
}

func parseSCPCommand(cmd string) (scpArgs, error) {
	words := splitShellWords(strings.TrimSpace(cmd))
	var res scpArgs
	if len(words) < 2 {
		return res, fmt.Errorf("invalid scp command")
	}

	var targets []string
	endFlags := false
	for _, w := range words[1:] {
		if !endFlags && w == "--" {
			endFlags = true
			continue
		}
		if !endFlags && strings.HasPrefix(w, "-") && len(w) > 1 {
			for _, ch := range w[1:] {
				switch ch {
				case 't':
					res.sink = true
				case 'f':
					res.source = true
				case 'r':
					res.recursive = true
				case 'p':
					res.preserve = true
				case 'd':
					res.directory = true
				}
			}
			continue
		}
		targets = append(targets, w)
	}

	if len(targets) == 0 {
		return res, fmt.Errorf("missing scp target path")
	}
	res.target = normalizeSCPPath(strings.Join(targets, " "))
	return res, nil
}

// normalizeSCPPath handles Windows drive paths sent by OpenSSH scp (e.g. "/C:/Temp/a.txt" or "C:/Temp/a.txt").
func normalizeSCPPath(p string) string {
	p = strings.TrimSpace(p)
	if runtime.GOOS == "windows" {
		if len(p) >= 3 && p[0] == '/' && ((p[1] >= 'A' && p[1] <= 'Z') || (p[1] >= 'a' && p[1] <= 'z')) && p[2] == ':' {
			p = p[1:]
		}
		p = filepath.FromSlash(p)
	}
	return p
}

// splitShellWords splits a command line while honoring single/double quotes and backslash escapes.
func splitShellWords(s string) []string {
	var out []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			} else if c == '\\' && i+1 < len(s) && (s[i+1] == '"' || s[i+1] == '\\') {
				escaped = true
			} else {
				cur.WriteByte(c)
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case ' ', '\t':
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// HandleLegacySCP implements the classic SCP wire protocol (both -t upload and -f download).
func HandleLegacySCP(cmd string, rw io.ReadWriter) error {
	args, err := parseSCPCommand(cmd)
	if err != nil {
		writeSCPError(rw, err.Error())
		return err
	}
	if args.sink {
		return handleSCPSink(args, rw)
	}
	if args.source {
		return handleSCPSource(args, rw)
	}
	err = fmt.Errorf("unsupported scp mode: neither -t nor -f specified")
	writeSCPError(rw, err.Error())
	return err
}

func writeSCPAck(w io.Writer) error {
	_, err := w.Write([]byte{0})
	return err
}

func writeSCPError(w io.Writer, msg string) {
	msg = strings.ReplaceAll(msg, "\n", " ")
	_, _ = fmt.Fprintf(w, "\x01scp: %s\n", msg)
}

func readSCPAck(r *bufio.Reader) error {
	b, err := r.ReadByte()
	if err != nil {
		return err
	}
	switch b {
	case 0:
		return nil
	case 1, 2:
		line, _ := r.ReadString('\n')
		return fmt.Errorf("remote scp error: %s", strings.TrimSpace(line))
	default:
		return fmt.Errorf("unexpected scp ack byte: %d", b)
	}
}

func handleSCPSink(args scpArgs, rw io.ReadWriter) error {
	br := bufio.NewReader(rw)

	target := args.target
	info, statErr := os.Stat(target)
	if args.directory {
		if statErr != nil || !info.IsDir() {
			err := fmt.Errorf("%s: not a directory", target)
			writeSCPError(rw, err.Error())
			return err
		}
	}

	if err := writeSCPAck(rw); err != nil {
		return err
	}

	dirStack := []string{target}
	isDirStack := []bool{statErr == nil && info.IsDir()}
	var pendingMtime, pendingAtime time.Time
	hasTimes := false

	for {
		cmdByte, err := br.ReadByte()
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}

		switch cmdByte {
		case 'T':
			line, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) >= 4 {
				msec, _ := strconv.ParseInt(fields[0], 10, 64)
				asec, _ := strconv.ParseInt(fields[2], 10, 64)
				pendingMtime = time.Unix(msec, 0)
				pendingAtime = time.Unix(asec, 0)
				hasTimes = true
			}
			if err := writeSCPAck(rw); err != nil {
				return err
			}

		case 'E':
			_, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			if len(dirStack) > 1 {
				dirStack = dirStack[:len(dirStack)-1]
				isDirStack = isDirStack[:len(isDirStack)-1]
			}
			if err := writeSCPAck(rw); err != nil {
				return err
			}

		case 'D':
			line, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			mode, _, name, err := parseSCPHeader(line)
			if err != nil {
				writeSCPError(rw, err.Error())
				return err
			}
			base := dirStack[len(dirStack)-1]
			var newDir string
			if isDirStack[len(isDirStack)-1] || len(dirStack) > 1 {
				newDir = filepath.Join(base, filepath.Base(name))
			} else {
				newDir = base
			}
			if err := os.MkdirAll(newDir, fs.FileMode(mode)|0o700); err != nil {
				writeSCPError(rw, err.Error())
				return err
			}
			if hasTimes {
				_ = os.Chtimes(newDir, pendingAtime, pendingMtime)
				hasTimes = false
			}
			dirStack = append(dirStack, newDir)
			isDirStack = append(isDirStack, true)
			if err := writeSCPAck(rw); err != nil {
				return err
			}

		case 'C':
			line, err := br.ReadString('\n')
			if err != nil {
				return err
			}
			mode, size, name, err := parseSCPHeader(line)
			if err != nil {
				writeSCPError(rw, err.Error())
				return err
			}
			base := dirStack[len(dirStack)-1]
			var destPath string
			if isDirStack[len(isDirStack)-1] || len(dirStack) > 1 {
				destPath = filepath.Join(base, filepath.Base(name))
			} else {
				destPath = base
			}
			if parent := filepath.Dir(destPath); parent != "" && parent != "." {
				_ = os.MkdirAll(parent, 0o755)
			}

			if err := writeSCPAck(rw); err != nil {
				return err
			}

			f, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, fs.FileMode(mode))
			if err != nil {
				// Drain remaining bytes + trailing ack byte to keep protocol synced if possible.
				_, _ = io.CopyN(io.Discard, br, size)
				_, _ = br.ReadByte()
				writeSCPError(rw, err.Error())
				return err
			}

			if _, err := io.CopyN(f, br, size); err != nil {
				f.Close()
				return err
			}
			if err := f.Close(); err != nil {
				writeSCPError(rw, err.Error())
				return err
			}
			if hasTimes {
				_ = os.Chtimes(destPath, pendingAtime, pendingMtime)
				hasTimes = false
			}

			// Read client's completion ACK byte
			if err := readSCPAck(br); err != nil {
				return err
			}
			if err := writeSCPAck(rw); err != nil {
				return err
			}

		case 1, 2:
			line, _ := br.ReadString('\n')
			return fmt.Errorf("scp client error: %s", strings.TrimSpace(line))

		default:
			return fmt.Errorf("unexpected scp command byte: %q", cmdByte)
		}
	}
}

func parseSCPHeader(line string) (mode uint64, size int64, name string, err error) {
	line = strings.TrimRight(line, "\r\n")
	firstSpace := strings.IndexByte(line, ' ')
	if firstSpace < 0 {
		return 0, 0, "", fmt.Errorf("malformed scp header")
	}
	rest := line[firstSpace+1:]
	secondSpace := strings.IndexByte(rest, ' ')
	if secondSpace < 0 {
		return 0, 0, "", fmt.Errorf("malformed scp header")
	}
	modeStr := line[:firstSpace]
	sizeStr := rest[:secondSpace]
	name = rest[secondSpace+1:]

	mode, err = strconv.ParseUint(modeStr, 8, 32)
	if err != nil {
		return 0, 0, "", fmt.Errorf("invalid scp mode: %w", err)
	}
	size, err = strconv.ParseInt(sizeStr, 10, 64)
	if err != nil || size < 0 {
		return 0, 0, "", fmt.Errorf("invalid scp size")
	}
	return mode, size, name, nil
}

func handleSCPSource(args scpArgs, rw io.ReadWriter) error {
	br := bufio.NewReader(rw)
	if err := readSCPAck(br); err != nil {
		return err
	}

	matches, err := filepath.Glob(args.target)
	if err != nil || len(matches) == 0 {
		matches = []string{args.target}
	}

	for _, path := range matches {
		info, err := os.Stat(path)
		if err != nil {
			writeSCPError(rw, err.Error())
			return err
		}
		if info.IsDir() {
			if !args.recursive {
				err := fmt.Errorf("%s: is a directory (use -r)", path)
				writeSCPError(rw, err.Error())
				return err
			}
			if err := sendSCPDir(path, info, args.preserve, br, rw); err != nil {
				return err
			}
		} else {
			if err := sendSCPFile(path, info, args.preserve, br, rw); err != nil {
				return err
			}
		}
	}
	return nil
}

func sendSCPFile(path string, info os.FileInfo, preserve bool, br *bufio.Reader, w io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		writeSCPError(w, err.Error())
		return err
	}
	defer f.Close()

	if preserve {
		mt := info.ModTime().Unix()
		if _, err := fmt.Fprintf(w, "T%d 0 %d 0\n", mt, mt); err != nil {
			return err
		}
		if err := readSCPAck(br); err != nil {
			return err
		}
	}

	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	if _, err := fmt.Fprintf(w, "C%04o %d %s\n", mode, info.Size(), filepath.Base(path)); err != nil {
		return err
	}
	if err := readSCPAck(br); err != nil {
		return err
	}
	if _, err := io.Copy(w, f); err != nil {
		return err
	}
	if err := writeSCPAck(w); err != nil {
		return err
	}
	return readSCPAck(br)
}

func sendSCPDir(path string, info os.FileInfo, preserve bool, br *bufio.Reader, w io.Writer) error {
	if preserve {
		mt := info.ModTime().Unix()
		if _, err := fmt.Fprintf(w, "T%d 0 %d 0\n", mt, mt); err != nil {
			return err
		}
		if err := readSCPAck(br); err != nil {
			return err
		}
	}
	mode := info.Mode().Perm()
	if mode == 0 {
		mode = 0o755
	}
	if _, err := fmt.Fprintf(w, "D%04o 0 %s\n", mode, filepath.Base(path)); err != nil {
		return err
	}
	if err := readSCPAck(br); err != nil {
		return err
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		writeSCPError(w, err.Error())
		return err
	}
	for _, entry := range entries {
		childPath := filepath.Join(path, entry.Name())
		childInfo, err := entry.Info()
		if err != nil {
			continue
		}
		if entry.IsDir() {
			if err := sendSCPDir(childPath, childInfo, preserve, br, w); err != nil {
				return err
			}
		} else if childInfo.Mode().IsRegular() {
			if err := sendSCPFile(childPath, childInfo, preserve, br, w); err != nil {
				return err
			}
		}
	}

	if _, err := fmt.Fprint(w, "E\n"); err != nil {
		return err
	}
	return readSCPAck(br)
}
