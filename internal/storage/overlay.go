package storage

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// mountDataMax is the most mount(2) copies from its data argument: one page,
// NUL included. 4096 is the smallest page size Linux runs with.
const mountDataMax = 4096

// overlayData builds the options of an overlay mount: extra options first,
// then lowerdir (top layer first), upperdir and workdir.
func overlayData(extra, lowers []string, upper, work string) string {
	var b strings.Builder
	for _, o := range extra {
		b.WriteString(o)
		b.WriteByte(',')
	}
	b.WriteString("lowerdir=")
	b.WriteString(strings.Join(lowers, ":"))
	b.WriteString(",upperdir=")
	b.WriteString(upper)
	b.WriteString(",workdir=")
	b.WriteString(work)
	return b.String()
}

// absoluteOverlayData returns the options naming every directory by its
// absolute path, and whether mount(2) can take them: they must fit in
// mountDataMax and no path may hold a character overlay treats specially
// (',' separates options, ':' lower layers, '\' escapes).
func absoluteOverlayData(extra, lowers []string, upper, work string) (string, bool) {
	for _, p := range append([]string{upper, work}, lowers...) {
		if strings.ContainsAny(p, ",:\\\n") {
			return "", false
		}
	}
	data := overlayData(extra, lowers, upper, work)
	return data, fitsMountData(data)
}

// fdOverlayData returns the options naming every directory by its open
// descriptor, to be mounted from a working directory of /proc/self/fd.
func fdOverlayData(extra []string, lowerFDs []int, upperFD, workFD int) string {
	lowers := make([]string, len(lowerFDs))
	for i, fd := range lowerFDs {
		lowers[i] = strconv.Itoa(fd)
	}
	return overlayData(extra, lowers, strconv.Itoa(upperFD), strconv.Itoa(workFD))
}

// fitsMountData reports whether data and its NUL fit in one page.
func fitsMountData(data string) bool { return len(data)+1 <= mountDataMax }

// parseMountPoints returns the mount point (fifth field) of every line of a
// /proc/<pid>/mountinfo file, unescaped, in file order (a mount is listed
// after the mounts it sits on).
func parseMountPoints(r io.Reader) ([]string, error) {
	var out []string
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 5 {
			continue
		}
		out = append(out, unescapeMountinfo(fields[4]))
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read mountinfo: %w", err)
	}
	return out, nil
}

// unescapeMountinfo decodes the octal escapes (\040 for a space, \011,
// \012, \134) the kernel writes in mountinfo paths.
func unescapeMountinfo(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return '0' <= c && c <= '7' }

// mountsAtOrBelow returns the mount points in points that are dir or below
// it, in reverse order: children before their parents, the top of a stack
// of mounts on the same point first, which is the order to unmount them in.
func mountsAtOrBelow(points []string, dir string) []string {
	var out []string
	for i := len(points) - 1; i >= 0; i-- {
		if p := points[i]; p == dir || strings.HasPrefix(p, dir+"/") {
			out = append(out, p)
		}
	}
	return out
}
