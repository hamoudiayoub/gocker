package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/hamoudiayoub/gocker/internal/types"
)

// commandWidth is the maximum width of the COMMAND column of `ps`, quotes excluded.
const commandWidth = 20

// humanDuration renders d like Docker ("Less than a second", "5 seconds",
// "About a minute", "3 hours", "2 weeks"...).
func humanDuration(d time.Duration) string {
	seconds := int(d.Seconds())
	switch {
	case seconds < 1:
		return "Less than a second"
	case seconds == 1:
		return "1 second"
	case seconds < 60:
		return fmt.Sprintf("%d seconds", seconds)
	}
	minutes := int(d.Minutes())
	switch {
	case minutes == 1:
		return "About a minute"
	case minutes < 60:
		return fmt.Sprintf("%d minutes", minutes)
	}
	hours := int(d.Hours() + 0.5)
	switch {
	case hours == 1:
		return "About an hour"
	case hours < 48:
		return fmt.Sprintf("%d hours", hours)
	case hours < 24*7*2:
		return fmt.Sprintf("%d days", hours/24)
	case hours < 24*30*2:
		return fmt.Sprintf("%d weeks", hours/24/7)
	case hours < 24*365*2:
		return fmt.Sprintf("%d months", hours/24/30)
	}
	return fmt.Sprintf("%d years", int(d.Hours())/24/365)
}

// ago renders the time elapsed since t, e.g. "5 seconds ago".
func ago(t, now time.Time) string { return humanDuration(now.Sub(t)) + " ago" }

// statusString renders the STATUS column of `ps`: "Created",
// "Up 3 minutes", "Exited (0) 2 minutes ago".
func statusString(st *types.ContainerState, now time.Time) string {
	switch st.Status {
	case types.StatusCreated:
		return "Created"
	case types.StatusRunning, types.StatusPaused:
		s := "Up"
		if !st.StartedAt.IsZero() {
			s += " " + humanDuration(now.Sub(st.StartedAt))
		}
		if st.Status == types.StatusPaused {
			s += " (Paused)"
		}
		return s
	case types.StatusStopped:
		code := "unknown"
		if st.ExitCode != nil {
			code = strconv.Itoa(*st.ExitCode)
		}
		s := "Exited (" + code + ")"
		if !st.FinishedAt.IsZero() {
			s += " " + ago(st.FinishedAt, now)
		}
		return s
	}
	if st.Status == "" {
		return "Unknown"
	}
	return strings.ToUpper(string(st.Status[:1])) + string(st.Status[1:])
}

// ellipsis shortens s to at most width runes, ending with "…" when cut.
func ellipsis(s string, width int) string {
	r := []rune(s)
	if len(r) <= width {
		return s
	}
	if width <= 1 {
		return "…"
	}
	return string(r[:width-1]) + "…"
}

// formatCommand renders the COMMAND column of `ps`: the arguments joined by
// spaces, truncated to commandWidth runes and double-quoted.
func formatCommand(args []string) string {
	return strconv.Quote(ellipsis(strings.Join(args, " "), commandWidth))
}

// shortID returns the 12-character form of a container ID.
func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}
