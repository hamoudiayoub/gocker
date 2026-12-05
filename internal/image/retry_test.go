package image

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

func init() {
	// Retries wait milliseconds, not seconds, in unit tests.
	downloadRetryDelay = 5 * time.Millisecond
}

// TestPullRetriesTransientBlobErrors fails the first two downloads of a
// layer (HTTP 500, like a CDN hiccup): the pull must still succeed.
func TestPullRetriesTransientBlobErrors(t *testing.T) {
	reg := newFakeRegistry(t)
	p := reg.push("retry", "1", fakeImage{layers: twoLayers(t)})
	flaky := p.layers[0]
	var mu sync.Mutex
	gets := 0
	reg.set(func(r *fakeRegistry) {
		r.blobHook = func(_ *http.Request, digest string) bool {
			if digest != flaky {
				return true
			}
			mu.Lock()
			defer mu.Unlock()
			gets++
			return gets > 2
		}
	})
	s := testStore(t, "", newFakeLayers())
	pullOK(t, s, p.ref, PullOptions{})
	if gets != 3 {
		t.Errorf("the flaky layer was fetched %d times, want 3 (two failures, one success)", gets)
	}
}

func TestTransientDownloadError(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{errors.New("http2: timeout awaiting response headers"), true},
		{fmt.Errorf("download: %w", errors.New("unexpected EOF")), true},
		{&statusErr{code: 500, err: errors.New("HTTP 500")}, true},
		{&statusErr{code: 503, err: errors.New("HTTP 503")}, true},
		{&statusErr{code: 408, err: errors.New("HTTP 408")}, true},
		{&statusErr{code: 404, err: errors.New("HTTP 404")}, false},
		{&statusErr{code: 429, err: errors.New("HTTP 429")}, false},
		{fmt.Errorf("layer: %w", &statusErr{code: 401, err: errors.New("HTTP 401")}), false},
		{fmt.Errorf("%w: content is sha256:00", errDigestMismatch), false},
	} {
		if got := transientDownloadError(tc.err); got != tc.want {
			t.Errorf("transientDownloadError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}
