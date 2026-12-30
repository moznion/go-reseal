package postgres

import "sync"

// watermark remembers, per real key, the highest number of allocated slots
// this process has seen committed. The record of a key never goes back; one
// that shows less than the watermark was restored to an older state or
// lost commits in a fail-over, and slots this process handed out would be
// handed out a second time.
type watermark struct {
	mu   sync.Mutex
	seen map[string]int64
	back map[string]struct{} // keys whose record went back
}

// wentBack reports whether the record of keyID went back at any time.
func (w *watermark) wentBack(keyID string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, back := w.back[keyID]
	return back
}

// check compares what the record shows for keyID, read under the row's
// lock, with the watermark, and reports whether the record is behind it.
// The answer stays true for the key from then on.
func (w *watermark) check(keyID string, allocated int64) (back bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, back := w.back[keyID]; back {
		return true
	}
	if allocated < w.seen[keyID] {
		if w.back == nil {
			w.back = make(map[string]struct{})
		}
		w.back[keyID] = struct{}{}
		return true
	}
	return false
}

// raise records what a commit of this process left in the record.
func (w *watermark) raise(keyID string, allocated int64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen == nil {
		w.seen = make(map[string]int64)
	}
	if allocated > w.seen[keyID] {
		w.seen[keyID] = allocated
	}
}
