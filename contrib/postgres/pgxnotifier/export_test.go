package pgxnotifier

import "time"

// SetCheckInterval changes how long the Notifier waits for a notification
// before it checks its connection.
func (n *Notifier) SetCheckInterval(d time.Duration) { n.checkInterval = d }
