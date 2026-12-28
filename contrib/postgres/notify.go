package postgres

import _ "embed"

// NotifySchema is the DDL of the trigger that announces every change of the
// key set tables on [NotifyChannel]. Run it once, after [KeySetSchema].
//
//go:embed notify_schema.sql
var NotifySchema string

// NotifyChannel is the channel of [NotifySchema]: the one a
// managed.KeyNotifier listens on. The notifications have no payload.
const NotifyChannel = "reseal_key_sets"
