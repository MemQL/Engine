package automations

import "errors"

// ErrJournalRequired refuses an automation marked @journalRequired: it must
// not run without a work journal that confirms each of its writes, and the
// executor keeps none, so such an automation is refused before any of its
// steps runs.
var ErrJournalRequired = errors.New("required work journal unavailable")
