// Package rowauthztest says a second time what the queries that show a client the
// rows of others say themselves.
//
// A kind that says @rowAuthz(gatedQueries) leaves its rows to its queries: each says
// who may call it, its filter decides whose rows it answers with, and its shape how
// much of a row that is. The tests of two packages hold the queries to these lists.
// component/memql reads what they declare, and app asks a node and looks at the rows
// that come back. So a query that shows other rows, more of a row, or shows them to
// other people is a change that somebody makes in two places.
package rowauthztest

// Read is what one of these queries says.
type Read struct {
	// Who may call it, as that stands above the query.
	Who string
	// Whose rows it answers with: by argument, the field of a row that holds what
	// the caller says there, or several fields of which one does. A query that has
	// none answers with every row its filter finds, whoever asks for them.
	Whose map[string]string
	// Shape that it answers in. Shapes has what that shows.
	Shape string
}

type asked = map[string]string

var everyRow asked

const (
	managesPeople = `@requiresCapability("update", "principal")`
	makesPeople   = `@requiresCapability("create", "principal")`
	readsPeople   = `@requiresCapability("read", "principal")`
	admitsPeople  = `@requiresCapability("create", "admission")`
)

// Reads is every query that shows a client the rows of a kind that says
// gatedQueries. @serverOnly shows them to nobody and is left out.
var Reads = map[string]Read{
	"accounts.invitationsForAccount":    {admitsPeople, asked{"accountId": "accountId"}, "identity.invitationAdminSummary"},
	"identity.accessRequestById":        {`@requiresRank("admin")`, asked{"requestId": "id"}, "identity.accessRequestFull"},
	"identity.badgeIdentitiesForUser":   {managesPeople, asked{"userId": "userId"}, "identity.identitySummary"},
	"identity.clusterSettingsCurrent":   {makesPeople, everyRow, "identity.clusterSettingsFull"}, // the instance has one
	"identity.invitationById":           {admitsPeople, asked{"invitationId": "id"}, "identity.invitationAdminSummary"},
	"identity.nodeTokenIdentitiesAdmin": {managesPeople, everyRow, "identity.nodeTokenSummary"},
	"identity.patIdentitiesForUser":     {managesPeople, asked{"userId": "userId"}, "identity.patSummary"},
	"identity.patIdentityById":          {managesPeople, asked{"identityId": "id"}, "identity.patSummary"},
	"identity.pendingAccessRequests":    {`@requiresRank("admin")`, everyRow, "identity.accessRequestFull"},
	"identity.pendingEnrolmentLinks":    {admitsPeople, everyRow, "identity.enrolmentLinkSummary"},
	"identity.pendingUserInvitations":   {admitsPeople, everyRow, "identity.invitationAdminSummary"},
	"identity.recentAuthActivity":       {`@requiresCapability("update", "construct") @requiresRank("admin")`, everyRow, "identity.authActivityFull"},
	"identity.registeredOAuthClients":   {makesPeople, everyRow, "identity.oauthClientFull"},
	"identity.searchUsers":              {readsPeople, everyRow, "identity.userFull"},
	"identity.sessionsForSubjectAdmin":  {managesPeople, asked{"subject": "subject"}, "identity.authSessionAdminSummary"},
	"identity.userById":                 {readsPeople, asked{"userId": "id"}, "identity.userFull"},
	"identity.userCount":                {`@requiresRank("admin")`, everyRow, "a number"},
	"identity.userDisplayById":          {`@requiresCapability("read", "data")`, asked{"userId": "id"}, "identity.userDisplayCard"},
}

// Shapes is everything that each of these shapes shows of a row: its fields by
// name, whether or not they are marked @pii, and what the row says of itself, like
// when it was made.
var Shapes = map[string]string{
	"identity.accessRequestFull": "additionalContext createdAt email id invitationId name reviewedAt reviewedBy reviewerNote riskScore riskSignals sourceIP status userAgent",
	"identity.authActivityFull": "action actorEmail actorIdentityId actorRole actorUserId clientLabel createdAt detail failureReason id occurredAt outcome sessionId " +
		"sourceIP userAgent",
	"identity.authSessionAdminSummary": "assistant clientId clientLabel createdAt expiresAt firstAuthenticatedAt id lastActivityAt lastRefreshedAt revokedAt revokedReason source subject userId",
	"identity.clusterSettingsFull": "accessRequestNotifyEmails accessRequestNotifyThrottleMins authoredAutomationsEnabled bootstrapEmail bootstrappedAt brandLogoDataURI " +
		"brandName brandPrimaryColor createdAt id internalDefaultRole internalDomains registeredClientsJSON registrationDomains registrationMode",
	"identity.enrolmentLinkSummary": "createdAt expiresAt id invitationId issuedBy userId",
	"identity.identitySummary":      "active id identityType label userId",
	"identity.invitationAdminSummary": "accountId accountRole active createdAt deliveryAttemptedAt deliveryError deliveryState expiresAt groupIds id inviteeEmail inviteeId " +
		"inviteeName inviteeRole inviterId inviterName kind respondedAt roleIds status",
	"identity.nodeTokenSummary": "active createdAt credentials.bootstrappedAt credentials.expiresAt credentials.lastConnectAt credentials.mintedBy credentials.nodeId " +
		"credentials.nodeType id userId",
	"identity.oauthClientFull": "clientId clientName corsOriginsJSON createdAt grantTypes id redirectURIsJSON registeredAt responseTypes tokenEndpointAuthMethod",
	"identity.patSummary":      "active createdAt id label lastUsedAt userId",
	"identity.userDisplayCard": "displayName id",
	"identity.userFull": "active addressShownAt avatar birthdate createdAt deletionScheduledAt displayName firstName gender id lastName lastSeenAt leavesAt letInBy phone place preferences primaryEmail " +
		"primaryRole removedAt revocationEpoch role sharedMailbox signInPolicy suspendedAt suspendedReason",
}

// NarrowedByIds are the lists that an optional argument narrows to the rows it
// names by their own ids. Every other query that finds a row by its id is about that
// row, requires the id, and finds nothing without one.
var NarrowedByIds = map[string]string{
	"identity.searchUsers": "memberIds", // searches everybody, or some that the caller names
}
