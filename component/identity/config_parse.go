package identity

import "encoding/json"

// parseRegisteredClientsJSON parses the payload of the env vars that list
// clients, MEMQL_IDENTITY_REGISTERED_CLIENTS and the others. Kept in its own
// file so the env-loading code in config.go stays readable.
func parseRegisteredClientsJSON(raw string) ([]RegisteredClient, error) {
	var out []RegisteredClient
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}
