package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// The settings of an instance that has a licensor. The first three are all there or none is.
const (
	URLEnv      = "MEMQL_LICENSOR_URL"      // the licensor's address, with https
	InstanceEnv = "MEMQL_LICENSE_INSTANCE"  // the random id that the licensor gave this instance
	KeysEnv     = "MEMQL_LICENSE_KEYS"      // the licensor's public keys: "name:base64, name:base64"
	OnlyTellEnv = "MEMQL_LICENSE_ONLY_TELL" // "on": nothing closes, and the log tells what would
)

// pathOnTheLicensor is where a licensor hands out the license of an instance, by its id.
const pathOnTheLicensor = "/licenses/v1/"

// Whoever knows the id may fetch the license, so it is no word that somebody guesses: 128 bits
// have 22 characters or more.
var instanceID = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)

// Settings are what this node was told about its licensor.
type Settings struct {
	URL      string
	Instance string
	Keys     Keys
	OnlyTell bool
}

// Named reports whether this instance has a licensor.
func (s Settings) Named() bool { return s.URL != "" }

// Address is where the license of this instance is. It holds the id, so no log says it.
func (s Settings) Address() string {
	return strings.TrimRight(s.URL, "/") + pathOnTheLicensor + s.Instance
}

// FromEnv reads the settings. An error names the setting and holds nothing of its value.
func FromEnv() (Settings, error) {
	read := func(name string) string { return strings.TrimSpace(os.Getenv(name)) }
	s := Settings{URL: read(URLEnv), Instance: read(InstanceEnv)}
	keys := read(KeysEnv)
	switch read(OnlyTellEnv) {
	case "", "off":
	case "on":
		s.OnlyTell = true
	default:
		return Settings{}, fmt.Errorf(`%s has to be empty, "off" or "on"`, OnlyTellEnv)
	}
	if s.URL == "" && s.Instance == "" && keys == "" {
		return s, nil
	}
	for name, value := range map[string]string{URLEnv: s.URL, InstanceEnv: s.Instance, KeysEnv: keys} {
		if value == "" {
			return Settings{}, fmt.Errorf("%s is empty: %s, %s and %s are all set or none is", name, URLEnv, InstanceEnv, KeysEnv)
		}
	}
	address, err := url.Parse(s.URL)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil || strings.ContainsAny(s.URL, "?#") {
		return Settings{}, fmt.Errorf("%s has to be an address with https, without a user, a query or a fragment", URLEnv)
	}
	if !instanceID.MatchString(s.Instance) {
		return Settings{}, fmt.Errorf("%s has to be the id that the licensor gave: 22 to 64 letters, digits, - and _", InstanceEnv)
	}
	s.Keys, err = keysIn(keys)
	return s, err
}

func keysIn(list string) (Keys, error) {
	keys, names := Keys{}, map[string]string{}
	for _, one := range strings.Split(list, ",") {
		name, encoded, _ := strings.Cut(strings.TrimSpace(one), ":")
		key, err := base64.StdEncoding.DecodeString(encoded)
		if name == "" || err != nil || len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("%s has to be a list of public Ed25519 keys, each as name:base64, with a comma between them", KeysEnv)
		}
		if _, twice := keys[name]; twice || names[string(key)] != "" {
			return nil, fmt.Errorf("%s has a name or a key twice", KeysEnv)
		}
		keys[name], names[string(key)] = key, name
	}
	return keys, nil
}
